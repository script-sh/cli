package agent

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/script-sh/cli/internal/api"
	"github.com/script-sh/cli/internal/minisign"
	runreport "github.com/script-sh/cli/internal/report"
)

const (
	jobWaitSeconds   = 30
	noChannelPause   = time.Minute
	logTailBytes     = 256 << 10
	finishTimeout    = 30 * time.Second
	errorTextLimit   = 500
	pullStatusPrefix = "pull answered"
)

var (
	errNoJobChannel = errors.New("this server has no job channel yet; asking again in a minute")
	errLeaseLost    = errors.New("the job is no longer this machine's to report (lease lost)")
)

var (
	jobBackoffFirst  = 2 * time.Second
	jobBackoffMost   = time.Minute
	jobProgressEvery = 30 * time.Second
	jobRetryFor      = 10 * time.Minute
	transientPause   = 15 * time.Second
	jobClockSkew     = 5 * time.Minute
)

type claimedJob struct {
	Job struct {
		ID        string `json:"id"`
		Kind      string `json:"kind"`
		VersionID string `json:"version_id"`
		Params    string `json:"params"`
	} `json:"job"`
	Lease     string `json:"lease"`
	Signature string `json:"job_signature"`
}

type unreachable struct {
	err error
}

func (u unreachable) Error() string {
	return u.err.Error()
}

func (u unreachable) Unwrap() error {
	return u.err
}

type finalPull struct {
	status int
	text   string
}

func (f finalPull) Error() string {
	return fmt.Sprintf("%s %d (%s)", pullStatusPrefix, f.status, f.text)
}

func (a *Agent) Enrolled() bool {
	return a.enrolled()
}

func (a *Agent) enrolled() bool {
	a.saving.Lock()
	defer a.saving.Unlock()
	return a.state.Credential != ""
}

func (a *Agent) jobLoop(ctx context.Context) {
	announced := false
	backoff := jobBackoffFirst
	for ctx.Err() == nil {
		if held := a.heldForReboot(); held > 0 {
			select {
			case <-ctx.Done():
				return
			case <-time.After(min(held, jobWaitSeconds*time.Second)):
			}
			continue
		}
		pause, err := a.nextJob(ctx, jobWaitSeconds)
		var down unreachable
		if errors.As(err, &down) {
			pause = backoff
			backoff = min(backoff*2, jobBackoffMost)
		} else {
			backoff = jobBackoffFirst
		}
		switch {
		case errors.Is(err, errNoJobChannel):
			if !announced {
				a.logf("", "jobs: %v", err)
				announced = true
			}
		case err != nil && ctx.Err() == nil:
			a.logf("", "jobs: %v", err)
		}
		if pause <= 0 {
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(pause):
		}
	}
}

func (a *Agent) nextJob(ctx context.Context, wait int) (time.Duration, error) {
	req, err := http.NewRequestWithContext(
		ctx, http.MethodGet, a.config.Server+"/api/v1/agent/jobs/next?wait="+strconv.Itoa(wait), nil,
	)
	if err != nil {
		return a.config.Interval, err
	}
	req.Header.Set("User-Agent", api.UserAgent()+" agent")
	req.Header.Set("Authorization", "Bearer "+a.bearer)
	resp, err := a.config.HTTP.Do(req)
	if err != nil {
		return 0, unreachable{fmt.Errorf("cannot reach %s: %w", a.config.Server, err)}
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return 0, unreachable{err}
	}
	if resp.StatusCode >= http.StatusInternalServerError {
		return 0, unreachable{problem(resp.StatusCode, body)}
	}
	switch resp.StatusCode {
	case http.StatusNoContent:
		a.noteLiveHeader(resp.Header.Get("X-Scriptsh-Live-Until"))
		return 0, nil
	case http.StatusOK:
	case http.StatusNotFound:
		return noChannelPause, errNoJobChannel
	case http.StatusUnauthorized:
		return a.config.Interval, ErrNotEnrolled
	case http.StatusTooManyRequests:
		return retryAfter(resp.Header.Get("Retry-After")), nil
	default:
		return a.config.Interval, problem(resp.StatusCode, body)
	}
	var claimed claimedJob
	if err := json.Unmarshal(body, &claimed); err != nil || claimed.Job.ID == "" || claimed.Lease == "" {
		return a.config.Interval, errors.New("the server answered a job without an id or a lease")
	}
	return 0, a.runJob(ctx, &claimed)
}

func retryAfter(header string) time.Duration {
	seconds, err := strconv.Atoi(strings.TrimSpace(header))
	if err != nil || seconds <= 0 {
		return 5 * time.Second
	}
	return time.Duration(seconds) * time.Second
}

func (a *Agent) runJob(ctx context.Context, claimed *claimedJob) error {
	job := claimed.Job
	label := "job " + job.ID
	if job.Kind == "apply" {
		defer a.requestScan()
	}
	if job.Kind == "inspect" || job.Kind == "reboot" {
		return a.runVersionless(ctx, claimed)
	}
	a.logf(label, "%s version %s", job.Kind, job.VersionID)
	if job.Kind != "apply" && job.Kind != "check" {
		a.logf(label, "not run: this agent does not know the job kind %q", job.Kind)
		return a.finishJob(ctx, claimed, nil, "this agent does not know the job kind "+job.Kind, nil, "")
	}
	if err := a.verifyJob(claimed); err != nil {
		a.logf(label, "not run: %v", err)
		return a.finishJob(ctx, claimed, nil, err.Error(), nil, "")
	}
	script, signed, err := a.fetchJob(ctx, claimed)
	if errors.Is(err, errLeaseLost) {
		return err
	}
	if err != nil {
		a.logf(label, "not run: %v", err)
		return a.finishJob(ctx, claimed, nil, err.Error(), nil, "")
	}
	statusFile, err := a.statusFile(job.ID)
	if err != nil {
		return a.finishJob(ctx, claimed, nil, err.Error(), nil, "")
	}
	defer os.Remove(statusFile)
	steps := &stepReader{path: statusFile, sent: map[int]bool{}}
	reporting, stop := a.reportProgress(claimed, steps)
	code, logPath, runErr := a.executeWith(
		signed.Playbook, signed.Version, script, "job-"+job.Kind, job.Kind == "check",
		[]string{"SCRIPTSH_STATUS_FILE=" + statusFile},
	)
	stop()
	if errors.Is(reporting(), errLeaseLost) {
		a.logf(label, "finished (exit %d) but %v", code, errLeaseLost)
		return errLeaseLost
	}
	a.logf(label, "finished (exit %d)", code)
	if runErr != nil {
		return a.finishJob(ctx, claimed, nil, runErr.Error(), steps.unsent(), logPath)
	}
	return a.finishJob(ctx, claimed, &code, "", steps.unsent(), logPath)
}

func (a *Agent) verifyJob(claimed *claimedJob) error {
	if claimed.Signature == "" {
		return errors.New("the job is not signed")
	}
	signed, err := minisign.VerifyJob(a.key, claimed.Signature)
	if err != nil {
		return fmt.Errorf("the job's signature does not verify: %w", err)
	}
	a.saving.Lock()
	machine := a.state.MachineID
	a.saving.Unlock()
	job := claimed.Job
	switch {
	case signed.ParamsSHA256 != "":
		return errors.New("the job is signed as one without a version, and this one has one")
	case signed.Job != job.ID:
		return fmt.Errorf("the job's signature is for job %s", signed.Job)
	case signed.Machine != machine:
		return fmt.Errorf("the job is signed for machine %s, and this is %s", signed.Machine, machine)
	case signed.Kind != job.Kind:
		return fmt.Errorf("the job is signed as %s, not %s", signed.Kind, job.Kind)
	case signed.Version != job.VersionID:
		return fmt.Errorf("the job is signed for version %s, not %s", signed.Version, job.VersionID)
	case !a.config.Now().Before(time.Unix(signed.NotAfter, 0).Add(jobClockSkew)):
		return fmt.Errorf("the job's signature expired at %s", time.Unix(signed.NotAfter, 0).UTC().Format(time.RFC3339))
	}
	return nil
}

func (a *Agent) fetchJob(ctx context.Context, claimed *claimedJob) ([]byte, minisign.Signature, error) {
	version := url.PathEscape(claimed.Job.VersionID)
	script, err := a.pullFinal(ctx, claimed, "/pull/"+version)
	if err != nil {
		return nil, minisign.Signature{}, err
	}
	signature, err := a.pullFinal(ctx, claimed, "/pull/"+version+"/signature")
	if err != nil {
		return nil, minisign.Signature{}, err
	}
	signed, err := minisign.Verify(a.key, script, string(signature))
	if err != nil {
		return nil, minisign.Signature{}, fmt.Errorf("the signature does not verify: %w", err)
	}
	if signed.Version != claimed.Job.VersionID {
		return nil, minisign.Signature{}, fmt.Errorf("the signature is for version %s, not %s", signed.Version, claimed.Job.VersionID)
	}
	return script, signed, nil
}

func (a *Agent) pullFinal(ctx context.Context, claimed *claimedJob, path string) ([]byte, error) {
	deadline := a.config.Now().Add(jobRetryFor)
	for {
		status, body, _, err := a.get(ctx, path, "")
		switch {
		case err == nil && status == http.StatusOK:
			return body, nil
		case err == nil && isFinal(status):
			return nil, finalPull{status, comment(body)}
		}
		if err == nil {
			err = finalPull{status, comment(body)}
		}
		if !a.config.Now().Before(deadline) {
			return nil, err
		}
		if progressErr := a.sendProgress(ctx, claimed, nil); errors.Is(progressErr, errLeaseLost) {
			return nil, errLeaseLost
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(transientPause):
		}
	}
}

func isFinal(status int) bool {
	switch status {
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusGone:
		return true
	}
	return false
}

func (a *Agent) statusFile(jobID string) (string, error) {
	dir, err := filepath.Abs(a.store.path("jobs"))
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	path := filepath.Join(dir, url.PathEscape(jobID)+".status")
	return path, os.WriteFile(path, nil, 0o600)
}

type stepReader struct {
	mu   sync.Mutex
	path string
	sent map[int]bool
}

func (r *stepReader) unsent() []runreport.Step {
	r.mu.Lock()
	defer r.mu.Unlock()
	file, err := os.Open(r.path)
	if err != nil {
		return nil
	}
	defer file.Close()
	var lines []runreport.Step
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		step, ok := runreport.ParseStep(scanner.Text())
		if !ok || r.sent[step.Index] {
			continue
		}
		r.sent[step.Index] = true
		lines = append(lines, step)
	}
	return lines
}

func (a *Agent) reportProgress(claimed *claimedJob, steps *stepReader) (func() error, func()) {
	done := make(chan struct{})
	finished := make(chan struct{})
	var lost error
	go func() {
		defer close(finished)
		ticker := time.NewTicker(jobProgressEvery)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				err := a.sendProgress(context.Background(), claimed, steps.unsent())
				if errors.Is(err, errLeaseLost) {
					lost = err
					return
				}
				if err != nil {
					a.logf("job "+claimed.Job.ID, "progress: %v", err)
				}
			}
		}
	}()
	stop := func() {
		close(done)
		<-finished
	}
	return func() error { return lost }, stop
}

func (a *Agent) sendProgress(ctx context.Context, claimed *claimedJob, steps []runreport.Step) error {
	if steps == nil {
		steps = []runreport.Step{}
	}
	return a.jobPost(ctx, claimed, "progress", map[string]any{"lease": claimed.Lease, "steps": steps})
}

func (a *Agent) finishJob(
	ctx context.Context, claimed *claimedJob, code *int, failure string, steps []runreport.Step, logPath string,
) error {
	return a.finishWith(ctx, claimed, code, failure, steps, logPath, nil)
}

func (a *Agent) finishWith(
	ctx context.Context, claimed *claimedJob, code *int, failure string, steps []runreport.Step, logPath string,
	extra map[string]any,
) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), finishTimeout)
	defer cancel()
	if steps == nil {
		steps = []runreport.Step{}
	}
	body := map[string]any{"lease": claimed.Lease, "steps": steps}
	for key, value := range extra {
		body[key] = value
	}
	if code != nil {
		body["exit_code"] = *code
	} else {
		if len(failure) > errorTextLimit {
			failure = failure[:errorTextLimit]
		}
		body["error"] = failure
	}
	if tail := logTail(logPath); tail != "" {
		body["log"] = tail
	}
	err := a.jobPost(ctx, claimed, "finish", body)
	var refused unprocessable
	if errors.As(err, &refused) && body["log"] != nil {
		delete(body, "log")
		err = a.jobPost(ctx, claimed, "finish", body)
	}
	return err
}

func logTail(path string) string {
	if path == "" {
		return ""
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	if len(data) > logTailBytes {
		data = data[len(data)-logTailBytes:]
	}
	return strings.ToValidUTF8(string(data), "�")
}

type unprocessable struct{ error }

func (a *Agent) jobPost(ctx context.Context, claimed *claimedJob, action string, body any) error {
	address := a.config.Server + "/api/v1/agent/jobs/" + url.PathEscape(claimed.Job.ID) + "/" + action
	status, answer, err := post(ctx, a.config.HTTP, address, a.bearer, body)
	switch {
	case err != nil:
		return fmt.Errorf("cannot reach %s: %w", a.config.Server, err)
	case status == http.StatusNoContent:
		return nil
	case status == http.StatusConflict:
		return errLeaseLost
	case status == http.StatusUnauthorized:
		return ErrNotEnrolled
	case status == http.StatusUnprocessableEntity:
		return unprocessable{problem(status, answer)}
	default:
		return problem(status, answer)
	}
}

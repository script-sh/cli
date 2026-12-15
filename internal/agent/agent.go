package agent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/script-sh/cli/internal/api"
	"github.com/script-sh/cli/internal/config"
	"github.com/script-sh/cli/internal/facts"
	"github.com/script-sh/cli/internal/inventory"
	"github.com/script-sh/cli/internal/metrics"
	"github.com/script-sh/cli/internal/minisign"
)

const maxScriptBytes = 16 << 20

type Variable struct {
	Name  string
	Value string
}

type Config struct {
	Server     string
	Insecure   bool
	Token      string
	Playbooks  []string
	Interval   time.Duration
	Heartbeat  time.Duration
	RetryAfter time.Duration
	CheckEvery time.Duration
	FixDrift   bool
	StateDir   string
	PublicKey  string
	Variables  []Variable
	Bash       string
	Log        io.Writer
	HTTP       *http.Client
	Now        func() time.Time
	Facts      func(context.Context, int) facts.Facts
	Metrics    *metrics.Sampler
	Boot       func() (string, time.Time)
	Inventory  func(context.Context) inventory.Document
	ScanRoots  []string
	ScanDelay  time.Duration
	Inspect    func(context.Context, string, json.RawMessage) ([]byte, error)
	Reboot     func() error
	CanReboot  func() bool
	LiveEvery  time.Duration
}

type Agent struct {
	config  Config
	store   store
	state   *State
	key     minisign.PublicKey
	running sync.Mutex
	saving  sync.Mutex
	logging sync.Mutex
	bearer  string

	factsSchema     atomic.Int32
	scanNow         chan struct{}
	scanUnsupported atomic.Bool
	metricsSentAt   time.Time
	rebootHold      atomic.Int64
	liveUntil       atomic.Int64
	liveWake        chan struct{}
}

var playbookID = regexp.MustCompile(`^[0-9a-fA-F-]{36}$`)

func Open(ctx context.Context, config Config) (*Agent, func(), error) {
	for _, id := range config.Playbooks {
		if !playbookID.MatchString(id) {
			return nil, nil, fmt.Errorf("%q is not a playbook id", id)
		}
	}
	config.Server = strings.TrimRight(config.Server, "/")
	if err := api.CheckServer(config.Server, config.Insecure); err != nil {
		return nil, nil, err
	}
	if config.Bash == "" {
		config.Bash = "bash"
	}
	if config.HTTP == nil {
		config.HTTP = &http.Client{Timeout: 60 * time.Second}
	}
	if config.Now == nil {
		config.Now = time.Now
	}
	if config.Heartbeat <= 0 {
		config.Heartbeat = DefaultHeartbeat
	}
	if config.Facts == nil {
		collector := facts.NewCollector(facts.System())
		config.Facts = collector.Collect
	}
	if config.Metrics == nil {
		config.Metrics = metrics.NewSampler(metrics.System())
	}
	if config.Inventory == nil {
		config.Inventory = inventory.System(config.ScanRoots).Scan
	}
	if config.ScanDelay <= 0 {
		config.ScanDelay = defaultScanIn
	}
	if config.Inspect == nil {
		config.Inspect = systemInspect
	}
	if config.Reboot == nil {
		config.Reboot = systemReboot
	}
	if config.CanReboot == nil {
		config.CanReboot = systemCanReboot
	}
	if config.LiveEvery <= 0 {
		config.LiveEvery = defaultLiveEvery
	}
	if config.Boot == nil {
		config.Boot = metrics.System().Boot
	}
	agent := &Agent{config: config, store: store{dir: config.StateDir}, scanNow: make(chan struct{}, 1), liveWake: make(chan struct{}, 1)}
	release, err := agent.store.lock()
	if err != nil {
		return nil, nil, err
	}
	if agent.state, err = agent.store.load(); err != nil {
		release()
		return nil, nil, err
	}
	if len(config.Playbooks) == 0 && agent.state.Credential == "" {
		release()
		return nil, nil, errors.New("no playbooks to follow: pass --playbook <id>, or enrol the machine to take jobs")
	}
	switch {
	case agent.state.Credential != "":
		agent.bearer = agent.state.Credential
	case strings.HasPrefix(config.Token, "ssmt_"):
		agent.bearer = config.Token
	default:
		release()
		return nil, nil, errors.New("the agent is not enrolled and has no machine token: run scriptsh agent enroll, or pass --token-file")
	}
	if err := agent.pinKey(ctx); err != nil {
		release()
		return nil, nil, err
	}
	for _, id := range config.Playbooks {
		if agent.state.Playbooks[id] == nil {
			agent.state.Playbooks[id] = &Followed{}
		}
	}
	return agent, release, agent.save()
}

func (a *Agent) logf(playbook, format string, args ...any) {
	a.logging.Lock()
	defer a.logging.Unlock()
	if playbook == "" {
		fmt.Fprintf(a.config.Log, format+"\n", args...)
		return
	}
	fmt.Fprintf(a.config.Log, "%s: "+format+"\n", append([]any{playbook}, args...)...)
}

func (a *Agent) save() error {
	a.saving.Lock()
	defer a.saving.Unlock()
	return a.store.save(a.state)
}

func (a *Agent) snapshot(id string) *Followed {
	a.saving.Lock()
	defer a.saving.Unlock()
	copied := *a.state.Playbooks[id]
	return &copied
}

func (a *Agent) commit(id string, followed *Followed) error {
	a.saving.Lock()
	defer a.saving.Unlock()
	copied := *followed
	a.state.Playbooks[id] = &copied
	return a.store.save(a.state)
}

func (a *Agent) pinKey(ctx context.Context) error {
	if a.state.Server != "" && a.state.Server != a.config.Server {
		return fmt.Errorf("the state in %s belongs to %s, not %s", a.config.StateDir, a.state.Server, a.config.Server)
	}
	a.state.Server = a.config.Server
	text := a.config.PublicKey
	if text == "" {
		text = a.state.PublicKey
	}
	if text == "" {
		served, err := a.servedKey(ctx)
		if err != nil {
			return err
		}
		text = served
		key, err := minisign.ParsePublicKey(text)
		if err != nil {
			return err
		}
		a.logf("", "pinned the signing key %s of %s", key.IDString(), a.config.Server)
	}
	key, err := minisign.ParsePublicKey(text)
	if err != nil {
		return err
	}
	if a.state.PublicKey != "" && a.state.PublicKey != text {
		pinned, _ := minisign.ParsePublicKey(a.state.PublicKey)
		return fmt.Errorf("--public-key is %s, and the state pins %s; to switch, run: scriptsh agent pin --replace", key.IDString(), pinned.IDString())
	}
	a.key = key
	a.state.PublicKey = text
	return nil
}

func (a *Agent) servedKey(ctx context.Context) (string, error) {
	served, err := api.New(a.config.Server, config.Dir{}).SigningKey(ctx)
	if err != nil {
		return "", err
	}
	if !served.Enabled || served.PublicKey == nil {
		return "", errors.New("this server does not sign scripts, and the agent runs nothing unsigned")
	}
	return *served.PublicKey, nil
}

func (a *Agent) get(ctx context.Context, path, etag string) (int, []byte, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.config.Server+path, nil)
	if err != nil {
		return 0, nil, "", err
	}
	req.Header.Set("User-Agent", api.UserAgent()+" agent")
	req.Header.Set("Authorization", "Bearer "+a.bearer)
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	resp, err := a.config.HTTP.Do(req)
	if err != nil {
		return 0, nil, "", fmt.Errorf("cannot reach %s: %w", a.config.Server, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxScriptBytes+1))
	if err != nil {
		return 0, nil, "", err
	}
	if len(body) > maxScriptBytes {
		return 0, nil, "", errors.New("the script is larger than 16 MiB")
	}
	return resp.StatusCode, body, resp.Header.Get("ETag"), nil
}

func comment(body []byte) string {
	return strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(string(body)), "#"))
}

func (a *Agent) Pass(ctx context.Context) error {
	if err := a.Heartbeat(ctx); err != nil {
		a.logf("", "heartbeat: %v", err)
	}
	var wait sync.WaitGroup
	errs := make([]error, len(a.config.Playbooks))
	for i, id := range a.config.Playbooks {
		wait.Add(1)
		go func() {
			defer wait.Done()
			errs[i] = a.tick(ctx, id)
		}()
	}
	wait.Wait()
	if a.enrolled() {
		if _, err := a.nextJob(ctx, 0); err != nil && !errors.Is(err, errNoJobChannel) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (a *Agent) Loop(ctx context.Context) {
	var wait sync.WaitGroup
	if a.enrolled() {
		wait.Add(1)
		go func() {
			defer wait.Done()
			a.jobLoop(ctx)
		}()
	}
	if a.state.Credential != "" {
		wait.Add(1)
		go func() {
			defer wait.Done()
			for {
				if err := a.Heartbeat(ctx); err != nil && ctx.Err() == nil {
					a.logf("", "heartbeat: %v", err)
				}
				select {
				case <-ctx.Done():
					return
				case <-time.After(jittered(a.config.Heartbeat)):
				}
			}
		}()
		wait.Add(1)
		go func() {
			defer wait.Done()
			a.config.Metrics.Run(ctx, sampleEvery)
		}()
		wait.Add(1)
		go func() {
			defer wait.Done()
			a.scanLoop(ctx)
		}()
		wait.Add(1)
		go func() {
			defer wait.Done()
			a.liveLoop(ctx)
		}()
	}
	for _, id := range a.config.Playbooks {
		wait.Add(1)
		go func() {
			defer wait.Done()
			for {
				if err := a.tick(ctx, id); err != nil && ctx.Err() == nil {
					a.logf(id, "%v", err)
				}
				jitter := time.Duration((rand.Float64()*0.2 - 0.1) * float64(a.config.Interval))
				select {
				case <-ctx.Done():
					return
				case <-time.After(a.config.Interval + jitter):
				}
			}
		}()
	}
	wait.Wait()
}

func jittered(base time.Duration) time.Duration {
	return base + time.Duration((rand.Float64()*0.2-0.1)*float64(base))
}

func (a *Agent) tick(ctx context.Context, id string) error {
	followed := a.snapshot(id)
	status, body, etag, err := a.get(ctx, "/pull/"+url.PathEscape(id), followed.ETag)
	if err != nil {
		return err
	}
	now := a.config.Now()
	switch status {
	case http.StatusNotModified:
		followed.SeenAt = now
		return a.between(id, followed, now)
	case http.StatusOK:
	case http.StatusNotFound:
		return fmt.Errorf("404 %s (is the latest link on, and is the playbook in the token's scope?)", comment(body))
	default:
		return fmt.Errorf("%d %s", status, comment(body))
	}
	_, signature, _, err := a.get(ctx, "/pull/"+url.PathEscape(id)+"/signature", "")
	if err != nil {
		return err
	}
	signed, err := minisign.Verify(a.key, body, string(signature))
	if err == nil && signed.Playbook != strings.ToLower(id) {
		err = fmt.Errorf("the script is signed for playbook %s", signed.Playbook)
	}
	if err != nil {
		followed.Problem = "refused: " + err.Error()
		_ = a.commit(id, followed)
		return fmt.Errorf("refusing version (ETag %s): %w", etag, err)
	}
	switch {
	case signed.Number < followed.Number:
		if followed.Held != signed.Version {
			a.logf(id, "held: the latest link serves version %s (number %d), older than %s (number %d) applied here; keeping that one", signed.Version, signed.Number, followed.Version, followed.Number)
		}
		followed.ETag, followed.Held, followed.SeenAt = etag, signed.Version, now
		return a.between(id, followed, now)
	case signed.Version == followed.Version && signed.SHA256 == followed.SHA256:
		followed.ETag, followed.Held, followed.SeenAt, followed.Problem = etag, "", now, ""
		return a.between(id, followed, now)
	}
	if err := a.store.keepScript(id, body, string(signature)); err != nil {
		return err
	}
	followed.ETag, followed.Version, followed.Number, followed.SHA256, followed.Held = etag, signed.Version, signed.Number, signed.SHA256, ""
	followed.SeenAt, followed.Check, followed.CheckedAt, followed.Problem = now, "", time.Time{}, ""
	a.logf(id, "new version %s (number %d)", signed.Version, signed.Number)
	return a.apply(id, followed, body)
}

func (a *Agent) between(id string, followed *Followed, now time.Time) error {
	switch {
	case followed.Result == "failed" && now.Sub(followed.RanAt) >= a.config.RetryAfter:
		script, err := a.verifiedKept(id, followed)
		if err != nil {
			return err
		}
		a.logf(id, "retrying version %s", followed.Version)
		return a.apply(id, followed, script)
	case a.config.CheckEvery > 0 && followed.Result == "ok" && now.Sub(lastOf(followed.RanAt, followed.CheckedAt)) >= a.config.CheckEvery:
		script, err := a.verifiedKept(id, followed)
		if err != nil {
			return err
		}
		return a.check(id, followed, script)
	default:
		return a.commit(id, followed)
	}
}

func lastOf(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

func (a *Agent) verifiedKept(id string, followed *Followed) ([]byte, error) {
	script, signature, err := a.store.keptScript(id)
	if err != nil {
		return nil, fmt.Errorf("the kept script is missing: %w", err)
	}
	signed, err := minisign.Verify(a.key, script, signature)
	if err == nil && (signed.SHA256 != followed.SHA256 || signed.Playbook != strings.ToLower(id)) {
		err = errors.New("it is not the version this playbook applied")
	}
	if err != nil {
		return nil, fmt.Errorf("the kept script does not verify; it waits for the next version: %v", err)
	}
	return script, nil
}

func (a *Agent) apply(id string, followed *Followed, script []byte) error {
	code, err := a.execute(id, followed.Version, script, "run", false)
	followed.RanAt, followed.ExitCode = a.config.Now(), code
	if err != nil || code != 0 {
		followed.Result = "failed"
		if err != nil {
			followed.Problem = err.Error()
		}
		a.logf(id, "version %s failed (exit %d); retried on a new version or after %s", followed.Version, code, a.config.RetryAfter)
		if saveErr := a.commit(id, followed); saveErr != nil {
			return saveErr
		}
		return fmt.Errorf("version %s failed (exit %d)", followed.Version, code)
	}
	followed.Result = "ok"
	a.logf(id, "version %s applied", followed.Version)
	return a.commit(id, followed)
}

func (a *Agent) check(id string, followed *Followed, script []byte) error {
	code, err := a.execute(id, followed.Version, script, "check", true)
	followed.CheckedAt = a.config.Now()
	switch {
	case err == nil && code == 0:
		followed.Check = "clean"
		a.logf(id, "check: clean")
	case err == nil && code == 3:
		followed.Check = "drift"
		if a.config.FixDrift {
			a.logf(id, "check: drift; applying version %s again (--fix-drift)", followed.Version)
			return a.apply(id, followed, script)
		}
		a.logf(id, "check: drift (left as it is; --fix-drift would apply)")
	default:
		followed.Check = "failed"
		a.logf(id, "check failed (exit %d)", code)
	}
	return a.commit(id, followed)
}

func (a *Agent) environment(check bool, extra []string) []string {
	var env []string
	for _, entry := range os.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		if !strings.HasPrefix(name, "SCRIPTSH_") {
			env = append(env, entry)
		}
	}
	for _, variable := range a.config.Variables {
		env = append(env, variable.Name+"="+variable.Value)
	}
	if check {
		env = append(env, "SCRIPTSH_CHECK=1")
	}
	return append(env, extra...)
}

func (a *Agent) execute(id, version string, script []byte, kind string, check bool) (int, error) {
	code, _, err := a.executeWith(id, version, script, kind, check, nil)
	return code, err
}

func (a *Agent) executeWith(id, version string, script []byte, kind string, check bool, extra []string) (int, string, error) {
	a.running.Lock()
	defer a.running.Unlock()
	logFile, err := a.store.newLog(id, kind, a.config.Now())
	if err != nil {
		return -1, "", err
	}
	defer logFile.Close()
	report, err := a.store.newReport()
	if err != nil {
		return -1, logFile.Name(), err
	}
	defer os.Remove(report)
	code, err := a.runLogged(id, script, check, append(extra, "SCRIPTSH_REPORT_FILE="+report), logFile)
	if err == nil {
		a.sendReport(id, version, report)
	}
	return code, logFile.Name(), err
}

func (a *Agent) runLogged(id string, script []byte, check bool, extra []string, logFile *os.File) (int, error) {
	cmd := exec.Command(a.config.Bash, "-s")
	cmd.Stdin = bytes.NewReader(script)
	cmd.Env = a.environment(check, extra)
	cmd.Stdout = logFile
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return -1, err
	}
	if err := cmd.Start(); err != nil {
		return -1, err
	}
	scanner := bufio.NewScanner(stderr)
	scanner.Buffer(make([]byte, 64*1024), 1<<20)
	for scanner.Scan() {
		line := scanner.Text()
		fmt.Fprintln(logFile, line)
		if label, ok := strings.CutPrefix(line, "script.sh: "); ok {
			a.logf(id, "%s", label)
		}
	}
	err = cmd.Wait()
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode(), nil
	}
	if err != nil {
		return -1, err
	}
	return 0, nil
}

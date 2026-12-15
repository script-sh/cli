package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"time"

	"github.com/script-sh/cli/internal/inspect"
	"github.com/script-sh/cli/internal/minisign"
)

var rebootAckWait = 2 * time.Second

const (
	rebootHold      = 10 * time.Minute
	commandTimeout  = 25 * time.Second
	commandMaxBytes = 4 << 20
)

type versionless struct {
	Inspection string `json:"inspection"`
}

func (a *Agent) verifyVersionless(claimed *claimedJob) (minisign.JobSignature, error) {
	if claimed.Signature == "" {
		return minisign.JobSignature{}, errors.New("the job is not signed")
	}
	signed, err := minisign.VerifyJob(a.key, claimed.Signature)
	if err != nil {
		return minisign.JobSignature{}, fmt.Errorf("the job's signature does not verify: %w", err)
	}
	a.saving.Lock()
	machine := a.state.MachineID
	a.saving.Unlock()
	job := claimed.Job
	sum := sha256.Sum256([]byte(job.Params))
	switch {
	case signed.ParamsSHA256 == "":
		return minisign.JobSignature{}, errors.New("the job has no version and its signature is for one that has")
	case signed.Job != job.ID:
		return minisign.JobSignature{}, fmt.Errorf("the job's signature is for job %s", signed.Job)
	case signed.Machine != machine:
		return minisign.JobSignature{}, fmt.Errorf("the job is signed for machine %s, and this is %s", signed.Machine, machine)
	case signed.Kind != job.Kind:
		return minisign.JobSignature{}, fmt.Errorf("the job is signed as %s, not %s", signed.Kind, job.Kind)
	case hex.EncodeToString(sum[:]) != signed.ParamsSHA256:
		return minisign.JobSignature{}, errors.New("the parameters are not the ones that were signed")
	case !a.config.Now().Before(time.Unix(signed.NotAfter, 0).Add(jobClockSkew)):
		return minisign.JobSignature{}, fmt.Errorf("the job's signature expired at %s", time.Unix(signed.NotAfter, 0).UTC().Format(time.RFC3339))
	}
	return signed, nil
}

func (a *Agent) runVersionless(ctx context.Context, claimed *claimedJob) error {
	job := claimed.Job
	label := "job " + job.ID
	if claimed.Job.VersionID != "" {
		a.logf(label, "not run: a %s job carries no version", job.Kind)
		return a.finishJob(ctx, claimed, nil, "a "+job.Kind+" job carries no version", nil, "")
	}
	if _, err := a.verifyVersionless(claimed); err != nil {
		a.logf(label, "not run: %v", err)
		return a.finishJob(ctx, claimed, nil, err.Error(), nil, "")
	}
	if job.Kind == "reboot" {
		return a.reboot(ctx, claimed)
	}
	return a.inspect(ctx, claimed)
}

func (a *Agent) inspect(ctx context.Context, claimed *claimedJob) error {
	job := claimed.Job
	label := "job " + job.ID
	var named versionless
	if err := json.Unmarshal([]byte(job.Params), &named); err != nil || named.Inspection == "" {
		a.logf(label, "not run: the parameters name no inspection")
		return a.finishJob(ctx, claimed, nil, "the parameters name no inspection", nil, "")
	}
	a.logf(label, "inspect %s", named.Inspection)
	params := json.RawMessage(job.Params)
	result, err := a.config.Inspect(ctx, named.Inspection, withoutName(params))
	if err != nil {
		a.logf(label, "not run: %v", err)
		return a.finishJob(ctx, claimed, nil, err.Error(), nil, "")
	}
	zero := 0
	return a.finishWith(ctx, claimed, &zero, "", nil, "", map[string]any{"result": json.RawMessage(result)})
}

func withoutName(params json.RawMessage) json.RawMessage {
	var all map[string]json.RawMessage
	if json.Unmarshal(params, &all) != nil {
		return params
	}
	delete(all, "inspection")
	rest, err := json.Marshal(all)
	if err != nil {
		return params
	}
	return rest
}

func (a *Agent) reboot(ctx context.Context, claimed *claimedJob) error {
	label := "job " + claimed.Job.ID
	if !a.config.CanReboot() {
		a.logf(label, "not run: this agent cannot reboot the machine (it needs root and systemctl or reboot)")
		return a.finishJob(ctx, claimed, nil, "this agent cannot reboot the machine: it needs root", nil, "")
	}
	zero := 0
	if err := a.finishWith(ctx, claimed, &zero, "", nil, "", map[string]any{"rebooting": true}); err != nil {
		return err
	}
	a.rebootHold.Store(a.config.Now().Add(rebootHold).UnixNano())
	a.logf(label, "rebooting in %s", rebootAckWait)
	go func() {
		time.Sleep(rebootAckWait)
		if err := a.config.Reboot(); err != nil {
			a.logf(label, "the reboot command failed: %v", err)
		}
	}()
	return nil
}

func (a *Agent) heldForReboot() time.Duration {
	until := time.Unix(0, a.rebootHold.Load())
	if remaining := until.Sub(a.config.Now()); remaining > 0 {
		return remaining
	}
	return 0
}

type capped struct {
	buffer bytes.Buffer
	over   bool
}

func (c *capped) Write(data []byte) (int, error) {
	room := commandMaxBytes - c.buffer.Len()
	if len(data) > room {
		c.over = true
		data = data[:max(room, 0)]
	}
	c.buffer.Write(data)
	return len(data), nil
}

func systemCommand(ctx context.Context, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()
	command := exec.CommandContext(ctx, name, args...)
	var out capped
	command.Stdout = &out
	if err := command.Run(); err != nil {
		return nil, err
	}
	return out.buffer.Bytes(), nil
}

func systemSleep(ctx context.Context, seconds int) {
	select {
	case <-ctx.Done():
	case <-time.After(time.Duration(seconds) * time.Second):
	}
}

func systemInspect(ctx context.Context, name string, params json.RawMessage) ([]byte, error) {
	return inspect.Run(ctx, inspect.Host{Root: "/", Sleep: systemSleep, Command: systemCommand}, name, params)
}

func systemCanReboot() bool {
	if os.Geteuid() != 0 {
		return false
	}
	for _, name := range []string{"systemctl", "reboot"} {
		if _, err := exec.LookPath(name); err == nil {
			return true
		}
	}
	return false
}

func systemReboot() error {
	if path, err := exec.LookPath("systemctl"); err == nil {
		return exec.Command(path, "reboot").Run()
	}
	return exec.Command("reboot").Run()
}

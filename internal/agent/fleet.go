package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/script-sh/cli/internal/api"
	"github.com/script-sh/cli/internal/facts"
	"github.com/script-sh/cli/internal/metrics"
)

const factsEvery = 6 * time.Hour

var ErrNotEnrolled = errors.New("this machine is not enrolled any more (revoked, or its token was): run scriptsh agent enroll again")

type Enrolment struct {
	Server   string
	Token    string
	Name     string
	Labels   []string
	StateDir string
	Replace  bool
	HTTP     *http.Client
	Facts    func(context.Context) facts.Facts
	Now      func() time.Time
}

func post(ctx context.Context, client *http.Client, url, bearer string, body any) (int, []byte, error) {
	encoded, err := json.Marshal(body)
	if err != nil {
		return 0, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(encoded))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", api.UserAgent()+" agent")
	req.Header.Set("Authorization", "Bearer "+bearer)
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	answer, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, answer, err
}

func problem(status int, body []byte) error {
	var envelope struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &envelope) == nil && envelope.Error.Message != "" {
		return fmt.Errorf("%s (%s)", envelope.Error.Message, envelope.Error.Code)
	}
	return fmt.Errorf("the server answered %d", status)
}

func Enrol(ctx context.Context, e Enrolment) (string, error) {
	if !strings.HasPrefix(e.Token, "ssmt_") {
		return "", errors.New("enrolment needs a machine token (ssmt_…)")
	}
	if e.HTTP == nil {
		e.HTTP = &http.Client{Timeout: 60 * time.Second}
	}
	if e.Now == nil {
		e.Now = time.Now
	}
	if e.Facts == nil {
		e.Facts = func(ctx context.Context) facts.Facts { return facts.Collect(ctx, facts.System()) }
	}
	s := store{dir: e.StateDir}
	release, err := s.lock()
	if err != nil {
		return "", err
	}
	defer release()
	state, err := s.load()
	if err != nil {
		return "", err
	}
	if state.Credential != "" && !e.Replace {
		return "", fmt.Errorf("already enrolled as machine %s; pass --replace to enrol again", state.MachineID)
	}
	server := strings.TrimRight(e.Server, "/")
	if state.Server != "" && state.Server != server {
		return "", fmt.Errorf("the state in %s belongs to %s", e.StateDir, state.Server)
	}
	collected := e.Facts(ctx)
	labels := e.Labels
	if labels == nil {
		labels = []string{}
	}
	status, body, err := post(ctx, e.HTTP, server+"/api/v1/agent/enroll", e.Token, map[string]any{
		"name":          e.Name,
		"labels":        labels,
		"agent_version": api.BuildVersion,
		"facts":         collected,
	})
	if err != nil {
		return "", fmt.Errorf("cannot reach %s: %w", server, err)
	}
	if status != http.StatusCreated {
		return "", problem(status, body)
	}
	var enrolled struct {
		MachineID  string `json:"machine_id"`
		Credential string `json:"credential"`
	}
	if err := json.Unmarshal(body, &enrolled); err != nil || enrolled.Credential == "" {
		return "", errors.New("the server answered the enrolment without a credential")
	}
	state.Server = server
	state.MachineID = enrolled.MachineID
	state.MachineName = e.Name
	state.Credential = enrolled.Credential
	state.FactsHash = collected.Hash()
	state.FactsSentAt = e.Now()
	return enrolled.MachineID, s.save(state)
}

const (
	DefaultHeartbeat = 30 * time.Second
	sampleEvery      = 5 * time.Second
	protocolVersion  = 2
)

var capabilities = []string{"metrics", "inventory", "inspect", "reboot"}

type heartbeatAnswer struct {
	FactsSchema int        `json:"facts_schema"`
	Scan        bool       `json:"scan"`
	LiveUntil   *time.Time `json:"live_until"`
}

func (a *Agent) Heartbeat(ctx context.Context) error {
	a.saving.Lock()
	credential, sentHash, sentAt := a.state.Credential, a.state.FactsHash, a.state.FactsSentAt
	a.saving.Unlock()
	if credential == "" {
		return nil
	}
	now := a.config.Now()
	schema := int(a.factsSchema.Load())
	if schema == 0 {
		schema = 1
	}
	collected := a.config.Facts(ctx, schema)
	hash := collected.Hash()
	bootID, bootTime := a.config.Boot()
	body := map[string]any{
		"agent_version":     api.BuildVersion,
		"protocol":          protocolVersion,
		"heartbeat_seconds": int(a.config.Heartbeat.Seconds()),
		"capabilities":      capabilities,
	}
	if bootID != "" {
		body["boot_id"] = bootID
	}
	if !bootTime.IsZero() {
		body["boot_time"] = bootTime
	}
	aggregate, measuredUntil := a.config.Metrics.Aggregate(a.metricsSentAt, metrics.System().Disks())
	if aggregate != nil {
		body["metrics"] = aggregate
	}
	sending := hash != sentHash || now.Sub(sentAt) >= factsEvery
	if sending {
		body["facts"] = collected
	}
	status, answer, err := post(ctx, a.config.HTTP, a.config.Server+"/api/v1/agent/heartbeat", credential, body)
	switch {
	case err != nil:
		return fmt.Errorf("cannot reach %s: %w", a.config.Server, err)
	case status == http.StatusUnauthorized:
		return ErrNotEnrolled
	case status == http.StatusTooManyRequests:
		return nil
	case status == http.StatusNoContent || status == http.StatusUnprocessableEntity:
		a.factsSchema.Store(1)
		if status != http.StatusNoContent {
			return problem(status, answer)
		}
	case status != http.StatusOK:
		return problem(status, answer)
	}
	if aggregate != nil {
		a.metricsSentAt = measuredUntil
	}
	if status == http.StatusOK {
		var advertised heartbeatAnswer
		if json.Unmarshal(answer, &advertised) == nil && advertised.FactsSchema > 0 {
			a.factsSchema.Store(int32(advertised.FactsSchema))
		}
		if advertised.LiveUntil != nil {
			a.extendLive(*advertised.LiveUntil)
		}
		if advertised.Scan {
			a.scanUnsupported.Store(false)
			a.requestScan()
		}
	}
	if !sending {
		return nil
	}
	a.saving.Lock()
	a.state.FactsHash, a.state.FactsSentAt = hash, now
	a.saving.Unlock()
	return a.save()
}

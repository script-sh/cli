package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

type inspected struct {
	mu     sync.Mutex
	names  []string
	params []string
	result string
	err    error
}

func (i *inspected) run(_ context.Context, name string, params json.RawMessage) ([]byte, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.names = append(i.names, name)
	i.params = append(i.params, string(params))
	if i.err != nil {
		return nil, i.err
	}
	return []byte(i.result), nil
}

func (i *inspected) calls() int {
	i.mu.Lock()
	defer i.mu.Unlock()
	return len(i.names)
}

func (h *harness) passed() *Agent {
	h.t.Helper()
	agent, release, err := Open(context.Background(), h.config)
	if err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(release)
	if err := agent.Pass(context.Background()); err != nil {
		h.t.Fatal(err)
	}
	return agent
}

const topParams = `{"inspection":"top_processes","limit":5}`

func TestAnInspectionRunsWithTheSignedParamsAndPostsItsResultWithExitZero(t *testing.T) {
	h, jobs := enrolledHarness(t)
	fake := &inspected{result: `{"processes":[]}`}
	h.config.Inspect = fake.run
	jobs.queue = []queuedJob{{id: jobID, kind: "inspect", versionless: true, params: topParams}}

	if err := h.pass(); err != nil {
		t.Fatal(err)
	}

	finish := jobs.lastFinish(t)
	if fake.names[0] != "top_processes" || fake.params[0] != `{"limit":5}` {
		t.Fatalf("%v %v", fake.names, fake.params)
	}
	result, _ := json.Marshal(finish["result"])
	if finish["exit_code"] != float64(0) || string(result) != `{"processes":[]}` || finish["lease"] != lease {
		t.Fatalf("%+v", finish)
	}
}

func TestParamsThatAreNotTheSignedBytesRunNothing(t *testing.T) {
	h, jobs := enrolledHarness(t)
	fake := &inspected{result: `{}`}
	h.config.Inspect = fake.run
	jobs.queue = []queuedJob{{
		id: jobID, kind: "inspect", versionless: true, params: topParams,
		sentParams: `{"inspection":"service_log","unit":"ssh"}`,
	}}

	h.pass()

	finish := jobs.lastFinish(t)
	if fake.calls() != 0 {
		t.Fatalf("ran %v", fake.names)
	}
	if _, hasCode := finish["exit_code"]; hasCode || !strings.Contains(fmt.Sprint(finish["error"]), "signed") {
		t.Fatalf("%+v", finish)
	}
}

func TestAVersionedSignatureCannotAuthoriseAJobWithoutAVersion(t *testing.T) {
	h, jobs := enrolledHarness(t)
	fake := &inspected{result: `{}`}
	h.config.Inspect = fake.run
	rebooted := make(chan struct{}, 1)
	h.config.Reboot = func() error { rebooted <- struct{}{}; return nil }
	h.config.CanReboot = func() bool { return true }
	jobs.queue = []queuedJob{{id: jobID, kind: "reboot", versionless: true, params: "{}", asVersioned: true}}

	h.pass()

	select {
	case <-rebooted:
		t.Fatal("rebooted on a signature meant for a version")
	case <-time.After(300 * time.Millisecond):
	}
	finish := jobs.lastFinish(t)
	if _, hasCode := finish["exit_code"]; hasCode || finish["rebooting"] != nil {
		t.Fatalf("%+v", finish)
	}
}

func init() {
	rebootAckWait = 20 * time.Millisecond
}

func TestARebootIsAcknowledgedBeforeItHappensAndTheAgentTakesNoJobWhileItWaits(t *testing.T) {
	h, jobs := enrolledHarness(t)
	order := make(chan string, 4)
	h.config.CanReboot = func() bool { return true }
	h.config.Reboot = func() error {
		jobs.mu.Lock()
		acknowledged := len(jobs.finished) == 1 && jobs.finished[0]["rebooting"] == true
		jobs.mu.Unlock()
		order <- fmt.Sprint("reboot after ack: ", acknowledged)
		return nil
	}
	jobs.queue = []queuedJob{{id: jobID, kind: "reboot", versionless: true, params: "{}"}}

	agent := h.passed()

	select {
	case got := <-order:
		if got != "reboot after ack: true" {
			t.Fatal(got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("never rebooted")
	}
	finish := jobs.lastFinish(t)
	if finish["exit_code"] != float64(0) || finish["rebooting"] != true {
		t.Fatalf("%+v", finish)
	}
	if held := agent.heldForReboot(); held <= 0 || held > rebootHold {
		t.Fatalf("held for %s", held)
	}
}

func TestAnAgentThatCannotRebootSaysSoInsteadOfAcknowledgingOne(t *testing.T) {
	h, jobs := enrolledHarness(t)
	called := false
	h.config.CanReboot = func() bool { return false }
	h.config.Reboot = func() error { called = true; return nil }
	jobs.queue = []queuedJob{{id: jobID, kind: "reboot", versionless: true, params: "{}"}}

	agent := h.passed()

	finish := jobs.lastFinish(t)
	if called || finish["rebooting"] != nil || !strings.Contains(fmt.Sprint(finish["error"]), "root") {
		t.Fatalf("%v %+v", called, finish)
	}
	if agent.heldForReboot() != 0 {
		t.Fatal("held although nothing was acknowledged")
	}
}

func TestAnInspectionTheAgentRefusesIsFinishedWithItsReasonNotWithAnEmptyResult(t *testing.T) {
	h, jobs := enrolledHarness(t)
	fake := &inspected{err: errors.New("limit is between 1 and 30")}
	h.config.Inspect = fake.run
	jobs.queue = []queuedJob{{id: jobID, kind: "inspect", versionless: true, params: `{"inspection":"top_processes","limit":99}`}}

	h.pass()

	finish := jobs.lastFinish(t)
	if _, hasCode := finish["exit_code"]; hasCode || finish["result"] != nil || !strings.Contains(fmt.Sprint(finish["error"]), "limit") {
		t.Fatalf("%+v", finish)
	}
}

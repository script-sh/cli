package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/script-sh/cli/internal/facts"
)

const (
	jobVersion = "0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a60"
	lease      = "lease-1"
)

type queuedJob struct {
	id   string
	kind string
}

type jobServer struct {
	mu        sync.Mutex
	inner     *platform
	noChannel bool
	downFor   int
	queue     []queuedJob
	pullFails []int
	leaseLost bool
	progress  []map[string]any
	finished  []map[string]any
}

func (j *jobServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	j.mu.Lock()
	switch {
	case r.URL.Path == "/api/v1/agent/enroll":
		j.mu.Unlock()
		w.WriteHeader(http.StatusCreated)
		io.WriteString(w, `{"machine_id": "m-1", "credential": "ssmc_issued"}`)
	case r.URL.Path == "/api/v1/agent/heartbeat":
		j.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	case r.URL.Path == "/api/v1/agent/jobs/next":
		defer j.mu.Unlock()
		if j.downFor > 0 {
			j.downFor--
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		if j.noChannel {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if len(j.queue) == 0 {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next := j.queue[0]
		j.queue = j.queue[1:]
		fmt.Fprintf(w, `{"job": {"id": %q, "kind": %q, "version_id": %q, "playbook_id": %q}, "lease": %q}`,
			next.id, next.kind, jobVersion, first, lease)
	case strings.HasPrefix(r.URL.Path, "/api/v1/agent/jobs/"):
		defer j.mu.Unlock()
		var body map[string]any
		json.NewDecoder(r.Body).Decode(&body)
		if strings.HasSuffix(r.URL.Path, "/finish") {
			j.finished = append(j.finished, body)
		} else {
			j.progress = append(j.progress, body)
		}
		if j.leaseLost {
			w.WriteHeader(http.StatusConflict)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	case strings.HasPrefix(r.URL.Path, "/pull/") && !strings.HasSuffix(r.URL.Path, "/signature") && len(j.pullFails) > 0:
		status := j.pullFails[0]
		j.pullFails = j.pullFails[1:]
		j.mu.Unlock()
		w.WriteHeader(status)
		io.WriteString(w, "# refused.\n")
	default:
		j.mu.Unlock()
		j.inner.ServeHTTP(w, r)
	}
}

func enrolledHarness(t *testing.T) (*harness, *jobServer) {
	t.Helper()
	h := newHarness(t)
	jobs := &jobServer{inner: h.platform}
	server := httptest.NewServer(jobs)
	t.Cleanup(server.Close)
	h.config.Server = server.URL
	h.config.Token = ""
	collect := func(context.Context) facts.Facts { return facts.Facts{Schema: 1, Hostname: "web-1"} }
	h.config.Facts = collect
	if _, err := Enrol(context.Background(), Enrolment{
		Server: server.URL, Token: token, Name: "web-1", StateDir: h.config.StateDir, Facts: collect, Now: h.config.Now,
	}); err != nil {
		t.Fatal(err)
	}
	return h, jobs
}

func (j *jobServer) lastFinish(t *testing.T) map[string]any {
	t.Helper()
	j.mu.Lock()
	defer j.mu.Unlock()
	if len(j.finished) != 1 {
		t.Fatalf("finished %d times", len(j.finished))
	}
	return j.finished[0]
}

func TestAJobRunsItsPinnedVersionAndReportsEachStepOnce(t *testing.T) {
	h, jobs := enrolledHarness(t)
	h.platform.publish(jobVersion, jobVersion, fmt.Sprintf(`echo "$SCRIPTSH_CHECK" > %[1]s/check
echo 'step 1 changed 2' >> "$SCRIPTSH_STATUS_FILE"
echo 'step 1 ok 0' >> "$SCRIPTSH_STATUS_FILE"
echo 'mark 2 ran' >> "$SCRIPTSH_STATUS_FILE"
echo 'step 2 ran 1' >> "$SCRIPTSH_STATUS_FILE"
echo printed
exit 3
`, h.work))
	jobs.queue = []queuedJob{{id: "job-1", kind: "check"}}

	if err := h.pass(); err != nil {
		t.Fatal(err)
	}

	finish := jobs.lastFinish(t)
	steps, _ := json.Marshal(finish["steps"])
	if string(steps) != `[{"index":1,"seconds":2,"status":"changed"},{"index":2,"seconds":1,"status":"ran"}]` {
		t.Fatalf("steps %s", steps)
	}
	if finish["exit_code"] != float64(3) || finish["lease"] != lease {
		t.Fatalf("%+v", finish)
	}
	if !strings.Contains(fmt.Sprint(finish["log"]), "printed") {
		t.Fatalf("log %q", finish["log"])
	}
	if got := strings.Join(h.lines("check"), " "); got != "1" {
		t.Fatalf("a check job ran with SCRIPTSH_CHECK=%q", got)
	}
}

func TestAJobOfAKindThisAgentDoesNotKnowRunsNothing(t *testing.T) {
	h, jobs := enrolledHarness(t)
	h.platform.publish(jobVersion, first, h.appending("applied"))
	jobs.queue = []queuedJob{{id: "job-1", kind: "plan"}}

	h.pass()

	if got := h.lines("applied"); got != nil {
		t.Fatalf("a plan job applied %q", got)
	}
	finish := jobs.lastFinish(t)
	if _, hasCode := finish["exit_code"]; hasCode || !strings.Contains(fmt.Sprint(finish["error"]), "plan") {
		t.Fatalf("%+v", finish)
	}
}

func TestASignatureForAnotherVersionRunsNothing(t *testing.T) {
	h, jobs := enrolledHarness(t)
	h.platform.publish(jobVersion, second, h.appending("ran"))
	jobs.queue = []queuedJob{{id: "job-1", kind: "apply"}}

	h.pass()

	if got := h.lines("applied"); got != nil {
		t.Fatalf("applied %q", got)
	}
	finish := jobs.lastFinish(t)
	if _, hasCode := finish["exit_code"]; hasCode || !strings.Contains(fmt.Sprint(finish["error"]), second) {
		t.Fatalf("%+v", finish)
	}
}

func TestAFinalPullRefusalFinishesAndATransientOneIsRetried(t *testing.T) {
	transientPause = time.Millisecond
	t.Cleanup(func() { transientPause = 15 * time.Second })
	for _, c := range []struct {
		fails   []int
		applied string
	}{{[]int{http.StatusGone}, ""}, {[]int{http.StatusTooManyRequests, http.StatusServiceUnavailable}, "ran"}} {
		t.Run(fmt.Sprint(c.fails), func(t *testing.T) {
			h, jobs := enrolledHarness(t)
			h.platform.publish(jobVersion, jobVersion, h.appending("ran"))
			jobs.queue = []queuedJob{{id: "job-1", kind: "apply"}}
			jobs.pullFails = c.fails

			h.pass()

			if got := strings.Join(h.lines("applied"), " "); got != c.applied {
				t.Fatalf("applied %q", got)
			}
			finish := jobs.lastFinish(t)
			if c.applied == "" && !strings.Contains(fmt.Sprint(finish["error"]), "410") {
				t.Fatalf("%+v", finish)
			}
		})
	}
}

func TestALostLeaseStopsReportingButLetsTheScriptFinish(t *testing.T) {
	jobProgressEvery = 20 * time.Millisecond
	t.Cleanup(func() { jobProgressEvery = 30 * time.Second })
	h, jobs := enrolledHarness(t)
	h.platform.publish(jobVersion, jobVersion, "sleep 0.2\n"+h.appending("done"))
	jobs.queue = []queuedJob{{id: "job-1", kind: "apply"}}
	jobs.leaseLost = true

	h.pass()

	if got := strings.Join(h.lines("applied"), " "); got != "done" {
		t.Fatalf("applied %q", got)
	}
	if len(jobs.progress) == 0 || len(jobs.finished) != 0 {
		t.Fatalf("progress %d, finish %d: a lost lease must stop the reports", len(jobs.progress), len(jobs.finished))
	}
}

func TestAnEnrolledAgentWithoutPlaybooksTakesJobsAndAnOldServerIsNoError(t *testing.T) {
	h, jobs := enrolledHarness(t)
	jobs.noChannel = true

	if err := h.pass(); err != nil {
		t.Fatalf("an API without jobs failed the pass: %v", err)
	}
}

func TestAnUnreachableServerIsAskedAgainWithinSecondsNotAfterTheInterval(t *testing.T) {
	h, jobs := enrolledHarness(t)
	h.config.Interval = time.Hour
	first, most := jobBackoffFirst, jobBackoffMost
	jobBackoffFirst, jobBackoffMost = 10*time.Millisecond, 40*time.Millisecond
	t.Cleanup(func() { jobBackoffFirst, jobBackoffMost = first, most })
	h.platform.publish(jobVersion, jobVersion, "exit 0\n")
	jobs.downFor = 3
	jobs.queue = []queuedJob{{id: "job-1", kind: "apply"}}
	agent, release, err := Open(context.Background(), h.config)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() {
		agent.jobLoop(ctx)
		close(done)
	}()

	for ctx.Err() == nil {
		jobs.mu.Lock()
		finished := len(jobs.finished)
		jobs.mu.Unlock()
		if finished == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done

	jobs.lastFinish(t)
}

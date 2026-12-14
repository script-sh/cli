package agent

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/script-sh/cli/internal/facts"
)

type fleetServer struct {
	mu         sync.Mutex
	inner      *platform
	revoked    bool
	beats      []map[string]any
	pullBearer []string
	advertise  int
}

func (f *fleetServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/api/v1/agent/enroll":
		if r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(http.StatusUnauthorized)
			io.WriteString(w, `{"error": {"code": "enrolment_refused", "message": "no"}}`)
			return
		}
		var enrol map[string]any
		json.NewDecoder(r.Body).Decode(&enrol)
		if _, isList := enrol["labels"].([]any); !isList {
			w.WriteHeader(http.StatusUnprocessableEntity)
			io.WriteString(w, `{"error": {"code": "validation_error", "message": "labels: list_type"}}`)
			return
		}
		w.WriteHeader(http.StatusCreated)
		io.WriteString(w, `{"machine_id": "`+machineID+`", "credential": "ssmc_issued"}`)
	case "/api/v1/agent/heartbeat":
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.revoked || r.Header.Get("Authorization") != "Bearer ssmc_issued" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var body map[string]any
		json.NewDecoder(r.Body).Decode(&body)
		f.beats = append(f.beats, body)
		if f.advertise == 0 {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		io.WriteString(w, `{"facts_schema": `+strconv.Itoa(f.advertise)+`, "scan": false, "live_until": null, "live_interval_seconds": null}`)
	default:
		if strings.HasPrefix(r.URL.Path, "/pull/") {
			f.mu.Lock()
			f.pullBearer = append(f.pullBearer, r.Header.Get("Authorization"))
			f.mu.Unlock()
		}
		f.inner.ServeHTTP(w, r)
	}
}

func TestAnEnrolledAgentUsesItsOwnCredentialAndSendsFactsOnlyWhenTheyChange(t *testing.T) {
	h := newHarness(t, first)
	fleet := &fleetServer{inner: h.platform}
	server := httptest.NewServer(fleet)
	t.Cleanup(server.Close)
	h.config.Server = server.URL
	h.config.Token = ""
	hostname := "web-1"
	collect := func(context.Context) facts.Facts {
		return facts.Facts{Schema: 1, Hostname: hostname, CollectedAt: h.clock}
	}
	h.config.Facts = func(ctx context.Context, _ int) facts.Facts { return collect(ctx) }
	h.platform.publish(first, first, h.appending("v1"))

	if _, err := Enrol(context.Background(), Enrolment{
		Server: server.URL, Token: token, Name: "web-1", StateDir: h.config.StateDir, Facts: collect, Now: h.config.Now,
	}); err != nil {
		t.Fatal(err)
	}
	h.pass()
	h.clock = h.clock.Add(time.Minute)
	h.pass()
	hostname = "web-1-renamed"
	h.pass()

	if len(fleet.pullBearer) == 0 {
		t.Fatal("nothing was pulled")
	}
	for _, bearer := range fleet.pullBearer {
		if bearer != "Bearer ssmc_issued" {
			t.Fatalf("pulled with %q, not the machine's credential", bearer)
		}
	}
	sent := make([]bool, len(fleet.beats))
	for i, beat := range fleet.beats {
		_, sent[i] = beat["facts"]
	}
	if len(sent) != 3 || sent[0] || sent[1] || !sent[2] {
		t.Fatalf("facts sent on beats %v: only the changed one should carry them", sent)
	}
	state, _ := ReadState(h.config.StateDir)
	if !strings.Contains(state.Credential, "ssmc_") || state.MachineID != machineID {
		t.Fatalf("%+v", state)
	}
}

func TestEnrollingTwiceNeedsReplace(t *testing.T) {
	h := newHarness(t, first)
	server := httptest.NewServer(&fleetServer{inner: h.platform})
	t.Cleanup(server.Close)
	enrolment := Enrolment{Server: server.URL, Token: token, Name: "web-1", StateDir: h.config.StateDir,
		Facts: func(context.Context) facts.Facts { return facts.Facts{Schema: 1} }}

	_, first := Enrol(context.Background(), enrolment)
	_, second := Enrol(context.Background(), enrolment)
	enrolment.Replace = true
	_, replaced := Enrol(context.Background(), enrolment)

	if first != nil || second == nil || replaced != nil {
		t.Fatalf("%v / %v / %v", first, second, replaced)
	}
}

func TestARevokedMachineIsToldToEnrolAgain(t *testing.T) {
	h := newHarness(t, first)
	fleet := &fleetServer{inner: h.platform, revoked: true}
	server := httptest.NewServer(fleet)
	t.Cleanup(server.Close)
	h.config.Server = server.URL
	collect := func(context.Context) facts.Facts { return facts.Facts{Schema: 1} }
	h.config.Facts = func(ctx context.Context, _ int) facts.Facts { return collect(ctx) }
	Enrol(context.Background(), Enrolment{Server: server.URL, Token: token, Name: "w", StateDir: h.config.StateDir, Facts: collect})

	agent, release, err := Open(context.Background(), h.config)
	if err != nil {
		t.Fatal(err)
	}
	defer release()

	if err := agent.Heartbeat(context.Background()); err != ErrNotEnrolled {
		t.Fatalf("%v", err)
	}
}

func TestFactsSchema2IsSentOnlyAfterTheServerAdvertisesItAndDropsBackWhenItStops(t *testing.T) {
	h := newHarness(t, first)
	fleet := &fleetServer{inner: h.platform}
	server := httptest.NewServer(fleet)
	t.Cleanup(server.Close)
	h.config.Server = server.URL
	var asked []int
	h.config.Facts = func(_ context.Context, schema int) facts.Facts {
		asked = append(asked, schema)
		return facts.Facts{Schema: schema, Hostname: "web-1", CollectedAt: h.clock}
	}
	collect := func(context.Context) facts.Facts { return facts.Facts{Schema: 1, Hostname: "web-1"} }
	if _, err := Enrol(context.Background(), Enrolment{Server: server.URL, Token: token, Name: "web-1", StateDir: h.config.StateDir, Facts: collect}); err != nil {
		t.Fatal(err)
	}
	agent, release, err := Open(context.Background(), h.config)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	beat := func(advertise int) {
		fleet.advertise = advertise
		if err := agent.Heartbeat(context.Background()); err != nil {
			t.Fatal(err)
		}
	}

	beat(0)
	beat(2)
	beat(2)
	beat(1)
	beat(0)
	beat(2)
	beat(0)
	beat(0)

	if want := []int{1, 1, 2, 2, 1, 1, 2, 1}; !slices.Equal(asked, want) {
		t.Fatalf("schemas asked for %v, want %v: 2 only once advertised, and 1 again as soon as a server answers 204, as an older release would after a rollback", asked, want)
	}
	first := fleet.beats[0]
	if first["protocol"] != float64(2) || first["heartbeat_seconds"] != float64(30) {
		t.Fatalf("a v2 agent says so on every beat: %v", first)
	}
	if _, sent := fleet.beats[2]["facts"]; !sent {
		t.Fatal("moving to schema 2 changes the facts hash, so they must be sent again")
	}
}

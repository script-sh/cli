package agent

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/script-sh/cli/internal/facts"
	"github.com/script-sh/cli/internal/inventory"
)

type inventoryServer struct {
	fleetServer
	mu2       sync.Mutex
	status    int
	retry     int
	posts     []inventoryPost
	scan      bool
	watched   string
	liveStop  int
	livePosts []liveBody
}

type liveBody struct {
	bearer  string
	metrics map[string]any
}

type inventoryPost struct {
	encoding string
	bearer   string
	document inventory.Document
}

func (s *inventoryServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/api/v1/agent/inventory":
		s.mu2.Lock()
		defer s.mu2.Unlock()
		post := inventoryPost{encoding: r.Header.Get("Content-Encoding"), bearer: r.Header.Get("Authorization")}
		reader := io.Reader(r.Body)
		if post.encoding == "gzip" {
			unpacked, err := gzip.NewReader(r.Body)
			if err == nil {
				reader = unpacked
			}
		}
		json.NewDecoder(reader).Decode(&post.document)
		s.posts = append(s.posts, post)
		if s.retry > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(s.retry))
		}
		w.WriteHeader(s.status)
	case "/api/v1/agent/live":
		s.mu2.Lock()
		defer s.mu2.Unlock()
		var body struct {
			Metrics map[string]any `json:"metrics"`
		}
		json.NewDecoder(r.Body).Decode(&body)
		s.livePosts = append(s.livePosts, liveBody{bearer: r.Header.Get("Authorization"), metrics: body.Metrics})
		if len(s.livePosts) >= s.liveStop {
			io.WriteString(w, `{"live_until": null, "interval_seconds": null}`)
			return
		}
		io.WriteString(w, `{"live_until": "`+s.watched+`", "interval_seconds": 2}`)
	case "/api/v1/agent/heartbeat":
		if s.watched != "" {
			io.WriteString(w, `{"facts_schema": 2, "scan": false, "live_until": "`+s.watched+`", "live_interval_seconds": 2}`)
			return
		}
		if s.scan {
			io.WriteString(w, `{"facts_schema": 2, "scan": true, "live_until": null, "live_interval_seconds": null}`)
			return
		}
		s.fleetServer.ServeHTTP(w, r)
	default:
		s.fleetServer.ServeHTTP(w, r)
	}
}

func enrolledAgent(t *testing.T, server *inventoryServer) (*Agent, func()) {
	t.Helper()
	h := newHarness(t, first)
	server.inner = h.platform
	running := httptest.NewServer(server)
	t.Cleanup(running.Close)
	h.config.Server = running.URL
	h.config.LiveEvery = 10 * time.Millisecond
	h.config.Facts = func(_ context.Context, schema int) facts.Facts {
		return facts.Facts{Schema: schema, Hostname: "web-1", CollectedAt: h.clock}
	}
	h.config.Inventory = func(context.Context) inventory.Document {
		return inventory.Document{Schema: 1, ScannedAt: h.clock, Sections: map[string]any{"kernels": inventory.Kernels{Running: "6.8.0"}}}
	}
	collect := func(context.Context) facts.Facts { return facts.Facts{Schema: 1, Hostname: "web-1"} }
	if _, err := Enrol(context.Background(), Enrolment{Server: running.URL, Token: token, Name: "web-1", StateDir: h.config.StateDir, Facts: collect}); err != nil {
		t.Fatal(err)
	}
	agent, release, err := Open(context.Background(), h.config)
	if err != nil {
		t.Fatal(err)
	}
	return agent, release
}

func TestTheInventoryGoesGzippedWithTheMachinesOwnCredential(t *testing.T) {
	server := &inventoryServer{status: http.StatusAccepted}
	agent, release := enrolledAgent(t, server)
	defer release()

	retry := agent.scanOnce(context.Background())

	if retry != 0 || len(server.posts) != 1 {
		t.Fatalf("retry %v, posts %d", retry, len(server.posts))
	}
	post := server.posts[0]
	if post.encoding != "gzip" || post.bearer != "Bearer ssmc_issued" || post.document.Schema != 1 {
		t.Fatalf("%+v", post)
	}
}

func TestAServerWithoutTheEndpointIsAskedAgainOnlyWhenItRequestsAScan(t *testing.T) {
	server := &inventoryServer{status: http.StatusNotFound}
	agent, release := enrolledAgent(t, server)
	defer release()

	agent.scanOnce(context.Background())
	unsupported := agent.scanUnsupported.Load()
	server.scan = true
	if err := agent.Heartbeat(context.Background()); err != nil {
		t.Fatal(err)
	}

	if !unsupported {
		t.Fatal("a 404 must mark the server as not taking inventories")
	}
	if agent.scanUnsupported.Load() {
		t.Fatal("a heartbeat answer with scan: true must clear it")
	}
	select {
	case <-agent.scanNow:
	default:
		t.Fatal("scan: true must queue a scan")
	}
}

func TestATooManyRequestsAnswerIsRetriedAfterTheServerSaidSo(t *testing.T) {
	server := &inventoryServer{status: http.StatusTooManyRequests, retry: 42}
	agent, release := enrolledAgent(t, server)
	defer release()

	if retry := agent.scanOnce(context.Background()); retry != 42*time.Second {
		t.Fatalf("retry %v, want 42s: the scan after an apply must not be lost", retry)
	}
}

func TestADocumentOverTheRawLimitIsNotSent(t *testing.T) {
	server := &inventoryServer{status: http.StatusAccepted}
	agent, release := enrolledAgent(t, server)
	defer release()
	agent.config.Inventory = func(context.Context) inventory.Document {
		big := make([]byte, inventory.MaxRawBytes)
		for i := range big {
			big[i] = 'a'
		}
		return inventory.Document{Schema: 1, Sections: map[string]any{"x": string(big)}}
	}

	agent.scanOnce(context.Background())

	if len(server.posts) != 0 {
		t.Fatal("an oversized document was sent")
	}
}

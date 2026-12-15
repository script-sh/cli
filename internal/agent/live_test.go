package agent

import (
	"context"
	"net/http"
	"testing"
	"time"
)

func TestSamplesFlowWhileAPageWatchesAndStopWhenTheServerSaysNobodyDoes(t *testing.T) {
	server := &inventoryServer{status: http.StatusAccepted, liveStop: 3}
	agent, release := enrolledAgent(t, server)
	defer release()
	server.watched = agent.config.Now().Add(time.Minute).Format(time.RFC3339)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go agent.liveLoop(ctx)

	if err := agent.Heartbeat(ctx); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		server.mu2.Lock()
		count := len(server.livePosts)
		server.mu2.Unlock()
		if count >= 3 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(150 * time.Millisecond)

	server.mu2.Lock()
	defer server.mu2.Unlock()
	if len(server.livePosts) != 3 {
		t.Fatalf("%d samples: three were asked for, and the null answer must end the stream", len(server.livePosts))
	}
	first := server.livePosts[0]
	if first.bearer != "Bearer ssmc_issued" || first.metrics["samples"] == nil {
		t.Fatalf("%+v", first)
	}
	if agent.liveActive() {
		t.Fatal("a null live_until must end the window")
	}
}

func TestOnlyALaterWindowThatParsesStartsOrExtendsLiveMode(t *testing.T) {
	server := &inventoryServer{status: http.StatusAccepted}
	agent, release := enrolledAgent(t, server)
	defer release()
	now := agent.config.Now()

	agent.noteLiveHeader("not a time")
	agent.noteLiveHeader(now.Add(-time.Minute).Format(time.RFC3339Nano))
	inactive := !agent.liveActive()
	agent.noteLiveHeader(now.Add(time.Minute).Format(time.RFC3339Nano))
	agent.noteLiveHeader(now.Add(10 * time.Second).Format(time.RFC3339Nano))

	if !inactive {
		t.Fatal("garbage and a window in the past must not start live mode")
	}
	if got := time.Unix(0, agent.liveUntil.Load()); !got.Equal(now.Add(time.Minute)) {
		t.Fatalf("window ends %v: a shorter one must not cut a longer one", got)
	}
	select {
	case <-agent.liveWake:
	default:
		t.Fatal("a new window must wake the loop")
	}
}

package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/script-sh/cli/internal/metrics"
)

const defaultLiveEvery = 2 * time.Second

type liveAnswer struct {
	LiveUntil *time.Time `json:"live_until"`
}

func (a *Agent) extendLive(until time.Time) {
	stamp := until.UnixNano()
	for {
		current := a.liveUntil.Load()
		if stamp <= current {
			return
		}
		if a.liveUntil.CompareAndSwap(current, stamp) {
			break
		}
	}
	select {
	case a.liveWake <- struct{}{}:
	default:
	}
}

func (a *Agent) noteLiveHeader(value string) {
	if value == "" {
		return
	}
	if until, err := time.Parse(time.RFC3339Nano, value); err == nil {
		a.extendLive(until)
	}
}

func (a *Agent) liveActive() bool {
	return a.config.Now().UnixNano() < a.liveUntil.Load()
}

func (a *Agent) liveLoop(ctx context.Context) {
	for {
		if !a.liveActive() {
			select {
			case <-ctx.Done():
				return
			case <-a.liveWake:
			}
			continue
		}
		a.postLive(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(a.config.LiveEvery):
		}
	}
}

func (a *Agent) postLive(ctx context.Context) {
	a.saving.Lock()
	credential := a.state.Credential
	a.saving.Unlock()
	previous := a.config.Metrics.LastAt()
	a.config.Metrics.Take()
	aggregate, _ := a.config.Metrics.Aggregate(previous, []metrics.DiskUse{})
	if aggregate == nil || credential == "" {
		return
	}
	status, answer, err := post(ctx, a.config.HTTP, a.config.Server+"/api/v1/agent/live", credential, map[string]any{"metrics": aggregate})
	if err != nil {
		return
	}
	switch status {
	case http.StatusOK:
		var told liveAnswer
		if json.Unmarshal(answer, &told) != nil {
			return
		}
		if told.LiveUntil == nil {
			a.liveUntil.Store(0)
			return
		}
		a.liveUntil.Store(told.LiveUntil.UnixNano())
	case http.StatusUnauthorized, http.StatusNotFound:
		a.liveUntil.Store(0)
	}
}

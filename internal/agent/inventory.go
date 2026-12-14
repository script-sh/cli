package agent

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/script-sh/cli/internal/api"
	"github.com/script-sh/cli/internal/inventory"
)

const (
	scanEvery     = 6 * time.Hour
	defaultScanIn = time.Minute
)

func (a *Agent) requestScan() {
	select {
	case a.scanNow <- struct{}{}:
	default:
	}
}

func (a *Agent) scanLoop(ctx context.Context) {
	wait := a.config.ScanDelay
	for {
		forced := false
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		case <-a.scanNow:
			forced = true
		}
		wait = jittered(scanEvery)
		if !forced && a.scanUnsupported.Load() {
			continue
		}
		if retry := a.scanOnce(ctx); retry > 0 {
			wait = retry
			a.requestScanAfter(retry)
		}
	}
}

func (a *Agent) requestScanAfter(retry time.Duration) {
	time.AfterFunc(retry, a.requestScan)
}

func (a *Agent) scanOnce(ctx context.Context) time.Duration {
	a.saving.Lock()
	credential := a.state.Credential
	a.saving.Unlock()
	if credential == "" {
		return 0
	}
	document := a.config.Inventory(ctx)
	raw, err := json.Marshal(document)
	if err != nil {
		a.logf("", "inventory: %v", err)
		return 0
	}
	if len(raw) > inventory.MaxRawBytes {
		a.logf("", "inventory: not sent, the document is %d bytes and the limit is %d", len(raw), inventory.MaxRawBytes)
		return 0
	}
	var packed bytes.Buffer
	writer := gzip.NewWriter(&packed)
	if _, err := writer.Write(raw); err != nil || writer.Close() != nil {
		a.logf("", "inventory: cannot compress the document")
		return 0
	}
	if packed.Len() > inventory.MaxPackedBytes {
		a.logf("", "inventory: not sent, the compressed document is %d bytes and the limit is %d", packed.Len(), inventory.MaxPackedBytes)
		return 0
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, a.config.Server+"/api/v1/agent/inventory", &packed)
	if err != nil {
		a.logf("", "inventory: %v", err)
		return 0
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Content-Encoding", "gzip")
	request.Header.Set("User-Agent", api.UserAgent()+" agent")
	request.Header.Set("Authorization", "Bearer "+credential)
	response, err := a.config.HTTP.Do(request)
	if err != nil {
		a.logf("", "inventory: cannot reach %s: %v", a.config.Server, err)
		return 0
	}
	defer response.Body.Close()
	switch {
	case response.StatusCode < 300:
		a.scanUnsupported.Store(false)
		return 0
	case response.StatusCode == http.StatusNotFound || response.StatusCode == http.StatusMethodNotAllowed:
		if !a.scanUnsupported.Swap(true) {
			a.logf("", "inventory: this server does not take an inventory yet; asking again only when it requests one")
		}
		return 0
	case response.StatusCode == http.StatusTooManyRequests:
		seconds, _ := strconv.Atoi(response.Header.Get("Retry-After"))
		if seconds <= 0 || seconds > 3600 {
			seconds = 300
		}
		return time.Duration(seconds) * time.Second
	case response.StatusCode == http.StatusUnauthorized:
		a.logf("", "inventory: %v", ErrNotEnrolled)
		return 0
	default:
		a.logf("", "inventory: %s", fmt.Sprintf("the server answered %d", response.StatusCode))
		return 0
	}
}

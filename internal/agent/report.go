package agent

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/script-sh/cli/internal/api"
)

const (
	reportBytes   = 256 << 10
	reportTimeout = 30 * time.Second
)

var reportKeys = []string{"status", "step", "total", "exit", "seconds", "os", "drifted", "unchecked", "packages"}

func reportQuery(written []byte) string {
	parsed, _ := url.ParseQuery(strings.TrimSpace(string(written)))
	kept := url.Values{}
	for _, key := range reportKeys {
		if values := parsed[key]; len(values) > 0 {
			kept.Set(key, values[0])
		}
	}
	return kept.Encode()
}

func (a *Agent) sendReport(id, version, path string) {
	file, err := os.Open(path)
	if err != nil {
		a.logf(id, "report: %v", err)
		return
	}
	written, err := io.ReadAll(io.LimitReader(file, reportBytes))
	file.Close()
	if err != nil {
		a.logf(id, "report: %v", err)
		return
	}
	query := reportQuery(written)
	if query == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), reportTimeout)
	defer cancel()
	address := a.config.Server + "/pull/" + url.PathEscape(version) + "/runs?" + query
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, address, nil)
	if err != nil {
		a.logf(id, "report: %v", err)
		return
	}
	req.Header.Set("User-Agent", api.UserAgent()+" agent")
	req.Header.Set("Authorization", "Bearer "+a.bearer)
	resp, err := a.config.HTTP.Do(req)
	if err != nil {
		a.logf(id, "report: cannot reach %s: %v", a.config.Server, err)
		return
	}
	defer resp.Body.Close()
	answer, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode >= 300 {
		a.logf(id, "report: %v", fmt.Errorf("%d %s", resp.StatusCode, comment(answer)))
	}
}

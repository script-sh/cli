package agent

import (
	"context"
	"time"

	"github.com/script-sh/cli/internal/api"
	runreport "github.com/script-sh/cli/internal/report"
)

const reportTimeout = 30 * time.Second

func (a *Agent) sendReport(id, version, path string) {
	query, err := runreport.ReadQuery(path)
	if err != nil {
		a.logf(id, "report: %v", err)
		return
	}
	if query == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), reportTimeout)
	defer cancel()
	sender := runreport.Sender{HTTP: a.config.HTTP, Server: a.config.Server, Bearer: a.bearer, UserAgent: api.UserAgent() + " agent"}
	if err := sender.Post(ctx, version, query); err != nil {
		a.logf(id, "report: %v", err)
	}
}

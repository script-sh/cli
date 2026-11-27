package local

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/script-sh/cli/internal/report"
	"github.com/script-sh/cli/internal/runner"
)

type Options struct {
	Bash      string
	Sudo      []string
	Check     bool
	Variables []runner.Variable
	Stdout    io.Writer
	Stderr    io.Writer
}

type Outcome struct {
	Result    string        `json:"result"`
	Exit      int           `json:"exit_code"`
	Step      int           `json:"step"`
	Total     int           `json:"total"`
	Seconds   int           `json:"seconds"`
	Drifted   []int         `json:"drifted"`
	Unchecked []int         `json:"unchecked"`
	Steps     []report.Step `json:"steps"`
	Query     string        `json:"-"`
}

var scrubbed = []string{"SCRIPTSH_TOKEN", "SCRIPTSH_REPORT", "SCRIPTSH_CHECK", "SCRIPTSH_STATUS_FILE", "SCRIPTSH_REPORT_FILE"}

func environment() []string {
	var kept []string
	for _, entry := range os.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		drop := false
		for _, scrub := range scrubbed {
			drop = drop || name == scrub
		}
		if !drop {
			kept = append(kept, entry)
		}
	}
	return kept
}

func Run(ctx context.Context, script []byte, options Options) (Outcome, error) {
	dir, err := os.MkdirTemp("", "scriptsh-run-")
	if err != nil {
		return Outcome{}, err
	}
	defer os.RemoveAll(dir)
	statusFile := filepath.Join(dir, "status")
	reportFile := filepath.Join(dir, "report")
	for _, path := range []string{statusFile, reportFile} {
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			return Outcome{}, err
		}
	}
	check := ""
	if options.Check {
		check = "1"
	}
	switches := append([]runner.Variable{
		{Name: "SCRIPTSH_CHECK", Value: check},
		{Name: "SCRIPTSH_STATUS_FILE", Value: statusFile},
		{Name: "SCRIPTSH_REPORT_FILE", Value: reportFile},
	}, options.Variables...)
	input := append([]byte("unset SCRIPTSH_TOKEN SCRIPTSH_REPORT\n"), runner.Preamble(switches)...)
	input = append(input, script...)

	bash := options.Bash
	if bash == "" {
		bash = "bash"
	}
	argv := append(append([]string{}, options.Sudo...), bash, "-s")
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Stdin = bytes.NewReader(input)
	cmd.Stdout = options.Stdout
	cmd.Stderr = options.Stderr
	cmd.Env = environment()
	cmd.WaitDelay = 5 * time.Second
	started := time.Now()
	err = cmd.Run()
	code := 0
	var exitErr *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &exitErr):
		code = exitErr.ExitCode()
	default:
		return Outcome{}, fmt.Errorf("cannot start %s: %w", argv[0], err)
	}
	query, _ := report.ReadQuery(reportFile)
	outcome := fromQuery(query, code, options.Check)
	if outcome.Seconds == 0 {
		outcome.Seconds = int(time.Since(started).Seconds())
	}
	outcome.Steps = report.ReadSteps(statusFile)
	if outcome.Steps == nil {
		outcome.Steps = []report.Step{}
	}
	return outcome, nil
}

func fromQuery(query string, code int, check bool) Outcome {
	values, _ := url.ParseQuery(query)
	outcome := Outcome{
		Result:    values.Get("status"),
		Exit:      code,
		Step:      number(values.Get("step")),
		Total:     number(values.Get("total")),
		Seconds:   number(values.Get("seconds")),
		Drifted:   numbers(values.Get("drifted")),
		Unchecked: numbers(values.Get("unchecked")),
		Query:     query,
	}
	if outcome.Result == "" {
		outcome.Result = guessed(code, check)
	}
	return outcome
}

func guessed(code int, check bool) string {
	switch {
	case code == 0 && check:
		return "clean"
	case code == 0:
		return "ok"
	case code == 3 && check:
		return "drift"
	default:
		return "failed"
	}
}

func number(text string) int {
	value, _ := strconv.Atoi(text)
	return value
}

func numbers(text string) []int {
	values := []int{}
	for _, part := range strings.Split(text, ",") {
		if value, err := strconv.Atoi(strings.TrimSpace(part)); err == nil {
			values = append(values, value)
		}
	}
	return values
}

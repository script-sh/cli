package runner

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
)

type Variable struct {
	Name  string
	Value string
}

var variableName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

func ParseVariable(text string) (Variable, error) {
	name, value, found := strings.Cut(text, "=")
	if !found || !variableName.MatchString(name) {
		return Variable{}, fmt.Errorf("%q is not NAME=value", text)
	}
	return Variable{Name: name, Value: value}, nil
}

func quote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", `'\''`) + "'"
}

func Preamble(variables []Variable) []byte {
	var buffer bytes.Buffer
	for _, variable := range variables {
		fmt.Fprintf(&buffer, "export %s=%s\n", variable.Name, quote(variable.Value))
	}
	return buffer.Bytes()
}

type Options struct {
	SSH        string
	SSHOptions []string
	Sudo       bool
	Parallel   int
	Variables  []Variable
	Check      bool
	LogDir     string
	Verbose    bool
	Terminal   io.Writer
}

type Outcome string

const (
	OK          Outcome = "ok"
	Failed      Outcome = "failed"
	Clean       Outcome = "clean"
	Drift       Outcome = "drift"
	Unreachable Outcome = "unreachable"
	NotStarted  Outcome = "not started"
)

type Result struct {
	Host      Host
	Outcome   Outcome
	Step      int
	Total     int
	Exit      int
	Drifted   []int
	Unchecked []int
	Duration  time.Duration
	Log       string
	Problem   string
}

type Control struct {
	Stop context.Context
	Kill context.Context
}

func Run(control Control, script []byte, hosts []Host, options Options) []Result {
	if options.Parallel < 1 {
		options.Parallel = 1
	}
	input := append(Preamble(options.Variables), script...)
	results := make([]Result, len(hosts))
	slots := make(chan struct{}, options.Parallel)
	var terminal sync.Mutex
	var wait sync.WaitGroup
	width := 0
	for _, host := range hosts {
		width = max(width, len(host.String()))
	}
	for i, host := range hosts {
		select {
		case slots <- struct{}{}:
		case <-control.Stop.Done():
		}
		if control.Stop.Err() != nil {
			results[i] = Result{Host: host, Outcome: NotStarted}
			continue
		}
		wait.Add(1)
		go func() {
			defer wait.Done()
			defer func() { <-slots }()
			say := func(line string) {
				terminal.Lock()
				defer terminal.Unlock()
				fmt.Fprintf(options.Terminal, "%-*s  %s\n", width, host.String(), line)
			}
			results[i] = runOne(control.Kill, host, input, options, say)
		}()
	}
	wait.Wait()
	return results
}

func (o Options) command(host Host) []string {
	args := []string{"-o", "BatchMode=yes"}
	if host.Port != "" {
		args = append(args, "-p", host.Port)
	}
	for _, option := range o.SSHOptions {
		args = append(args, "-o", option)
	}
	remote := "bash -s"
	if o.Sudo {
		remote = "sudo -n bash -s"
	}
	return append(args, "--", host.Destination, remote)
}

func logName(host Host) string {
	return strings.NewReplacer("/", "_", ":", "_", "@", "_at_").Replace(host.String()) + ".log"
}

type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

func runOne(kill context.Context, host Host, input []byte, options Options, say func(string)) Result {
	started := time.Now()
	result := Result{Host: host}
	logPath := filepath.Join(options.LogDir, logName(host))
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		result.Outcome, result.Problem = Failed, err.Error()
		return result
	}
	defer logFile.Close()
	result.Log = logPath
	log := &lockedWriter{w: logFile}

	cmd := exec.CommandContext(kill, options.SSH, options.command(host)...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Stdin = bytes.NewReader(input)
	cmd.WaitDelay = 5 * time.Second
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		result.Outcome, result.Problem = Failed, err.Error()
		return result
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		result.Outcome, result.Problem = Failed, err.Error()
		return result
	}
	if err := cmd.Start(); err != nil {
		result.Outcome, result.Problem = Unreachable, err.Error()
		return result
	}

	var state progress
	var lastLine, lastError string
	var streams sync.WaitGroup
	streams.Add(2)
	go func() {
		defer streams.Done()
		scanner := bufio.NewScanner(stdout)
		scanner.Buffer(make([]byte, 64*1024), 1<<20)
		for scanner.Scan() {
			fmt.Fprintln(log, scanner.Text())
			if options.Verbose {
				say(scanner.Text())
			}
		}
	}()
	go func() {
		defer streams.Done()
		scanner := bufio.NewScanner(stderr)
		scanner.Buffer(make([]byte, 64*1024), 1<<20)
		for scanner.Scan() {
			line := scanner.Text()
			fmt.Fprintln(log, line)
			state.read(line)
			if strings.TrimSpace(line) != "" {
				lastLine = line
				if !strings.HasPrefix(line, "script.sh: ") {
					lastError = strings.TrimSpace(line)
				}
			}
			if label, ok := strings.CutPrefix(line, "script.sh: "); ok && !options.Verbose {
				say(label)
			} else if options.Verbose {
				say(line)
			}
		}
	}()
	streams.Wait()
	err = cmd.Wait()
	result.Duration = time.Since(started).Round(100 * time.Millisecond)

	code := 0
	var exitErr *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &exitErr):
		code = exitErr.ExitCode()
	default:
		result.Outcome, result.Problem = Failed, err.Error()
		return result
	}
	result.Exit, result.Step, result.Total = code, state.step, state.total
	result.Drifted, result.Unchecked = state.drifted, state.unchecked
	switch {
	case kill.Err() != nil && code != 0:
		result.Outcome, result.Problem = Failed, "killed"
	case code == 255 && !state.spoke:
		result.Outcome, result.Problem = Unreachable, lastLine
	case code == 0 && options.Check:
		result.Outcome = Clean
	case code == 0:
		result.Outcome = OK
	case code == 3 && options.Check && !state.stopped:
		result.Outcome = Drift
	default:
		result.Outcome = Failed
		if state.stopped {
			result.Exit = state.exit
		}
		result.Problem = lastError
		if !state.spoke {
			result.Problem = lastLine
		}
	}
	return result
}

func ExitCode(results []Result) int {
	drift := false
	for _, result := range results {
		switch result.Outcome {
		case OK, Clean:
		case Drift:
			drift = true
		default:
			return 1
		}
	}
	if drift {
		return 3
	}
	return 0
}

func steps(numbers []int) string {
	texts := make([]string, len(numbers))
	for i, n := range numbers {
		texts[i] = fmt.Sprint(n)
	}
	return strings.Join(texts, ", ")
}

func (r Result) Detail() string {
	switch r.Outcome {
	case OK:
		return fmt.Sprintf("%d steps", r.Total)
	case Clean, Drift:
		var parts []string
		if len(r.Drifted) > 0 {
			parts = append(parts, "would change steps "+steps(r.Drifted))
		} else {
			parts = append(parts, "nothing would change")
		}
		if len(r.Unchecked) > 0 {
			parts = append(parts, "not checked "+steps(r.Unchecked))
		}
		return strings.Join(parts, "; ")
	case Failed:
		if r.Step > 0 && r.Total > 0 {
			detail := fmt.Sprintf("stopped at step %d of %d (exit %d)", r.Step, r.Total, r.Exit)
			if r.Problem != "" {
				detail += ": " + r.Problem
			}
			return detail
		}
		if r.Problem != "" {
			return fmt.Sprintf("exit %d: %s", r.Exit, r.Problem)
		}
		return fmt.Sprintf("exit %d", r.Exit)
	default:
		return r.Problem
	}
}

func Summary(w io.Writer, results []Result) {
	width := len("HOST")
	for _, result := range results {
		width = max(width, len(result.Host.String()))
	}
	fmt.Fprintf(w, "\n%-*s  %-11s  %7s  %s\n", width, "HOST", "RESULT", "TIME", "DETAIL")
	for _, result := range results {
		elapsed := ""
		if result.Duration > 0 {
			elapsed = result.Duration.String()
		}
		fmt.Fprintf(w, "%-*s  %-11s  %7s  %s\n", width, result.Host.String(), result.Outcome, elapsed, result.Detail())
	}
}

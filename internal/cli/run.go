package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/script-sh/cli/internal/api"
	"github.com/script-sh/cli/internal/local"
	"github.com/script-sh/cli/internal/pull"
	"github.com/script-sh/cli/internal/report"
	"github.com/script-sh/cli/internal/runner"
)

func readEnvFile(path string) ([]runner.Variable, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	var variables []runner.Variable
	scanner := bufio.NewScanner(file)
	for line := 1; scanner.Scan(); line++ {
		text := strings.TrimSpace(scanner.Text())
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		variable, err := runner.ParseVariable(strings.TrimPrefix(text, "export "))
		if err != nil {
			return nil, fmt.Errorf("%s:%d: %w", path, line, err)
		}
		variables = append(variables, variable)
	}
	return variables, scanner.Err()
}

func interrupts(notice func(string)) runner.Control {
	stop, stopNow := context.WithCancel(context.Background())
	kill, killNow := context.WithCancel(context.Background())
	signals := make(chan os.Signal, 2)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-signals
		stopNow()
		notice("interrupted: no new hosts start; the running ones finish. Press Ctrl-C again to kill them.")
		<-signals
		killNow()
		notice("killing the running hosts")
	}()
	return runner.Control{Stop: stop, Kill: kill}
}

type runFlags struct {
	hostList, envs, sshOptions []string
	hostFile, envFile, logDir  string
	parallel                   int
	check, sudo, report        bool
	noReport, noVerify         bool
	verbose, quiet, json       bool
	yes, dryRun                bool
}

func (f runFlags) variables() ([]runner.Variable, error) {
	var variables []runner.Variable
	if f.envFile != "" {
		read, err := readEnvFile(f.envFile)
		if err != nil {
			return nil, err
		}
		variables = read
	}
	for _, text := range f.envs {
		variable, err := runner.ParseVariable(text)
		if err != nil {
			return nil, err
		}
		variables = append(variables, variable)
	}
	return variables, nil
}

func (f runFlags) mode() string {
	if f.check {
		return "check"
	}
	return "apply"
}

func runCommand(a *app) *cobra.Command {
	var flags runFlags
	command := &cobra.Command{
		Use:   "run ID [-H host[,host…] | -f hosts.txt]",
		Short: "Fetch a playbook, verify its signature and run it here, or on servers over SSH",
		Long: `Fetch a playbook, verify its signature and run it, here or on servers over SSH.

ID is a short id (8 letters and digits), a version id (that exact version) or a
playbook id (its latest version). The signature is verified before anything
runs; a script that fails verification is never run, printed or sent.

Without -H or -f the script runs on this machine with bash (through sudo with
--sudo), and its outcome is reported to the playbook's Recent runs with your
stored credential: the pull token from "scriptsh login", SCRIPTSH_TOKEN, or,
as root on an enrolled machine, the machine's own credential. The credential
never enters the script's environment. --no-report keeps the run to yourself.

Without --yes, what is about to run is shown and confirmed on a terminal; with
stdin not a terminal, nothing runs unless --yes is given.

With -H or -f the script is piped to "bash -s" on every host through your ssh,
so ~/.ssh/config, the agent and known_hosts apply; an unknown host key fails.
Variables (-e, --env-file) are sent ahead of the script on stdin, never on a
command line. There --report also sends your pull token to every host.

` + exitCodesHelp,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.run(cmd.Context(), args[0], flags)
		},
	}
	set := command.Flags()
	set.StringSliceVarP(&flags.hostList, "hosts", "H", nil, "run on these hosts over SSH, comma-separated: host, user@host, host:port")
	set.StringVarP(&flags.hostFile, "hosts-file", "f", "", "run on the hosts in this file, one per line (# comments)")
	set.IntVarP(&flags.parallel, "parallel", "j", 10, "over SSH: how many hosts at once")
	set.StringArrayVarP(&flags.envs, "env", "e", nil, "a variable for the script, NAME=value (repeatable)")
	set.StringVar(&flags.envFile, "env-file", "", "a file of NAME=value lines")
	set.BoolVar(&flags.check, "check", false, "check for drift: change nothing, report what would change")
	set.BoolVar(&flags.sudo, "sudo", false, "run the script as root through sudo (here: when not root already; over SSH: sudo -n)")
	set.BoolVar(&flags.report, "report", false, "over SSH: have each host report its run (sends your pull token to every host)")
	set.BoolVar(&flags.noReport, "no-report", false, "here: do not report the run to the playbook's Recent runs")
	set.BoolVar(&flags.noVerify, "no-verify", false, "do not verify the signature (not recommended)")
	set.StringArrayVarP(&flags.sshOptions, "ssh-option", "o", nil, "an ssh -o option, e.g. -o ConnectTimeout=5 (repeatable)")
	set.StringVar(&flags.logDir, "log-dir", "", "over SSH: where each host's full output goes (default ./scriptsh-logs/<time>)")
	set.BoolVarP(&flags.verbose, "verbose", "v", false, "show the verification details, each step's status, and over SSH every line of output")
	set.BoolVarP(&flags.quiet, "quiet", "q", false, "print nothing but errors; on a failure, the last lines of the script's output")
	set.BoolVar(&flags.json, "json", false, "print the result as JSON on stdout (the script's output goes to stderr)")
	set.BoolVarP(&flags.yes, "yes", "y", false, "run without asking for confirmation")
	set.BoolVar(&flags.dryRun, "dry-run", false, "print the verified script and run nothing")
	command.MarkFlagsMutuallyExclusive("quiet", "verbose")
	command.MarkFlagsMutuallyExclusive("dry-run", "json")
	command.MarkFlagsMutuallyExclusive("report", "no-report")
	return command
}

func (a *app) notices(flags runFlags) io.Writer {
	if flags.quiet {
		return io.Discard
	}
	return a.errOut
}

func (a *app) run(ctx context.Context, asked string, flags runFlags) error {
	remote := flags.hostFile != "" || len(flags.hostList) > 0
	var hosts []runner.Host
	if remote {
		parsed, err := runner.ParseHosts(flags.hostList, flags.hostFile)
		if err != nil {
			return err
		}
		hosts = parsed
	}
	variables, err := flags.variables()
	if err != nil {
		return err
	}
	notice := a.notices(flags)
	script, held, err := a.fetch(ctx, asked, !flags.noVerify, flags.verbose, notice)
	if err != nil {
		return err
	}
	if flags.dryRun {
		_, err := a.out.Write(script.Bytes)
		return err
	}
	if script.Verified && !flags.verbose {
		fmt.Fprintf(notice, "scriptsh: verified version %d (%s) of playbook %s, sha256 %s\n", script.Number, script.Version, script.Playbook, script.SHA256)
	}
	if !flags.yes {
		if err := a.confirm(script, flags, hosts, remote); err != nil {
			return err
		}
	}
	if remote {
		return a.runRemote(script, held, hosts, variables, flags)
	}
	return a.runHere(ctx, script, held, variables, flags)
}

func (a *app) confirm(script pull.Script, flags runFlags, hosts []runner.Host, remote bool) error {
	if !a.interactive() {
		return &failure{code: exitNotRun, err: errors.New("not run: stdin is not a terminal, so nothing can be confirmed; pass --yes to run without asking")}
	}
	where := "this machine"
	switch {
	case remote:
		where = fmt.Sprintf("%d host(s): %s", len(hosts), hostNames(hosts))
	case flags.sudo && a.euid() != 0:
		where = "this machine, as root through sudo"
	}
	w := a.errOut
	fmt.Fprintf(w, "\nAbout to run on %s:\n", where)
	if script.Verified {
		fmt.Fprintf(w, "  playbook  %s\n  version   %d (%s)\n  sha256    %s\n  signature verified with key %s\n", script.Playbook, script.Number, script.Version, script.SHA256, script.KeyID)
	} else {
		fmt.Fprintf(w, "  an UNVERIFIED script fetched as %s\n", script.Fetched)
	}
	if flags.check {
		fmt.Fprintln(w, "  mode      check: changes nothing, reports what would change")
	} else {
		fmt.Fprintln(w, "  mode      apply")
	}
	labels := stepLabels(script.Bytes)
	if len(labels) > 0 {
		fmt.Fprintf(w, "  steps     %d\n", len(labels))
		for i, label := range labels {
			fmt.Fprintf(w, "    %d. %s\n", i+1, label)
		}
	}
	answer, err := a.prompt("Run it? [y/N] ")
	if err != nil {
		return &failure{code: exitNotRun, err: errors.New("not run: no answer")}
	}
	if answer = strings.ToLower(answer); answer != "y" && answer != "yes" {
		return &failure{code: exitNotRun, err: errors.New("not run")}
	}
	return nil
}

func hostNames(hosts []runner.Host) string {
	names := make([]string, 0, len(hosts))
	for _, host := range hosts {
		names = append(names, host.String())
	}
	if len(names) > 5 {
		return strings.Join(names[:5], ", ") + fmt.Sprintf(" and %d more", len(names)-5)
	}
	return strings.Join(names, ", ")
}

type hereResult struct {
	Mode     string `json:"mode"`
	Playbook string `json:"playbook"`
	Version  string `json:"version"`
	Number   int    `json:"number"`
	SHA256   string `json:"sha256"`
	Verified bool   `json:"verified"`
	local.Outcome
	Reported bool `json:"reported"`
}

type tail struct {
	kept []byte
}

func (t *tail) Write(p []byte) (int, error) {
	t.kept = append(t.kept, p...)
	if extra := len(t.kept) - 16<<10; extra > 0 {
		t.kept = t.kept[extra:]
	}
	return len(p), nil
}

func (t *tail) last(n int) string {
	lines := strings.Split(strings.TrimRight(string(t.kept), "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

func (a *app) runHere(ctx context.Context, script pull.Script, held credential, variables []runner.Variable, flags runFlags) error {
	options := local.Options{Bash: a.bash, Check: flags.check, Variables: variables, Stdout: a.out, Stderr: a.errOut}
	if flags.json {
		options.Stdout = a.errOut
	}
	quietOutput := &tail{}
	if flags.quiet {
		options.Stdout, options.Stderr = quietOutput, quietOutput
	}
	if flags.sudo && a.euid() != 0 {
		options.Sudo = []string{"sudo", "--"}
	}
	signals := make(chan os.Signal, 2)
	signal.Notify(signals, os.Interrupt)
	defer signal.Stop(signals)
	outcome, err := local.Run(ctx, script.Bytes, options)
	if err != nil {
		return err
	}
	reported := a.sendReport(ctx, script, held, outcome, flags)
	if flags.verbose {
		for _, step := range outcome.Steps {
			fmt.Fprintf(a.errOut, "scriptsh: step %d: %s (%ds)\n", step.Index, step.Status, step.Seconds)
		}
	}
	if flags.json {
		encoder := json.NewEncoder(a.out)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(hereResult{
			Mode: flags.mode(), Playbook: script.Playbook, Version: script.Version, Number: script.Number,
			SHA256: script.SHA256, Verified: script.Verified, Outcome: outcome, Reported: reported,
		}); err != nil {
			return err
		}
	}
	code := hereExit(outcome)
	if flags.quiet && code != 0 && len(quietOutput.kept) > 0 {
		fmt.Fprintln(a.errOut, quietOutput.last(20))
	}
	if !flags.json && (!flags.quiet || code != 0) {
		fmt.Fprintln(a.errOut, "scriptsh:", hereSummary(outcome))
	}
	if code != 0 {
		return ExitCode(code)
	}
	return nil
}

func hereExit(outcome local.Outcome) int {
	switch outcome.Result {
	case "ok", "clean":
		return 0
	case "drift":
		return exitDrift
	}
	return exitFailed
}

func hereSummary(outcome local.Outcome) string {
	switch outcome.Result {
	case "drift":
		return "drift: would change steps " + joined(outcome.Drifted)
	case "failed":
		if outcome.Step > 0 && outcome.Total > 0 {
			return fmt.Sprintf("failed at step %d of %d (exit %d)", outcome.Step, outcome.Total, outcome.Exit)
		}
		return fmt.Sprintf("failed (exit %d)", outcome.Exit)
	}
	return fmt.Sprintf("%s, %d steps in %ds", outcome.Result, outcome.Total, outcome.Seconds)
}

func joined(numbers []int) string {
	texts := make([]string, len(numbers))
	for i, n := range numbers {
		texts[i] = fmt.Sprint(n)
	}
	return strings.Join(texts, ", ")
}

func (a *app) sendReport(ctx context.Context, script pull.Script, held credential, outcome local.Outcome, flags runFlags) bool {
	switch {
	case flags.noReport:
		return false
	case !script.Verified:
		fmt.Fprintln(a.notices(flags), "scriptsh: not reported: an unverified script has no version to report against")
		return false
	case outcome.Query == "":
		return false
	}
	reportCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	sender := report.Sender{HTTP: held.client.HTTP, Server: held.client.Server, Bearer: held.bearer, UserAgent: api.UserAgent()}
	if err := sender.Post(reportCtx, script.Version, outcome.Query); err != nil {
		fmt.Fprintln(a.errOut, "scriptsh: the run was not reported:", err)
		return false
	}
	return true
}

type hostResult struct {
	Host      string `json:"host"`
	Result    string `json:"result"`
	Exit      int    `json:"exit_code"`
	Step      int    `json:"step"`
	Total     int    `json:"total"`
	Drifted   []int  `json:"drifted"`
	Unchecked []int  `json:"unchecked"`
	Seconds   int    `json:"seconds"`
	Problem   string `json:"problem,omitempty"`
	Log       string `json:"log,omitempty"`
}

type remoteResult struct {
	Mode     string       `json:"mode"`
	Playbook string       `json:"playbook"`
	Version  string       `json:"version"`
	Number   int          `json:"number"`
	SHA256   string       `json:"sha256"`
	Verified bool         `json:"verified"`
	Hosts    []hostResult `json:"hosts"`
}

func orEmpty(numbers []int) []int {
	if numbers == nil {
		return []int{}
	}
	return numbers
}

func (a *app) runRemote(script pull.Script, held credential, hosts []runner.Host, variables []runner.Variable, flags runFlags) error {
	if flags.check {
		variables = append(variables, runner.Variable{Name: "SCRIPTSH_CHECK", Value: "1"})
	}
	if flags.report {
		variables = append(variables, runner.Variable{Name: "SCRIPTSH_REPORT", Value: held.client.Server})
		if held.bearer != "" {
			variables = append(variables, runner.Variable{Name: "SCRIPTSH_TOKEN", Value: held.bearer})
		}
	}
	logDir := flags.logDir
	if logDir == "" {
		logDir = filepath.Join("scriptsh-logs", time.Now().UTC().Format("20060102T150405Z"))
	}
	if err := os.MkdirAll(logDir, 0o700); err != nil {
		return err
	}
	ssh := os.Getenv("SCRIPTSH_SSH")
	if ssh == "" {
		ssh = "ssh"
	}
	what := "an unverified script"
	if script.Verified {
		what = "version " + script.Version + " (signature verified)"
	}
	mode := "Running"
	if flags.check {
		mode = "Checking"
	}
	terminal := a.errOut
	if flags.quiet {
		terminal = io.Discard
	}
	fmt.Fprintf(terminal, "%s %s on %d host(s), %d at a time; logs in %s\n\n", mode, what, len(hosts), min(flags.parallel, len(hosts)), logDir)
	control := interrupts(func(line string) { fmt.Fprintln(a.errOut, "\nscriptsh:", line) })
	results := runner.Run(control, script.Bytes, hosts, runner.Options{
		SSH:        ssh,
		SSHOptions: flags.sshOptions,
		Sudo:       flags.sudo,
		Parallel:   flags.parallel,
		Variables:  variables,
		Check:      flags.check,
		LogDir:     logDir,
		Verbose:    flags.verbose,
		Terminal:   terminal,
	})
	if flags.json {
		out := remoteResult{Mode: flags.mode(), Playbook: script.Playbook, Version: script.Version, Number: script.Number, SHA256: script.SHA256, Verified: script.Verified, Hosts: []hostResult{}}
		for _, result := range results {
			out.Hosts = append(out.Hosts, hostResult{
				Host: result.Host.String(), Result: string(result.Outcome), Exit: result.Exit, Step: result.Step, Total: result.Total,
				Drifted: orEmpty(result.Drifted), Unchecked: orEmpty(result.Unchecked), Seconds: int(result.Duration.Seconds()),
				Problem: result.Problem, Log: result.Log,
			})
		}
		encoder := json.NewEncoder(a.out)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(out); err != nil {
			return err
		}
	} else if !flags.quiet || runner.ExitCode(results) != 0 {
		runner.Summary(a.out, results)
	}
	if code := runner.ExitCode(results); code != 0 {
		return ExitCode(code)
	}
	return nil
}

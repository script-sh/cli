package cli

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/script-sh/cli/internal/pull"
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

func runCommand(a *app) *cobra.Command {
	var hostList, envs, sshOptions []string
	var hostFile, envFile, logDir string
	var parallel int
	var check, sudo, report, noVerify, verbose bool
	command := &cobra.Command{
		Use:   "run ID -H host[,host…] | -f hosts.txt",
		Short: "Run a playbook on servers over SSH, in parallel",
		Long: `Run a playbook on servers over SSH, in parallel.

ID is a version id or a playbook id (its latest version). The script is fetched
and its signature verified once, here; then it is piped to "bash -s" on every
host through your ssh, so ~/.ssh/config, the agent and known_hosts apply. An
unknown host key fails instead of being trusted.

Variables (-e, --env-file) are sent ahead of the script on stdin, never on the
remote command line. --report also sends your pull token to every host, so a
private playbook's run report is accepted.

Exit code: 0 when every host succeeded (or is clean in a --check), 3 when a
check found drift and nothing failed, 1 otherwise.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			hosts, err := runner.ParseHosts(hostList, hostFile)
			if err != nil {
				return err
			}
			var variables []runner.Variable
			if envFile != "" {
				if variables, err = readEnvFile(envFile); err != nil {
					return err
				}
			}
			for _, text := range envs {
				variable, err := runner.ParseVariable(text)
				if err != nil {
					return err
				}
				variables = append(variables, variable)
			}
			client, err := a.client()
			if err != nil {
				return err
			}
			bearer := pull.Bearer(client)
			if check {
				variables = append(variables, runner.Variable{Name: "SCRIPTSH_CHECK", Value: "1"})
			}
			if report {
				variables = append(variables, runner.Variable{Name: "SCRIPTSH_REPORT", Value: client.Server})
				if bearer != "" {
					variables = append(variables, runner.Variable{Name: "SCRIPTSH_TOKEN", Value: bearer})
				}
			}
			fetcher := pull.Fetcher{Client: client, Dir: a.dir, Bearer: bearer, Verify: !noVerify, Notice: a.errOut}
			script, err := fetcher.Fetch(cmd.Context(), args[0])
			if err != nil {
				return err
			}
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
			if check {
				mode = "Checking"
			}
			fmt.Fprintf(a.errOut, "%s %s on %d host(s), %d at a time; logs in %s\n\n", mode, what, len(hosts), min(parallel, len(hosts)), logDir)
			control := interrupts(func(line string) { fmt.Fprintln(a.errOut, "\nscriptsh:", line) })
			results := runner.Run(control, script.Bytes, hosts, runner.Options{
				SSH:        ssh,
				SSHOptions: sshOptions,
				Sudo:       sudo,
				Parallel:   parallel,
				Variables:  variables,
				Check:      check,
				LogDir:     logDir,
				Verbose:    verbose,
				Terminal:   a.errOut,
			})
			runner.Summary(a.out, results)
			if code := runner.ExitCode(results); code != 0 {
				return ExitCode(code)
			}
			return nil
		},
	}
	flags := command.Flags()
	flags.StringSliceVarP(&hostList, "hosts", "H", nil, "hosts, comma-separated: host, user@host, host:port")
	flags.StringVarP(&hostFile, "hosts-file", "f", "", "a file with one host per line (# comments)")
	flags.IntVarP(&parallel, "parallel", "j", 10, "how many hosts at once")
	flags.StringArrayVarP(&envs, "env", "e", nil, "a variable for the script, NAME=value (repeatable)")
	flags.StringVar(&envFile, "env-file", "", "a file of NAME=value lines")
	flags.BoolVar(&check, "check", false, "check for drift: change nothing, report what would change")
	flags.BoolVar(&sudo, "sudo", false, "run the script with sudo -n on each host")
	flags.BoolVar(&report, "report", false, "have each run report back to the playbook's Recent runs")
	flags.BoolVar(&noVerify, "no-verify", false, "do not verify the signature (not recommended)")
	flags.StringArrayVarP(&sshOptions, "ssh-option", "o", nil, "an ssh -o option, e.g. -o ConnectTimeout=5 (repeatable)")
	flags.StringVar(&logDir, "log-dir", "", "where each host's full output goes (default ./scriptsh-logs/<time>)")
	flags.BoolVarP(&verbose, "verbose", "v", false, "show every line of output, not only progress")
	return command
}

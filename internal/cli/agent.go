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
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/script-sh/cli/internal/agent"
	"github.com/script-sh/cli/internal/api"
	"github.com/script-sh/cli/internal/facts"
	"github.com/script-sh/cli/internal/minisign"
)

type agentFlags struct {
	playbooks  []string
	tokenFile  string
	stateDir   string
	publicKey  string
	envFile    string
	interval   time.Duration
	heartbeat  time.Duration
	retryAfter time.Duration
	checkEvery time.Duration
	fixDrift   bool
	scanRoots  []string
}

func (f *agentFlags) bind(command *cobra.Command) {
	flags := command.Flags()
	flags.StringArrayVar(&f.playbooks, "playbook", nil, "a playbook id to follow (repeatable)")
	flags.StringVar(&f.publicKey, "public-key", "", "the server's signing key, as the web app shows it (default: pinned on first start)")
	flags.StringVar(&f.envFile, "env-file", "", "a file of NAME=value lines: the playbooks' variables")
	flags.DurationVar(&f.interval, "interval", 5*time.Minute, "how often to ask for a new version")
	flags.DurationVar(&f.heartbeat, "heartbeat", agent.DefaultHeartbeat, "how often to check in with the platform (metrics ride on it)")
	flags.DurationVar(&f.retryAfter, "retry-after", time.Hour, "when to run a failed version again")
	flags.DurationVar(&f.checkEvery, "check-every", 0, "check for drift this often (default off)")
	flags.StringArrayVar(&f.scanRoots, "scan-root", nil, "a directory (or glob) searched for virtualenvs and node projects (repeatable; default /opt /srv /var/www /home/* /root)")
	flags.BoolVar(&f.fixDrift, "fix-drift", false, "apply the version again when a check finds drift")
}

func (f *agentFlags) variables() ([]agent.Variable, error) {
	if f.envFile == "" {
		return nil, nil
	}
	read, err := readEnvFile(f.envFile)
	if err != nil {
		return nil, err
	}
	variables := make([]agent.Variable, len(read))
	for i, v := range read {
		variables[i] = agent.Variable{Name: v.Name, Value: v.Value}
	}
	return variables, nil
}

func machineToken(file string) (string, error) {
	if file != "" {
		data, err := os.ReadFile(file)
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(string(data)), nil
	}
	if token := os.Getenv("SCRIPTSH_TOKEN"); token != "" {
		return token, nil
	}
	return "", errors.New("no machine token: --token-file or SCRIPTSH_TOKEN")
}

func agentCommand(a *app) *cobra.Command {
	command := &cobra.Command{
		Use:   "agent",
		Short: "Keep this server on its playbooks' latest versions",
		Long: `Keep this server on its playbooks' latest versions.

The agent asks for each playbook's latest version every --interval, verifies the
signature, runs a new version with bash and reports the result to the playbook's
Machines tab. It needs a machine token and the playbook's latest link turned on.

An enrolled agent also takes jobs: apply or check a version, dispatched to this
machine from the web app. It reports each step, and runs one script at a time.

  sudo scriptsh agent install --server https://api.example.com --playbook <id>
  journalctl -u scriptsh-agent -f
  sudo scriptsh agent status`,
	}
	command.AddCommand(agentFactsCommand(a), agentEnrolCommand(a), agentRunCommand(a), agentInstallCommand(a), agentUninstallCommand(a), agentStatusCommand(a), agentPinCommand(a))
	return command
}

func agentRunCommand(a *app) *cobra.Command {
	var flags agentFlags
	var once bool
	command := &cobra.Command{
		Use:   "run",
		Short: "Run the agent in the foreground",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			token, _ := machineToken(flags.tokenFile)
			variables, err := flags.variables()
			if err != nil {
				return err
			}
			client, err := a.client()
			if err != nil {
				return err
			}
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			follower, release, err := agent.Open(ctx, agent.Config{
				Server:     client.Server,
				Insecure:   a.insecure,
				Token:      token,
				Playbooks:  flags.playbooks,
				Interval:   flags.interval,
				Heartbeat:  flags.heartbeat,
				ScanRoots:  flags.scanRoots,
				RetryAfter: flags.retryAfter,
				CheckEvery: flags.checkEvery,
				FixDrift:   flags.fixDrift,
				StateDir:   flags.stateDir,
				PublicKey:  flags.publicKey,
				Variables:  variables,
				Log:        a.errOut,
			})
			if err != nil {
				return err
			}
			defer release()
			if once {
				if err := follower.Pass(ctx); err != nil {
					fmt.Fprintln(a.errOut, err)
					return ExitCode(1)
				}
				return nil
			}
			jobs := ""
			if follower.Enrolled() {
				jobs = " and taking jobs"
			}
			fmt.Fprintf(a.errOut, "following %d playbook(s) on %s every %s%s\n", len(flags.playbooks), client.Server, flags.interval, jobs)
			follower.Loop(ctx)
			fmt.Fprintln(a.errOut, "stopped")
			return nil
		},
	}
	flags.bind(command)
	command.Flags().StringVar(&flags.tokenFile, "token-file", "", "a file holding the machine token (default: SCRIPTSH_TOKEN)")
	command.Flags().StringVar(&flags.stateDir, "state-dir", "/var/lib/scriptsh", "where the agent keeps its state")
	command.Flags().BoolVar(&once, "once", false, "one pass over the playbooks, then exit")
	return command
}

func agentInstallCommand(a *app) *cobra.Command {
	var flags agentFlags
	var enrolAs enrolFlags
	var root, keyID string
	var tokenStdin bool
	command := &cobra.Command{
		Use:   "install",
		Short: "Install the agent as a systemd service (root)",
		Long: `Install the agent as a systemd service (root).

Copies this binary to /usr/local/bin/scriptsh, enrols the machine with a machine
token (from --token-stdin, SCRIPTSH_TOKEN or a prompt), copies the --env-file to
/etc/scriptsh/agent.env, and writes the unit scriptsh-agent.service, then enables
and starts it. --token-stdin reads the token as one line of stdin, so it is never
on a command line:

  printf '%s\n' "$token" | sudo scriptsh agent install --key-id <id> --token-stdin

The signing key is never trusted on first use here: pass --public-key (the line
the web app shows) or --key-id (the server's key must have that id). Compare the
printed key id with the web app's.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			client, err := a.client()
			if err != nil {
				return err
			}
			if err := agent.ServiceManagerReady(root); err != nil {
				return err
			}
			publicKey, err := installKey(cmd.Context(), client, flags.publicKey, keyID)
			if err != nil {
				return err
			}
			fmt.Fprintf(a.out, "Signing key %s: the agent runs only what it signed.\n", publicKey.id)
			stateDir := agent.PathsUnder(root).OnDisk
			state, err := agent.ReadState(stateDir)
			if err != nil {
				return err
			}
			if err := agent.AlreadyConnected(*state, tokenStdin); err != nil {
				return err
			}
			if state.Credential == "" {
				token, err := a.installToken(tokenStdin)
				if err != nil {
					return err
				}
				machine, err := agent.Enrol(cmd.Context(), agent.Enrolment{
					Server: client.Server, Token: token, Name: enrolAs.name(), Labels: enrolAs.labels, StateDir: stateDir,
				})
				if err != nil {
					return err
				}
				fmt.Fprintf(a.out, "Enrolled as machine %s.\n", machine)
			}
			binary, err := os.Executable()
			if err != nil {
				return err
			}
			if binary, err = filepath.EvalSymlinks(binary); err != nil {
				return err
			}
			paths, err := agent.Install{
				Root:       root,
				Binary:     binary,
				Server:     client.Server,
				Insecure:   a.insecure,
				Enrolled:   true,
				Playbooks:  flags.playbooks,
				PublicKey:  publicKey.text,
				EnvFile:    flags.envFile,
				Interval:   flags.interval,
				Heartbeat:  flags.heartbeat,
				ScanRoots:  flags.scanRoots,
				RetryAfter: flags.retryAfter,
				CheckEvery: flags.checkEvery,
				FixDrift:   flags.fixDrift,
			}.Apply()
			if err != nil {
				return err
			}
			fmt.Fprintf(a.out, "Installed %s following %d playbook(s) on %s.\n  logs    journalctl -u scriptsh-agent -f\n  status  sudo scriptsh agent status\n", paths.Unit, len(flags.playbooks), client.Server)
			return nil
		},
	}
	flags.bind(command)
	enrolAs.bind(command)
	command.Flags().BoolVar(&tokenStdin, "token-stdin", false, "read the machine token from stdin, one line (instead of SCRIPTSH_TOKEN or a prompt)")
	command.Flags().StringVar(&keyID, "key-id", "", "the id of the server's signing key, as the web app shows it (instead of --public-key)")
	command.Flags().StringVar(&root, "root", "/", "install under this directory instead of / (no systemctl)")
	_ = command.Flags().MarkHidden("root")
	return command
}

type pinnedKey struct {
	id   string
	text string
}

func installKey(ctx context.Context, client *api.Client, publicKey, keyID string) (pinnedKey, error) {
	if publicKey == "" && keyID == "" {
		return pinnedKey{}, errors.New("pass --public-key or --key-id: the agent does not trust a signing key on first use")
	}
	if publicKey == "" {
		served, err := client.SigningKey(ctx)
		if err != nil {
			return pinnedKey{}, err
		}
		if !served.Enabled || served.PublicKey == nil {
			return pinnedKey{}, errors.New("this server does not sign scripts, and the agent runs nothing unsigned")
		}
		publicKey = *served.PublicKey
	}
	key, err := minisign.ParsePublicKey(publicKey)
	if err != nil {
		return pinnedKey{}, err
	}
	if keyID != "" && !strings.EqualFold(strings.TrimSpace(keyID), key.IDString()) {
		return pinnedKey{}, fmt.Errorf("the signing key is %s, not %s", key.IDString(), keyID)
	}
	return pinnedKey{id: key.IDString(), text: strings.TrimSpace(publicKey)}, nil
}

func agentUninstallCommand(a *app) *cobra.Command {
	var root string
	command := &cobra.Command{
		Use:   "uninstall",
		Short: "Stop and remove the systemd service and its token (the state is kept)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := agent.Uninstall(root); err != nil {
				return err
			}
			fmt.Fprintln(a.out, "Removed scriptsh-agent.service and /etc/scriptsh; /var/lib/scriptsh is kept.")
			return nil
		},
	}
	command.Flags().StringVar(&root, "root", "/", "")
	_ = command.Flags().MarkHidden("root")
	return command
}

func ago(at time.Time) string {
	if at.IsZero() {
		return "-"
	}
	return time.Since(at).Round(time.Second).String() + " ago"
}

func agentStatusCommand(a *app) *cobra.Command {
	var stateDir string
	command := &cobra.Command{
		Use:   "status",
		Short: "Show what the agent applied and when",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			state, err := agent.ReadState(stateDir)
			if err != nil {
				return err
			}
			if state.Server == "" {
				fmt.Fprintf(a.out, "No agent state in %s.\n", stateDir)
				return nil
			}
			fmt.Fprintf(a.out, "%s\n\n", state.Server)
			table := tabwriter.NewWriter(a.out, 0, 0, 2, ' ', 0)
			fmt.Fprintln(table, "PLAYBOOK\tVERSION\tRESULT\tRAN\tCHECK\tSEEN\tPROBLEM")
			for id, f := range state.Playbooks {
				version := f.Version
				if version == "" {
					version = "-"
				}
				check := f.Check
				if check == "" {
					check = "-"
				}
				problem := f.Problem
				if f.Held != "" {
					problem = strings.TrimSpace("held: the latest link serves the older " + f.Held + " " + problem)
				}
				fmt.Fprintf(table, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", id, version, orDash(f.Result), ago(f.RanAt), check, ago(f.SeenAt), problem)
			}
			return table.Flush()
		},
	}
	command.Flags().StringVar(&stateDir, "state-dir", "/var/lib/scriptsh", "the agent's state directory")
	return command
}

func orDash(value string) string {
	if value == "" {
		return "-"
	}
	return value
}

func agentPinCommand(a *app) *cobra.Command {
	var stateDir string
	var replace bool
	command := &cobra.Command{
		Use:   "pin",
		Short: "Pin the server's current signing key into the agent's state",
		Long: `Pin the server's current signing key into the agent's state.

Stop the agent first (systemctl stop scriptsh-agent). Check the new key id out of
band: replacing a key is exactly what a forged server would ask for.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !replace {
				return errors.New("pass --replace to replace the pinned key")
			}
			client, err := a.client()
			if err != nil {
				return err
			}
			served, err := client.SigningKey(cmd.Context())
			if err != nil {
				return err
			}
			if !served.Enabled || served.PublicKey == nil {
				return errors.New("this server does not sign scripts")
			}
			if err := agent.ReplaceKey(stateDir, client.Server, *served.PublicKey); err != nil {
				return err
			}
			fmt.Fprintf(a.out, "Pinned key %s for the agent in %s.\n", *served.KeyID, stateDir)
			return nil
		},
	}
	command.Flags().StringVar(&stateDir, "state-dir", "/var/lib/scriptsh", "the agent's state directory")
	command.Flags().BoolVar(&replace, "replace", false, "replace the key that is pinned")
	return command
}

type enrolFlags struct {
	given  string
	labels []string
}

func (e *enrolFlags) bind(command *cobra.Command) {
	command.Flags().StringVar(&e.given, "name", "", "the machine's name on the platform (default: the hostname)")
	command.Flags().StringArrayVar(&e.labels, "label", nil, "a label key=value, e.g. role=web (repeatable)")
}

func (e *enrolFlags) name() string {
	if e.given != "" {
		return e.given
	}
	host, err := os.Hostname()
	if err != nil || host == "" {
		return "machine"
	}
	return host
}

func (a *app) machineTokenOrPrompt() (string, error) {
	if token := os.Getenv("SCRIPTSH_TOKEN"); token != "" {
		return strings.TrimSpace(token), nil
	}
	token, err := a.secret("Machine token (ssmt_…): ")
	return strings.TrimSpace(token), err
}

func (a *app) installToken(fromStdin bool) (string, error) {
	if !fromStdin {
		return a.machineTokenOrPrompt()
	}
	return tokenLine(a.in)
}

func tokenLine(in *bufio.Reader) (string, error) {
	line, err := in.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("reading the machine token from stdin: %w", err)
	}
	token := strings.TrimSpace(line)
	if token == "" {
		return "", errors.New("--token-stdin: stdin held no machine token")
	}
	return token, nil
}

func agentEnrolCommand(a *app) *cobra.Command {
	var enrolAs enrolFlags
	var stateDir string
	var replace bool
	command := &cobra.Command{
		Use:   "enroll",
		Short: "Enrol this server on the platform as a machine",
		Long: `Enrol this server on the platform as a machine.

Uses a machine token once (SCRIPTSH_TOKEN or a prompt) and keeps the machine's
own credential in the agent's state instead; the token is not stored. The
platform then knows this server by name, with its labels and its facts: the
OS, kernel, architecture, CPUs, memory, disks, installed packages, services and
uptime. Nothing else is collected - no environment, users, files or processes.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			client, err := a.client()
			if err != nil {
				return err
			}
			token, err := a.machineTokenOrPrompt()
			if err != nil {
				return err
			}
			machine, err := agent.Enrol(cmd.Context(), agent.Enrolment{
				Server: client.Server, Token: token, Name: enrolAs.name(), Labels: enrolAs.labels,
				StateDir: stateDir, Replace: replace,
			})
			if err != nil {
				return err
			}
			fmt.Fprintf(a.out, "Enrolled %s as machine %s on %s.\n", enrolAs.name(), machine, client.Server)
			return nil
		},
	}
	enrolAs.bind(command)
	command.Flags().StringVar(&stateDir, "state-dir", "/var/lib/scriptsh", "where the agent keeps its state")
	command.Flags().BoolVar(&replace, "replace", false, "enrol again, replacing the machine this state belongs to")
	return command
}

func agentFactsCommand(a *app) *cobra.Command {
	return &cobra.Command{
		Use:   "facts",
		Short: "Print the facts this server would report, exactly as sent",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			encoder := json.NewEncoder(a.out)
			encoder.SetIndent("", "  ")
			return encoder.Encode(facts.Collect(cmd.Context(), facts.System()))
		},
	}
}

package cli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/script-sh/cli/internal/api"
	"github.com/script-sh/cli/internal/config"
)

type ExitCode int

func (e ExitCode) Error() string {
	return fmt.Sprintf("exit %d", int(e))
}

type failure struct {
	code int
	err  error
}

func (f *failure) Error() string {
	return f.err.Error()
}

func (f *failure) Unwrap() error {
	return f.err
}

type app struct {
	server      string
	insecure    bool
	dir         config.Dir
	in          *bufio.Reader
	out         io.Writer
	errOut      io.Writer
	interactive func() bool
	euid        func() int
	agentState  string
	bash        string
}

func (a *app) client() (*api.Client, error) {
	settings, err := a.dir.LoadSettings()
	if err != nil {
		return nil, err
	}
	session, err := a.dir.LoadSession()
	if err != nil {
		return nil, err
	}
	server := settings.ServerOr(a.server, session)
	if err := api.CheckServer(server, a.insecure); err != nil {
		return nil, err
	}
	return api.New(server, a.dir), nil
}

func (a *app) prompt(label string) (string, error) {
	fmt.Fprint(a.errOut, label)
	line, err := a.in.ReadString('\n')
	if err != nil && (line == "" || !errors.Is(err, io.EOF)) {
		return "", fmt.Errorf("no answer to %q", strings.TrimSpace(label))
	}
	return strings.TrimSpace(line), nil
}

func (a *app) secret(label string) (string, error) {
	descriptor := int(os.Stdin.Fd())
	if !term.IsTerminal(descriptor) {
		return a.prompt(label)
	}
	fmt.Fprint(a.errOut, label)
	value, err := term.ReadPassword(descriptor)
	fmt.Fprintln(a.errOut)
	return string(value), err
}

func Execute(args []string) int {
	dir, err := config.Locate()
	if err != nil {
		fmt.Fprintln(os.Stderr, "scriptsh:", err)
		return 1
	}
	state := &app{
		dir:         dir,
		in:          bufio.NewReader(os.Stdin),
		out:         os.Stdout,
		errOut:      os.Stderr,
		interactive: func() bool { return term.IsTerminal(int(os.Stdin.Fd())) },
		euid:        os.Geteuid,
		agentState:  "/var/lib/scriptsh",
		bash:        "bash",
	}
	return state.execute(args)
}

func (a *app) execute(args []string) int {
	state := a
	root := &cobra.Command{
		Use:           "scriptsh",
		Short:         "Publish script.sh playbooks and run them on your servers",
		SilenceUsage:  true,
		SilenceErrors: true,
		Version:       api.BuildVersion,
	}
	root.PersistentFlags().StringVar(&state.server, "server", "", "API origin, e.g. https://api.example.com (default: SCRIPTSH_SERVER, then the one you signed in to)")
	root.PersistentFlags().BoolVar(&state.insecure, "insecure", false, "allow a plain http:// server other than localhost (tokens and scripts travel unencrypted)")
	root.AddCommand(
		loginCommand(state),
		logoutCommand(state),
		whoamiCommand(state),
		workspacesCommand(state),
		listCommand(state),
		publishCommand(state),
		pullCommand(state),
		runCommand(state),
		keyCommand(state),
		agentCommand(state),
		rollbackCommand(state),
	)
	root.SetArgs(args)
	root.SetOut(a.out)
	root.SetErr(a.errOut)
	err := root.Execute()
	var code ExitCode
	var failed *failure
	switch {
	case err == nil:
		return 0
	case errors.As(err, &code):
		return int(code)
	case errors.As(err, &failed):
		fmt.Fprintln(a.errOut, "scriptsh:", failed.err)
		return failed.code
	default:
		fmt.Fprintln(a.errOut, "scriptsh:", err)
		return 1
	}
}

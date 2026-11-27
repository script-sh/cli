package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strings"

	"github.com/script-sh/cli/internal/agent"
	"github.com/script-sh/cli/internal/api"
	"github.com/script-sh/cli/internal/pull"
)

const (
	exitFailed      = 1
	exitDrift       = 3
	exitRefused     = 4
	exitNotServed   = 5
	exitUnavailable = 6
	exitNotRun      = 7
)

const exitCodesHelp = `Exit codes:
  0  done: the script succeeded, or a --check found nothing to change
  1  the script failed, or any other error
  3  --check found drift (and nothing failed)
  4  refused: the signature did not verify, or the server does not sign
  5  the server does not serve this script to you (not found, private,
     revoked, rejected, awaiting approval, held, expired, used up)
  6  the server could not be reached, or answered 429 or 5xx
  7  not run: the confirmation was declined, or stdin is not a terminal
     and --yes was not given`

type credential struct {
	client    *api.Client
	bearer    string
	kind      string
	publicKey string
}

func (a *app) machineState() *agent.State {
	if a.euid() != 0 {
		return nil
	}
	state, err := agent.ReadState(a.agentState)
	if err != nil || state.Credential == "" || state.Server == "" {
		return nil
	}
	return state
}

func (a *app) pullCredential() (credential, error) {
	settings, err := a.dir.LoadSettings()
	if err != nil {
		return credential{}, err
	}
	session, err := a.dir.LoadSession()
	if err != nil {
		return credential{}, err
	}
	chosen := a.server != "" || os.Getenv("SCRIPTSH_SERVER") != "" || (session != nil && session.Server != "") || settings.Server != ""
	machine := a.machineState()
	server := settings.ServerOr(a.server, session)
	if !chosen && machine != nil {
		server = machine.Server
	}
	if err := api.CheckServer(server, a.insecure); err != nil {
		return credential{}, err
	}
	client := api.New(server, a.dir)
	if token := os.Getenv("SCRIPTSH_TOKEN"); token != "" {
		return credential{client: client, bearer: token, kind: "SCRIPTSH_TOKEN"}, nil
	}
	if bearer := pull.Bearer(client); bearer != "" {
		return credential{client: client, bearer: bearer, kind: "your pull token (scriptsh login)"}, nil
	}
	if machine != nil && strings.TrimRight(machine.Server, "/") == client.Server {
		return credential{client: client, bearer: machine.Credential, kind: "this machine's credential (" + machine.MachineName + ")", publicKey: machine.PublicKey}, nil
	}
	return credential{client: client, kind: "none (anonymous)"}, nil
}

func classify(err error) error {
	if err == nil {
		return nil
	}
	var refused *pull.RefusedError
	var unreachable *pull.UnreachableError
	var apiErr *api.Error
	switch {
	case errors.As(err, &refused):
		return &failure{code: exitRefused, err: err}
	case errors.As(err, &unreachable):
		return &failure{code: exitUnavailable, err: err}
	case errors.As(err, &apiErr) && (apiErr.Status == http.StatusTooManyRequests || apiErr.Status >= 500):
		return &failure{code: exitUnavailable, err: fmt.Errorf("the server answered %d: %s", apiErr.Status, apiErr.Message)}
	case errors.As(err, &apiErr) && apiErr.Status >= 400:
		return &failure{code: exitNotServed, err: fmt.Errorf("not served (%d): %s", apiErr.Status, apiErr.Message)}
	}
	return err
}

func (a *app) fetch(ctx context.Context, asked string, verify, verbose bool, notice io.Writer) (pull.Script, credential, error) {
	held, err := a.pullCredential()
	if err != nil {
		return pull.Script{}, credential{}, err
	}
	fetcher := pull.Fetcher{Client: held.client, Dir: a.dir, Bearer: held.bearer, Verify: verify, Notice: a.errOut, PublicKey: held.publicKey}
	script, err := fetcher.Fetch(ctx, asked)
	if err != nil {
		return pull.Script{}, held, classify(err)
	}
	if verbose {
		describe(notice, held, script, asked)
	}
	return script, held, nil
}

func describe(w io.Writer, held credential, script pull.Script, asked string) {
	fmt.Fprintf(w, "scriptsh: server %s, credential: %s\n", held.client.Server, held.kind)
	fmt.Fprintf(w, "scriptsh: fetched /pull/%s and its signature\n", script.Fetched)
	if !script.Verified {
		return
	}
	fmt.Fprintf(w, "scriptsh: signature verified with key %s: playbook %s, version %s, number %d, sha256 %s, compiler %d\n",
		script.KeyID, script.Playbook, script.Version, script.Number, script.SHA256, script.Compiler)
	if script.BoundTo == "" {
		fmt.Fprintf(w, "scriptsh: %s is a short id fetched without signing in: which version it names is the server's answer, and the signature cannot be matched to it\n", asked)
		return
	}
	fmt.Fprintf(w, "scriptsh: the signed script is the one asked for (%s)\n", script.BoundTo)
}

var announced = regexp.MustCompile(`(?m)^printf 'script\.sh: \[%s/%s\] %s\\n' (\d+) (\d+) (.+) >&2$`)

func stepLabels(script []byte) []string {
	var labels []string
	for _, match := range announced.FindAllSubmatch(script, -1) {
		label := strings.TrimSpace(string(match[3]))
		if len(label) >= 2 && label[0] == '"' && label[len(label)-1] == '"' {
			label = strings.NewReplacer(`\"`, `"`, `\\`, `\`, `\$`, `$`, "\\`", "`").Replace(label[1 : len(label)-1])
		}
		labels = append(labels, label)
	}
	return labels
}

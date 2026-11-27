package cli

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/script-sh/cli/internal/config"
	"github.com/script-sh/cli/internal/minisign/minisigntest"
)

const (
	servedPlaybook = "0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a00"
	servedVersion  = "0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a01"
	servedShort    = "Zx9Yw8Vu"
)

type platform struct {
	signer  minisigntest.Signer
	script  []byte
	signed  []byte
	mu      sync.Mutex
	reports []string
	bearers []string
}

func (p *platform) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == "/api/v1/signing-key":
		fmt.Fprintf(w, `{"enabled": true, "key_id": %q, "public_key": %q}`, p.signer.KeyID(), p.signer.PublicKey())
	case r.Method == http.MethodPost && r.URL.Path == "/pull/"+servedVersion+"/runs":
		p.mu.Lock()
		p.reports = append(p.reports, r.URL.RawQuery)
		p.bearers = append(p.bearers, r.Header.Get("Authorization"))
		p.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	case r.URL.Path == "/pull/"+servedVersion+"/signature" || r.URL.Path == "/pull/"+servedShort+"/signature":
		io.WriteString(w, p.signer.SignScript(p.signed, minisigntest.Script{Playbook: servedPlaybook, Version: servedVersion, Number: 3}))
	case r.URL.Path == "/pull/"+servedVersion || r.URL.Path == "/pull/"+servedShort:
		w.Write(p.script)
	default:
		w.WriteHeader(http.StatusNotFound)
		io.WriteString(w, "# script.sh: no script at this address.\n")
	}
}

type session struct {
	app    *app
	out    *bytes.Buffer
	errOut *bytes.Buffer
	server string
}

func newSession(t *testing.T, p *platform) session {
	t.Helper()
	address := httptest.NewServer(p)
	t.Cleanup(address.Close)
	out, errOut := &bytes.Buffer{}, &bytes.Buffer{}
	return session{
		app: &app{
			dir:         config.Dir{Path: t.TempDir()},
			in:          bufio.NewReader(strings.NewReader("")),
			out:         out,
			errOut:      errOut,
			interactive: func() bool { return false },
			euid:        func() int { return 1000 },
			agentState:  t.TempDir(),
			bash:        "bash",
		},
		out:    out,
		errOut: errOut,
		server: address.URL,
	}
}

func (s session) run(args ...string) int {
	return s.app.execute(append([]string{"--server", s.server}, args...))
}

func TestAScriptThatFailsVerificationIsNeverRunOrPrinted(t *testing.T) {
	for _, c := range []struct {
		name     string
		id       string
		tampered bool
		args     []string
		code     int
		runs     bool
	}{
		{"verified, --yes", servedShort, false, []string{"--yes"}, 0, true},
		{"verified, not a terminal, no --yes", servedShort, false, nil, exitNotRun, false},
		{"tampered, --yes", servedShort, true, []string{"--yes"}, exitRefused, false},
		{"tampered, --dry-run", servedShort, true, []string{"--dry-run"}, exitRefused, false},
		{"tampered, --yes --dry-run", servedShort, true, []string{"--yes", "--dry-run"}, exitRefused, false},
		{"tampered, by its version id, --yes", servedVersion, true, []string{"--yes"}, exitRefused, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			marker := filepath.Join(t.TempDir(), "ran")
			script := []byte("touch " + marker + "\n")
			p := &platform{signer: minisigntest.New(), script: script, signed: script}
			if c.tampered {
				p.signed = []byte("touch " + marker + ".other\n")
			}
			s := newSession(t, p)
			s.app.in = bufio.NewReader(strings.NewReader("y\n"))

			code := s.run(append([]string{"run", c.id}, c.args...)...)

			_, statErr := os.Stat(marker)
			if code != c.code || (statErr == nil) != c.runs {
				t.Fatalf("exit %d (want %d), ran %v (want %v)\n%s", code, c.code, statErr == nil, c.runs, s.errOut)
			}
			if c.tampered && strings.Contains(s.out.String(), "touch") {
				t.Fatalf("printed a script that failed verification: %q", s.out)
			}
		})
	}
}

func TestCheckSetsCheckModeAndTheTokenNeverReachesTheScript(t *testing.T) {
	for _, c := range []struct {
		args  []string
		check string
	}{
		{[]string{"--check"}, "1"},
		{nil, ""},
	} {
		seen := filepath.Join(t.TempDir(), "seen")
		script := []byte(fmt.Sprintf("printf '%%s|%%s|%%s' \"${SCRIPTSH_CHECK:-}\" \"${SCRIPTSH_TOKEN:-}\" \"${SCRIPTSH_REPORT:-}\" > %s\nprintf 'status=ok&step=1&total=1&exit=0&seconds=0' > \"$SCRIPTSH_REPORT_FILE\"\n", seen))
		p := &platform{signer: minisigntest.New(), script: script, signed: script}
		s := newSession(t, p)
		t.Setenv("SCRIPTSH_TOKEN", "sspat_secret")
		t.Setenv("SCRIPTSH_REPORT", "https://elsewhere")
		t.Setenv("SCRIPTSH_CHECK", "")

		code := s.run(append([]string{"run", servedVersion, "--yes"}, c.args...)...)

		got, err := os.ReadFile(seen)
		if code != 0 || err != nil {
			t.Fatalf("exit %d, %v\n%s", code, err, s.errOut)
		}
		if string(got) != c.check+"||" {
			t.Fatalf("%v: the script saw CHECK|TOKEN|REPORT = %q", c.args, got)
		}
		if len(p.bearers) != 1 || p.bearers[0] != "Bearer sspat_secret" {
			t.Fatalf("the report was not sent with the stored credential: %q", p.bearers)
		}
		if strings.Contains(s.out.String()+s.errOut.String(), "sspat_secret") {
			t.Fatal("printed the token")
		}
	}
}

func TestJSONPrintsOnlyTheResultOnStdoutWithEachStep(t *testing.T) {
	script := []byte(`echo "the script's own output"
printf 'step 1 ok 0\nstep 2 changed 1\nstep 2 failed 9\n' >> "$SCRIPTSH_STATUS_FILE"
printf 'status=ok&step=2&total=2&exit=0&seconds=1&drifted=&unchecked=&token=x' > "$SCRIPTSH_REPORT_FILE"
`)
	p := &platform{signer: minisigntest.New(), script: script, signed: script}
	s := newSession(t, p)

	code := s.run("run", servedVersion, "--yes", "--json")

	var result struct {
		Mode     string `json:"mode"`
		Version  string `json:"version"`
		Number   int    `json:"number"`
		Verified bool   `json:"verified"`
		Result   string `json:"result"`
		Exit     *int   `json:"exit_code"`
		Total    int    `json:"total"`
		Drifted  []int  `json:"drifted"`
		Steps    []struct {
			Index  int    `json:"index"`
			Status string `json:"status"`
		} `json:"steps"`
		Reported bool `json:"reported"`
	}
	if err := json.Unmarshal(s.out.Bytes(), &result); code != 0 || err != nil {
		t.Fatalf("exit %d, stdout is not one JSON object: %v\n%s", code, err, s.out)
	}
	if result.Mode != "apply" || result.Version != servedVersion || result.Number != 3 || !result.Verified ||
		result.Result != "ok" || result.Exit == nil || *result.Exit != 0 || result.Total != 2 || result.Drifted == nil || !result.Reported {
		t.Fatalf("%+v", result)
	}
	if len(result.Steps) != 2 || result.Steps[1].Index != 2 || result.Steps[1].Status != "changed" {
		t.Fatalf("steps %+v", result.Steps)
	}
	if !strings.Contains(s.errOut.String(), "the script's own output") {
		t.Fatalf("the script's output did not go to stderr: %q", s.errOut)
	}
	if len(p.reports) != 1 || strings.Contains(p.reports[0], "token") || !strings.Contains(p.reports[0], "status=ok") {
		t.Fatalf("report %q", p.reports)
	}
}

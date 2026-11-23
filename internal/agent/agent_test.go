package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/script-sh/cli/internal/minisign/minisigntest"
)

const (
	first  = "0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b"
	second = "0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5c"
	token  = "ssmt_test"
)

type published struct {
	script string
	about  minisigntest.Script
}

type report struct {
	path   string
	query  url.Values
	bearer string
}

type platform struct {
	mu        sync.Mutex
	signer    minisigntest.Signer
	forger    *minisigntest.Signer
	playbooks map[string]published
	numbers   map[string]int
	bearers   []string
	reports   []report
}

func (p *platform) publish(address, version, script string) {
	p.mu.Lock()
	p.numbers[address]++
	number := p.numbers[address]
	p.mu.Unlock()
	p.publishAs(address, minisigntest.Script{Playbook: address, Version: version, Number: number}, script)
}

func (p *platform) publishAs(address string, about minisigntest.Script, script string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.playbooks[address] = published{script: script, about: about}
}

func (p *platform) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if r.URL.Path == "/api/v1/signing-key" {
		fmt.Fprintf(w, `{"enabled": true, "key_id": %q, "public_key": %q}`, p.signer.KeyID(), p.signer.PublicKey())
		return
	}
	p.bearers = append(p.bearers, r.Header.Get("Authorization"))
	path := strings.TrimPrefix(r.URL.Path, "/pull/")
	if r.Method == http.MethodPost && strings.HasSuffix(path, "/runs") {
		p.reports = append(p.reports, report{path: r.URL.Path, query: r.URL.Query(), bearer: r.Header.Get("Authorization")})
		w.WriteHeader(http.StatusNoContent)
		return
	}
	id, wantsSignature := strings.CutSuffix(path, "/signature")
	current, ok := p.playbooks[id]
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprint(w, "# no script at this address.\n")
		return
	}
	sum := sha256.Sum256([]byte(current.script))
	etag := `"` + hex.EncodeToString(sum[:]) + `"`
	if wantsSignature {
		with := p.signer
		if p.forger != nil {
			with = *p.forger
		}
		fmt.Fprint(w, with.SignScript([]byte(current.script), current.about))
		return
	}
	w.Header().Set("ETag", etag)
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	fmt.Fprint(w, current.script)
}

type harness struct {
	t        *testing.T
	platform *platform
	server   *httptest.Server
	config   Config
	clock    time.Time
	work     string
}

func newHarness(t *testing.T, playbooks ...string) *harness {
	h := &harness{t: t, clock: time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC), work: t.TempDir()}
	h.platform = &platform{signer: minisigntest.New(), playbooks: map[string]published{}, numbers: map[string]int{}}
	h.server = httptest.NewServer(h.platform)
	t.Cleanup(h.server.Close)
	h.config = Config{
		Server:     h.server.URL,
		Token:      token,
		Playbooks:  playbooks,
		Interval:   time.Minute,
		RetryAfter: time.Hour,
		StateDir:   filepath.Join(h.work, "state"),
		Log:        io.Discard,
		Now:        func() time.Time { return h.clock },
	}
	return h
}

func (h *harness) pass() error {
	h.t.Helper()
	agent, release, err := Open(context.Background(), h.config)
	if err != nil {
		h.t.Fatal(err)
	}
	defer release()
	return agent.Pass(context.Background())
}

func (h *harness) lines(name string) []string {
	h.t.Helper()
	data, err := os.ReadFile(filepath.Join(h.work, name))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		h.t.Fatal(err)
	}
	return strings.Fields(string(data))
}

func (h *harness) appending(word string) string {
	return fmt.Sprintf("echo %s >> %s/applied\n", word, h.work)
}

func TestANewVersionRunsOnceAndAnUnchangedOneNever(t *testing.T) {
	h := newHarness(t, first)
	h.platform.publish(first, first, h.appending("v1"))

	h.pass()
	h.pass()
	h.platform.publish(first, second, h.appending("v2"))
	h.pass()

	if got := strings.Join(h.lines("applied"), " "); got != "v1 v2" {
		t.Fatalf("applied %q", got)
	}
	state, _ := ReadState(h.config.StateDir)
	if state.Playbooks[first].Version != second || state.Playbooks[first].Result != "ok" {
		t.Fatalf("%+v", state.Playbooks[first])
	}
}

func TestAScriptThatDoesNotVerifyNeverRuns(t *testing.T) {
	h := newHarness(t, first)
	h.config.PublicKey = h.platform.signer.PublicKey()
	forger := minisigntest.New()
	h.platform.forger = &forger
	h.platform.publish(first, first, h.appending("forged"))

	err := h.pass()
	h.platform.forger = nil
	h.pass()

	if err == nil {
		t.Fatal("a forged signature passed")
	}
	if got := strings.Join(h.lines("applied"), " "); got != "forged" {
		t.Fatalf("applied %q: the refused version must run once the signature is right, and only then", got)
	}
}

func TestAFailedVersionWaitsForRetryAfterButNotForTheNextVersion(t *testing.T) {
	h := newHarness(t, first)
	h.platform.publish(first, first, h.appending("broken")+"exit 1\n")

	h.pass()
	h.clock = h.clock.Add(30 * time.Minute)
	h.pass()
	h.clock = h.clock.Add(31 * time.Minute)
	h.pass()
	h.platform.publish(first, second, h.appending("fixed"))
	h.pass()

	if got := strings.Join(h.lines("applied"), " "); got != "broken broken fixed" {
		t.Fatalf("applied %q", got)
	}
}

func TestACheckFindsDriftAndOnlyFixDriftRepairsIt(t *testing.T) {
	for _, fix := range []bool{false, true} {
		t.Run("fix "+strconv.FormatBool(fix), func(t *testing.T) {
			h := newHarness(t, first)
			h.config.CheckEvery = time.Hour
			h.config.FixDrift = fix
			marker := filepath.Join(h.work, "marker")
			h.platform.publish(first, first, fmt.Sprintf(`if [ -n "${SCRIPTSH_CHECK:-}" ]; then [ -e %[1]s ] || exit 3; exit 0; fi
touch %[1]s
`, marker))

			h.pass()
			os.Remove(marker)
			h.clock = h.clock.Add(30 * time.Minute)
			h.pass()
			_, beforeDue := os.Stat(marker)
			h.clock = h.clock.Add(31 * time.Minute)
			h.pass()

			_, after := os.Stat(marker)
			state, _ := ReadState(h.config.StateDir)
			if beforeDue == nil {
				t.Fatal("checked before --check-every had passed")
			}
			if state.Playbooks[first].Check != "drift" {
				t.Fatalf("%+v", state.Playbooks[first])
			}
			if (after == nil) != fix {
				t.Fatalf("marker restored: %v, --fix-drift: %v", after == nil, fix)
			}
		})
	}
}

func TestTwoPlaybooksNeverRunAtOnce(t *testing.T) {
	h := newHarness(t, first, second)
	for _, id := range []string{first, second} {
		h.platform.publish(id, id, fmt.Sprintf("echo start >> %[1]s/order\nsleep 0.3\necho end >> %[1]s/order\n", h.work))
	}

	h.pass()

	if got := strings.Join(h.lines("order"), " "); got != "start end start end" {
		t.Fatalf("order %q", got)
	}
}

func TestASecondAgentOnTheSameStateRefuses(t *testing.T) {
	h := newHarness(t, first)
	_, release, err := Open(context.Background(), h.config)
	if err != nil {
		t.Fatal(err)
	}
	defer release()

	if _, _, err := Open(context.Background(), h.config); err == nil {
		t.Fatal("two agents on one state")
	}
}

func TestAPinnedKeyIsNotSilentlyReplaced(t *testing.T) {
	h := newHarness(t, first)
	h.platform.publish(first, first, h.appending("v1"))
	h.pass()

	h.config.PublicKey = minisigntest.New().PublicKey()
	_, _, err := Open(context.Background(), h.config)

	if err == nil {
		t.Fatal("a different --public-key replaced the pinned one")
	}
}

func TestInstallKeepsTheTokenOutOfTheUnit(t *testing.T) {
	root := t.TempDir()
	binary := filepath.Join(t.TempDir(), "scriptsh")
	os.WriteFile(binary, []byte("binary"), 0o755)

	paths, err := Install{
		Root: root, Binary: binary, Server: "https://api.example.com", Token: "ssmt_secret", PublicKey: minisigntest.New().PublicKey(),
		Playbooks: []string{first}, Interval: 5 * time.Minute, RetryAfter: time.Hour,
	}.Apply()

	if err != nil {
		t.Fatal(err)
	}
	unit, _ := os.ReadFile(paths.Unit)
	info, _ := os.Stat(paths.Token)
	if strings.Contains(string(unit), "ssmt_secret") {
		t.Fatal("the token is in the world-readable unit")
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("token file mode %v", info.Mode().Perm())
	}
	if !strings.Contains(string(unit), "KillMode=mixed") {
		t.Fatal("stopping the unit would kill a running script")
	}
}

func TestFollowingRefusesAnotherPlaybooksScriptAndKeepsANewerVersion(t *testing.T) {
	h := newHarness(t, first)
	third := "0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5d"

	h.platform.publishAs(first, minisigntest.Script{Playbook: second, Version: third, Number: 9}, h.appending("foreign"))
	foreign := h.pass()
	h.platform.publishAs(first, minisigntest.Script{Playbook: first, Version: second, Number: 2}, h.appending("v2"))
	h.pass()
	h.platform.publishAs(first, minisigntest.Script{Playbook: first, Version: first, Number: 1}, h.appending("v1"))
	h.pass()
	held, _ := ReadState(h.config.StateDir)
	h.platform.publishAs(first, minisigntest.Script{Playbook: first, Version: second, Number: 2}, h.appending("v2"))
	h.pass()

	if foreign == nil {
		t.Fatal("another playbook's script was accepted")
	}
	if got := strings.Join(h.lines("applied"), " "); got != "v2" {
		t.Fatalf("applied %q", got)
	}
	if entry := held.Playbooks[first]; entry.Version != second || entry.Held != first {
		t.Fatalf("%+v", entry)
	}
	state, _ := ReadState(h.config.StateDir)
	if entry := state.Playbooks[first]; entry.Held != "" || entry.Number != 2 {
		t.Fatalf("%+v", entry)
	}
}

func TestTheReportGoesOutFromTheAgentAndTheCredentialNeverReachesTheScript(t *testing.T) {
	h := newHarness(t, first)
	h.platform.publish(first, second, fmt.Sprintf(`env > %[1]s/env
stat -c %%a "$SCRIPTSH_REPORT_FILE" > %[1]s/mode
printf '%%s' 'status=ok&step=2&total=2&os=debian-12&drifted=1,2&packages=nginx=1.22%%2Bdfsg,curl=7.88&smuggled=1' > "$SCRIPTSH_REPORT_FILE"
`, h.work))

	if err := h.pass(); err != nil {
		t.Fatal(err)
	}

	env, _ := os.ReadFile(filepath.Join(h.work, "env"))
	if strings.Contains(string(env), token) || strings.Contains(string(env), "SCRIPTSH_REPORT=") {
		t.Fatalf("the script saw the credential or the report address:\n%s", env)
	}
	if got := h.lines("mode"); len(got) != 1 || got[0] != "600" {
		t.Fatalf("report file mode %v", got)
	}
	if len(h.platform.reports) != 1 {
		t.Fatalf("%d reports", len(h.platform.reports))
	}
	sent := h.platform.reports[0]
	if sent.path != "/pull/"+second+"/runs" || sent.bearer != "Bearer "+token {
		t.Fatalf("%+v", sent)
	}
	if sent.query.Get("packages") != "nginx=1.22+dfsg,curl=7.88" || sent.query.Get("drifted") != "1,2" || sent.query.Has("smuggled") {
		t.Fatalf("%v", sent.query)
	}
}

func TestInstallRefusesWithoutSystemdBeforeAnythingIsSpent(t *testing.T) {
	found := func(string) (string, error) { return "/usr/bin/systemctl", nil }
	missing := func(string) (string, error) { return "", errors.New("not found") }
	present := t.TempDir()

	if err := serviceManagerAt(present, found); err != nil {
		t.Fatalf("systemd present: %v", err)
	}
	if serviceManagerAt(filepath.Join(present, "absent"), found) == nil {
		t.Fatal("no /run/systemd/system must refuse")
	}
	if serviceManagerAt(present, missing) == nil {
		t.Fatal("no systemctl must refuse")
	}
}

func TestATokenForAConnectedServerIsRefusedNamingTheMachine(t *testing.T) {
	enrolled := State{MachineID: "m-1", MachineName: "web-1", Credential: "ssmc_x"}

	refused := AlreadyConnected(enrolled, true)

	if refused == nil || !strings.Contains(refused.Error(), "machine m-1 (web-1)") || !strings.Contains(refused.Error(), "agent enroll --replace") {
		t.Fatalf("got %v", refused)
	}
	if AlreadyConnected(enrolled, false) != nil {
		t.Fatal("a reinstall without a token keeps the machine")
	}
	if AlreadyConnected(State{}, true) != nil {
		t.Fatal("a fresh server enrols")
	}
}

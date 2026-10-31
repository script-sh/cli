package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/blake2b"
)

const (
	first  = "0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b"
	second = "0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5c"
	token  = "ssmt_test"
)

type signer struct {
	id      [8]byte
	private ed25519.PrivateKey
}

func newSigner(t *testing.T) signer {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var s signer
	digest := blake2b.Sum512(public)
	copy(s.id[:], digest[:8])
	s.private = private
	return s
}

func (s signer) publicKey() string {
	raw := append(append([]byte("Ed"), s.id[:]...), s.private.Public().(ed25519.PublicKey)...)
	return base64.StdEncoding.EncodeToString(raw)
}

func (s signer) sign(script []byte, version string) string {
	digest := blake2b.Sum512(script)
	signature := ed25519.Sign(s.private, digest[:])
	sum := sha256.Sum256(script)
	trusted := fmt.Sprintf("script.sh version=%s sha256=%s", version, hex.EncodeToString(sum[:]))
	global := ed25519.Sign(s.private, append(append([]byte{}, signature...), trusted...))
	line := base64.StdEncoding.EncodeToString(append(append([]byte("ED"), s.id[:]...), signature...))
	return "untrusted comment: test\n" + line + "\ntrusted comment: " + trusted + "\n" + base64.StdEncoding.EncodeToString(global) + "\n"
}

type published struct {
	script  string
	version string
}

type platform struct {
	mu        sync.Mutex
	signer    signer
	forger    *signer
	playbooks map[string]published
	bearers   []string
}

func (p *platform) publish(playbook, version, script string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.playbooks[playbook] = published{script: script, version: version}
}

func (p *platform) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if r.URL.Path == "/api/v1/signing-key" {
		fmt.Fprintf(w, `{"enabled": true, "key_id": "x", "public_key": %q}`, p.signer.publicKey())
		return
	}
	p.bearers = append(p.bearers, r.Header.Get("Authorization"))
	path := strings.TrimPrefix(r.URL.Path, "/pull/")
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
		fmt.Fprint(w, with.sign([]byte(current.script), current.version))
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
	h.platform = &platform{signer: newSigner(t), playbooks: map[string]published{}}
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
	return fmt.Sprintf("echo %s >> %s/applied\necho \"$SCRIPTSH_REPORT $SCRIPTSH_TOKEN\" > %s/env\n", word, h.work, h.work)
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
	if got := h.lines("env"); len(got) != 2 || got[0] != h.server.URL || got[1] != token {
		t.Fatalf("the script saw %q", got)
	}
	state, _ := ReadState(h.config.StateDir)
	if state.Playbooks[first].Version != second || state.Playbooks[first].Result != "ok" {
		t.Fatalf("%+v", state.Playbooks[first])
	}
}

func TestAScriptThatDoesNotVerifyNeverRuns(t *testing.T) {
	h := newHarness(t, first)
	h.config.PublicKey = h.platform.signer.publicKey()
	forger := newSigner(t)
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

	h.config.PublicKey = newSigner(t).publicKey()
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
		Root: root, Binary: binary, Server: "https://api.example.com", Token: "ssmt_secret",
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

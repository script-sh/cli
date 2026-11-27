package pull

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/script-sh/cli/internal/api"
	"github.com/script-sh/cli/internal/config"
	"github.com/script-sh/cli/internal/minisign/minisigntest"
)

const (
	asked       = "0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a00"
	itsVersion  = "0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a01"
	otherBook   = "0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4b00"
	otherScript = "0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4b01"
)

type lyingServer struct {
	signer   minisigntest.Signer
	resolves string
	scripts  map[string]minisigntest.Script
}

func (l *lyingServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == "/api/v1/signing-key":
		fmt.Fprintf(w, `{"enabled": true, "key_id": %q, "public_key": %q}`, l.signer.KeyID(), l.signer.PublicKey())
	case strings.HasPrefix(r.URL.Path, "/api/v1/playbooks/"):
		fmt.Fprintf(w, `{"id": %q, "current_version": {"id": %q}}`, strings.TrimPrefix(r.URL.Path, "/api/v1/playbooks/"), l.resolves)
	case strings.HasPrefix(r.URL.Path, "/pull/"):
		id, wantsSignature := strings.CutSuffix(strings.TrimPrefix(r.URL.Path, "/pull/"), "/signature")
		about, ok := l.scripts[id]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		script := "echo " + about.Version + "\n"
		if wantsSignature {
			io.WriteString(w, l.signer.SignScript([]byte(script), about))
			return
		}
		io.WriteString(w, script)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func TestAPlaybookIdIsCheckedAgainstWhatWasTypedNotWhatResolveAnswered(t *testing.T) {
	for _, c := range []struct {
		name     string
		resolves string
		accepted bool
	}{
		{"resolved to its own version", itsVersion, true},
		{"resolved to another playbook's version", otherScript, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			server := &lyingServer{signer: minisigntest.New(), resolves: c.resolves, scripts: map[string]minisigntest.Script{
				itsVersion:  {Playbook: asked, Version: itsVersion, Number: 2},
				otherScript: {Playbook: otherBook, Version: otherScript, Number: 7},
			}}
			address := httptest.NewServer(server)
			t.Cleanup(address.Close)
			dir := config.Dir{Path: t.TempDir()}
			if err := dir.SaveSession(&config.Session{
				Server: address.URL, RefreshToken: "r", AccessToken: "a", AccessExpiresAt: time.Now().Add(time.Hour),
			}); err != nil {
				t.Fatal(err)
			}
			fetcher := Fetcher{Client: api.New(address.URL, dir), Dir: dir, Verify: true, Notice: io.Discard}

			script, err := fetcher.Fetch(context.Background(), asked)

			if c.accepted && (err != nil || script.Version != itsVersion) {
				t.Fatalf("%v %+v", err, script)
			}
			if !c.accepted && err == nil {
				t.Fatalf("ran version %s of playbook %s when %s was asked for", script.Version, script.Playbook, asked)
			}
		})
	}
}

type shortServer struct {
	lyingServer
	resolvesShort string
	fetched       []string
}

func (s *shortServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if short, ok := strings.CutPrefix(r.URL.Path, "/api/v1/short-ids/"); ok {
		if s.resolvesShort == "" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		fmt.Fprintf(w, `{"short_id": %q, "playbook_id": %q, "version_id": %q}`, short, otherBook, s.resolvesShort)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/pull/") && !strings.HasSuffix(r.URL.Path, "/signature") {
		s.fetched = append(s.fetched, strings.TrimPrefix(r.URL.Path, "/pull/"))
	}
	s.lyingServer.ServeHTTP(w, r)
}

func TestAShortIdIsResolvedAndBoundWhenSignedInAndFetchedAsTypedOtherwise(t *testing.T) {
	const short = "Ab3dE6gH"
	for _, c := range []struct {
		name          string
		signedIn      bool
		resolvesShort string
		fetched       string
		bound         string
		accepted      bool
	}{
		{"signed in, resolved to the version it serves", true, itsVersion, itsVersion, itsVersion, true},
		{"signed in, resolved to a version served as another", true, otherScript, otherScript, "", false},
		{"signed in, not visible to the account", true, "", short, "", true},
		{"not signed in", false, itsVersion, short, "", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			signer := minisigntest.New()
			server := &shortServer{resolvesShort: c.resolvesShort, lyingServer: lyingServer{signer: signer, scripts: map[string]minisigntest.Script{
				itsVersion:  {Playbook: asked, Version: itsVersion, Number: 2},
				short:       {Playbook: asked, Version: itsVersion, Number: 2},
				otherScript: {Playbook: asked, Version: itsVersion, Number: 2},
			}}}
			address := httptest.NewServer(server)
			t.Cleanup(address.Close)
			dir := config.Dir{Path: t.TempDir()}
			if c.signedIn {
				if err := dir.SaveSession(&config.Session{
					Server: address.URL, RefreshToken: "r", AccessToken: "a", AccessExpiresAt: time.Now().Add(time.Hour),
				}); err != nil {
					t.Fatal(err)
				}
			}
			fetcher := Fetcher{Client: api.New(address.URL, dir), Dir: dir, Verify: true, Notice: io.Discard}

			script, err := fetcher.Fetch(context.Background(), short)

			if len(server.fetched) != 1 || server.fetched[0] != c.fetched {
				t.Fatalf("fetched %v, want %s", server.fetched, c.fetched)
			}
			if c.accepted != (err == nil) || (err == nil && script.BoundTo != c.bound) {
				t.Fatalf("accepted %v (want %v), bound to %q (want %q): %v", err == nil, c.accepted, script.BoundTo, c.bound, err)
			}
		})
	}
}

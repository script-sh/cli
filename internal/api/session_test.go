package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/script-sh/cli/internal/config"
)

type rotatingServer struct {
	mu        sync.Mutex
	live      string
	retired   map[string]bool
	access    string
	refreshes int
	replays   int
}

func (s *rotatingServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch r.URL.Path {
	case "/api/v1/auth/refresh":
		var body struct {
			RefreshToken string `json:"refresh_token"`
		}
		json.NewDecoder(r.Body).Decode(&body)
		if body.RefreshToken != s.live {
			if s.retired[body.RefreshToken] {
				s.replays++
			}
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, `{"error": {"code": "invalid_refresh_token", "message": "Sign in again."}}`)
			return
		}
		time.Sleep(50 * time.Millisecond)
		s.refreshes++
		s.retired[s.live] = true
		s.live = fmt.Sprintf("refresh-%d", s.refreshes)
		s.access = fmt.Sprintf("access-%d", s.refreshes)
		http.SetCookie(w, &http.Cookie{Name: "refresh_token", Value: s.live, Path: "/api/v1/auth", Secure: true, HttpOnly: true})
		fmt.Fprintf(w, `{"access_token": %q, "expires_in": 900}`, s.access)
	case "/api/v1/users/me":
		if r.Header.Get("Authorization") != "Bearer "+s.access {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		fmt.Fprint(w, `{"id": 1, "email": "a@example.com"}`)
	}
}

func signedIn(t *testing.T, server *httptest.Server, refresh string) config.Dir {
	t.Helper()
	dir := config.Dir{Path: t.TempDir()}
	err := dir.SaveSession(&config.Session{
		Server:          server.URL,
		RefreshToken:    refresh,
		AccessToken:     "expired",
		AccessExpiresAt: time.Now().Add(-time.Minute),
	})
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestTwoProcessesRefreshingAtOnceRotateOnce(t *testing.T) {
	fake := &rotatingServer{live: "refresh-0", retired: map[string]bool{}}
	server := httptest.NewServer(fake)
	defer server.Close()
	dir := signedIn(t, server, "refresh-0")

	var wait sync.WaitGroup
	errs := make([]error, 4)
	for i := range errs {
		wait.Add(1)
		go func() {
			defer wait.Done()
			_, errs[i] = New(server.URL, dir).Me(context.Background())
		}()
	}
	wait.Wait()

	for _, err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if fake.refreshes != 1 || fake.replays != 0 {
		t.Fatalf("%d refreshes, %d replays of a retired token", fake.refreshes, fake.replays)
	}
	stored, _ := dir.LoadSession()
	if stored.RefreshToken != "refresh-1" {
		t.Fatalf("stored %q", stored.RefreshToken)
	}
}

func TestARefusedRefreshEndsTheSession(t *testing.T) {
	fake := &rotatingServer{live: "refresh-0", retired: map[string]bool{}}
	server := httptest.NewServer(fake)
	defer server.Close()
	dir := signedIn(t, server, "stolen-and-revoked")

	_, err := New(server.URL, dir).Me(context.Background())

	if err != ErrSessionEnded {
		t.Fatalf("%v", err)
	}
	stored, _ := dir.LoadSession()
	if stored.SignedIn() || strings.Contains(stored.AccessToken, "expired") {
		t.Fatalf("the session is still stored: %+v", stored)
	}
}

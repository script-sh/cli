package pull

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/script-sh/cli/internal/api"
	"github.com/script-sh/cli/internal/config"
	"github.com/script-sh/cli/internal/minisign"
)

const maxScriptBytes = 16 << 20

var shortID = regexp.MustCompile(`^[0-9A-Za-z]{8}$`)

func IsShortID(text string) bool {
	return shortID.MatchString(text)
}

type Script struct {
	Bytes    []byte
	Playbook string
	Version  string
	Number   int
	SHA256   string
	Compiler int
	KeyID    string
	Verified bool
	Fetched  string
	BoundTo  string
}

type RefusedError struct {
	Reason string
}

func (e *RefusedError) Error() string {
	return "refusing the script: " + e.Reason
}

type UnreachableError struct {
	Err error
}

func (e *UnreachableError) Error() string {
	return e.Err.Error()
}

func (e *UnreachableError) Unwrap() error {
	return e.Err
}

var errNotSigning = &RefusedError{Reason: "this server does not sign scripts; pass --no-verify to run unsigned scripts"}

type Fetcher struct {
	Client    *api.Client
	Dir       config.Dir
	Bearer    string
	Verify    bool
	Notice    io.Writer
	PublicKey string
}

func Bearer(client *api.Client) string {
	if token := os.Getenv("SCRIPTSH_TOKEN"); token != "" {
		return token
	}
	session, err := client.Session()
	if err != nil || session == nil {
		return ""
	}
	return session.PullToken
}

type target struct {
	fetch string
	bound string
}

func (f Fetcher) signedIn() bool {
	session, err := f.Client.Session()
	return err == nil && session.SignedIn()
}

func (f Fetcher) resolve(ctx context.Context, asked string) target {
	if !f.signedIn() {
		if IsShortID(asked) {
			return target{fetch: asked}
		}
		return target{fetch: asked, bound: asked}
	}
	playbookID := asked
	if IsShortID(asked) {
		resolved, err := f.Client.ResolveShortID(ctx, asked)
		if err != nil {
			return target{fetch: asked}
		}
		if resolved.VersionID != nil {
			return target{fetch: *resolved.VersionID, bound: *resolved.VersionID}
		}
		playbookID = resolved.PlaybookID
	}
	playbook, err := f.Client.Playbook(ctx, playbookID)
	if err != nil || playbook.CurrentVersion.ID == "" {
		return target{fetch: playbookID, bound: playbookID}
	}
	return target{fetch: playbook.CurrentVersion.ID, bound: playbookID}
}

func (f Fetcher) Fetch(ctx context.Context, asked string) (Script, error) {
	at := f.resolve(ctx, asked)
	address := "/pull/" + url.PathEscape(at.fetch)
	if !f.Verify {
		fmt.Fprintln(f.Notice, "scriptsh: signature verification is OFF (--no-verify)")
		body, err := f.get(ctx, address)
		return Script{Bytes: body, Fetched: at.fetch}, err
	}
	key, err := f.trustedKey(ctx)
	if err != nil {
		return Script{}, err
	}
	signature, err := f.get(ctx, address+"/signature")
	if err != nil {
		var apiErr *api.Error
		if errors.As(err, &apiErr) && apiErr.Status == http.StatusNotFound && apiErr.Message == "this server does not sign scripts." {
			return Script{}, errNotSigning
		}
		return Script{}, err
	}
	body, err := f.get(ctx, address)
	if err != nil {
		return Script{}, err
	}
	signed, err := minisign.Verify(key, body, string(signature))
	if errors.Is(err, minisign.ErrOtherKey) {
		return Script{}, f.rotated(ctx, key)
	}
	if err != nil {
		return Script{}, &RefusedError{Reason: err.Error()}
	}
	if at.bound != "" && !strings.EqualFold(signed.Version, at.bound) && !strings.EqualFold(signed.Playbook, at.bound) {
		return Script{}, &RefusedError{Reason: fmt.Sprintf("it is signed as version %s of playbook %s, and you asked for %s", signed.Version, signed.Playbook, at.bound)}
	}
	return Script{
		Bytes: body, Playbook: signed.Playbook, Version: signed.Version, Number: signed.Number, SHA256: signed.SHA256,
		Compiler: signed.Compiler, KeyID: key.IDString(), Verified: true, Fetched: at.fetch, BoundTo: at.bound,
	}, nil
}

func (f Fetcher) get(ctx context.Context, path string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.Client.Server+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", api.UserAgent())
	if f.Bearer != "" {
		req.Header.Set("Authorization", "Bearer "+f.Bearer)
	}
	resp, err := f.Client.HTTP.Do(req)
	if err != nil {
		return nil, &UnreachableError{Err: fmt.Errorf("cannot reach %s: %w", f.Client.Server, err)}
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxScriptBytes+1))
	if err != nil {
		return nil, &UnreachableError{Err: err}
	}
	if resp.StatusCode != http.StatusOK {
		return nil, pullError(resp.StatusCode, body)
	}
	if len(body) > maxScriptBytes {
		return nil, &RefusedError{Reason: "the script is larger than 16 MiB"}
	}
	return body, nil
}

func pullError(status int, body []byte) error {
	message := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(string(body)), "#"))
	message = strings.TrimSpace(strings.TrimPrefix(message, "script.sh:"))
	if line, _, found := strings.Cut(message, "\n"); found {
		message = line
	}
	return &api.Error{Status: status, Message: message}
}

func (f Fetcher) trustedKey(ctx context.Context) (minisign.PublicKey, error) {
	if f.PublicKey != "" {
		return minisign.ParsePublicKey(f.PublicKey)
	}
	settings, err := f.Dir.LoadSettings()
	if err != nil {
		return minisign.PublicKey{}, err
	}
	if pinned, ok := settings.PinnedKeys[f.Client.Server]; ok {
		return minisign.ParsePublicKey(pinned.PublicKey)
	}
	served, err := f.Client.SigningKey(ctx)
	if err != nil {
		return minisign.PublicKey{}, err
	}
	if !served.Enabled || served.PublicKey == nil {
		return minisign.PublicKey{}, errNotSigning
	}
	key, err := minisign.ParsePublicKey(*served.PublicKey)
	if err != nil {
		return minisign.PublicKey{}, err
	}
	if err := Pin(f.Dir, f.Client.Server, *served.PublicKey, key); err != nil {
		return minisign.PublicKey{}, err
	}
	fmt.Fprintf(f.Notice, "scriptsh: pinned the signing key %s of %s\n", key.IDString(), f.Client.Server)
	return key, nil
}

func (f Fetcher) rotated(ctx context.Context, pinned minisign.PublicKey) error {
	served, err := f.Client.SigningKey(ctx)
	now := "an unknown key"
	if err == nil && served.KeyID != nil {
		now = "key " + *served.KeyID
	}
	return &RefusedError{Reason: fmt.Sprintf("it is signed with %s, and the key pinned for %s is %s; if the server rotated its key, check the new id out of band and run: scriptsh key pin --replace", now, f.Client.Server, pinned.IDString())}
}

func Pin(dir config.Dir, server, text string, key minisign.PublicKey) error {
	settings, err := dir.LoadSettings()
	if err != nil {
		return err
	}
	if settings.PinnedKeys == nil {
		settings.PinnedKeys = map[string]config.PinnedKey{}
	}
	settings.PinnedKeys[server] = config.PinnedKey{KeyID: key.IDString(), PublicKey: text, PinnedAt: time.Now().UTC()}
	return dir.SaveSettings(settings)
}

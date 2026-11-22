package pull

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/script-sh/cli/internal/api"
	"github.com/script-sh/cli/internal/config"
	"github.com/script-sh/cli/internal/minisign"
)

const maxScriptBytes = 16 << 20

type Script struct {
	Bytes    []byte
	Playbook string
	Version  string
	Number   int
	SHA256   string
	Verified bool
}

type Fetcher struct {
	Client *api.Client
	Dir    config.Dir
	Bearer string
	Verify bool
	Notice io.Writer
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

func (f Fetcher) resolve(ctx context.Context, id string) string {
	session, err := f.Client.Session()
	if err != nil || !session.SignedIn() {
		return id
	}
	playbook, err := f.Client.Playbook(ctx, id)
	if err != nil || playbook.CurrentVersion.ID == "" {
		return id
	}
	return playbook.CurrentVersion.ID
}

func (f Fetcher) Fetch(ctx context.Context, asked string) (Script, error) {
	id := f.resolve(ctx, asked)
	if !f.Verify {
		fmt.Fprintln(f.Notice, "scriptsh: signature verification is OFF (--no-verify)")
		body, err := f.get(ctx, "/pull/"+url.PathEscape(id))
		return Script{Bytes: body}, err
	}
	key, err := f.pinnedKey(ctx)
	if err != nil {
		return Script{}, err
	}
	signature, err := f.get(ctx, "/pull/"+url.PathEscape(id)+"/signature")
	if err != nil {
		var apiErr *api.Error
		if errors.As(err, &apiErr) && apiErr.Status == http.StatusNotFound && apiErr.Message == "this server does not sign scripts." {
			return Script{}, errors.New("this server does not sign scripts; pass --no-verify to run unsigned scripts")
		}
		return Script{}, err
	}
	body, err := f.get(ctx, "/pull/"+url.PathEscape(id))
	if err != nil {
		return Script{}, err
	}
	signed, err := minisign.Verify(key, body, string(signature))
	if errors.Is(err, minisign.ErrOtherKey) {
		return Script{}, f.rotated(ctx, key)
	}
	if err != nil {
		return Script{}, fmt.Errorf("refusing the script: %w", err)
	}
	if !strings.EqualFold(signed.Version, asked) && !strings.EqualFold(signed.Playbook, asked) {
		return Script{}, fmt.Errorf("refusing the script: it is signed as version %s of playbook %s, and you asked for %s", signed.Version, signed.Playbook, asked)
	}
	return Script{
		Bytes: body, Playbook: signed.Playbook, Version: signed.Version, Number: signed.Number, SHA256: signed.SHA256, Verified: true,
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
		return nil, fmt.Errorf("cannot reach %s: %w", f.Client.Server, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxScriptBytes+1))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, pullError(resp.StatusCode, body)
	}
	if len(body) > maxScriptBytes {
		return nil, errors.New("the script is larger than 16 MiB")
	}
	return body, nil
}

func pullError(status int, body []byte) error {
	message := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(string(body)), "#"))
	return &api.Error{Status: status, Message: message}
}

func (f Fetcher) pinnedKey(ctx context.Context) (minisign.PublicKey, error) {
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
		return minisign.PublicKey{}, errors.New("this server does not sign scripts; pass --no-verify to run unsigned scripts")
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
	return fmt.Errorf("refusing the script: it is signed with %s, and the key pinned for %s is %s.\nIf the server rotated its key, check the new id out of band and run: scriptsh key pin --replace", now, f.Client.Server, pinned.IDString())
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

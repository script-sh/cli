package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

const DefaultServer = "http://localhost:8000"

type Dir struct {
	Path string
}

func Locate() (Dir, error) {
	if dir := os.Getenv("SCRIPTSH_CONFIG_DIR"); dir != "" {
		return Dir{Path: dir}, nil
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return Dir{}, fmt.Errorf("no configuration directory: %w", err)
	}
	return Dir{Path: filepath.Join(base, "scriptsh")}, nil
}

func (d Dir) ensure() error {
	if err := os.MkdirAll(d.Path, 0o700); err != nil {
		return err
	}
	return os.Chmod(d.Path, 0o700)
}

func (d Dir) file(name string) string {
	return filepath.Join(d.Path, name)
}

type Settings struct {
	Server     string               `json:"server,omitempty"`
	PinnedKeys map[string]PinnedKey `json:"pinned_keys,omitempty"`
}

type PinnedKey struct {
	KeyID     string    `json:"key_id"`
	PublicKey string    `json:"public_key"`
	PinnedAt  time.Time `json:"pinned_at"`
}

type Session struct {
	Server          string    `json:"server"`
	Email           string    `json:"email,omitempty"`
	RefreshToken    string    `json:"refresh_token,omitempty"`
	AccessToken     string    `json:"access_token,omitempty"`
	AccessExpiresAt time.Time `json:"access_expires_at"`
	PullToken       string    `json:"pull_token,omitempty"`
	PullTokenID     int64     `json:"pull_token_id,omitempty"`
}

func (s *Session) SignedIn() bool {
	return s != nil && s.RefreshToken != ""
}

func (d Dir) LoadSettings() (Settings, error) {
	var settings Settings
	err := readJSON(d.file("config.json"), &settings)
	if errors.Is(err, fs.ErrNotExist) {
		return Settings{}, nil
	}
	return settings, err
}

func (d Dir) SaveSettings(settings Settings) error {
	if err := d.ensure(); err != nil {
		return err
	}
	return writeJSON(d.file("config.json"), settings, 0o600)
}

func (d Dir) LoadSession() (*Session, error) {
	var session Session
	err := readJSON(d.file("credentials.json"), &session)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &session, nil
}

func (d Dir) SaveSession(session *Session) error {
	if err := d.ensure(); err != nil {
		return err
	}
	return writeJSON(d.file("credentials.json"), session, 0o600)
}

func (d Dir) DeleteSession() error {
	err := os.Remove(d.file("credentials.json"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

func (s Settings) ServerOr(flag string, session *Session) string {
	switch {
	case flag != "":
		return flag
	case os.Getenv("SCRIPTSH_SERVER") != "":
		return os.Getenv("SCRIPTSH_SERVER")
	case session != nil && session.Server != "":
		return session.Server
	case s.Server != "":
		return s.Server
	default:
		return DefaultServer
	}
}

func readJSON(path string, into any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, into); err != nil {
		return fmt.Errorf("%s is not valid: %w", path, err)
	}
	return nil
}

func writeJSON(path string, value any, mode os.FileMode) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	temp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(temp.Name())
	if err := temp.Chmod(mode); err != nil {
		temp.Close()
		return err
	}
	if _, err := temp.Write(append(data, '\n')); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	return os.Rename(temp.Name(), path)
}

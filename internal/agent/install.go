package agent

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	unitName    = "scriptsh-agent.service"
	installedAt = "/usr/local/bin/scriptsh"
)

type Install struct {
	Root       string
	Binary     string
	Server     string
	Insecure   bool
	Token      string
	Enrolled   bool
	Playbooks  []string
	PublicKey  string
	EnvFile    string
	Interval   time.Duration
	Heartbeat  time.Duration
	RetryAfter time.Duration
	CheckEvery time.Duration
	FixDrift   bool
	ScanRoots  []string
}

type Paths struct {
	Binary   string
	Unit     string
	Token    string
	Env      string
	StateDir string
	OnDisk   string
}

func PathsUnder(root string) Paths {
	return Paths{
		Binary:   filepath.Join(root, installedAt),
		Unit:     filepath.Join(root, "/etc/systemd/system", unitName),
		Token:    filepath.Join(root, "/etc/scriptsh/agent.token"),
		Env:      filepath.Join(root, "/etc/scriptsh/agent.env"),
		StateDir: "/var/lib/scriptsh",
		OnDisk:   filepath.Join(root, "/var/lib/scriptsh"),
	}
}

func quoteUnitArg(value string) string {
	if value != "" && !strings.ContainsAny(value, " \t\"'\\%$;") {
		return value
	}
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, `%`, `%%`, `$`, `$$`).Replace(value) + `"`
}

func (i Install) heartbeat() time.Duration {
	if i.Heartbeat <= 0 {
		return DefaultHeartbeat
	}
	return i.Heartbeat
}

func (i Install) unit(paths Paths, withEnv bool) string {
	args := []string{installedAt, "agent", "run",
		"--server", i.Server,
		"--state-dir", paths.StateDir,
		"--interval", i.Interval.String(),
		"--heartbeat", i.heartbeat().String(),
		"--retry-after", i.RetryAfter.String(),
	}
	if i.Insecure {
		args = append(args, "--insecure")
	}
	if !i.Enrolled {
		args = append(args, "--token-file", "/etc/scriptsh/agent.token")
	}
	for _, id := range i.Playbooks {
		args = append(args, "--playbook", id)
	}
	if i.CheckEvery > 0 {
		args = append(args, "--check-every", i.CheckEvery.String())
	}
	if i.FixDrift {
		args = append(args, "--fix-drift")
	}
	for _, root := range i.ScanRoots {
		args = append(args, "--scan-root", root)
	}
	if withEnv {
		args = append(args, "--env-file", "/etc/scriptsh/agent.env")
	}
	args = append(args, "--public-key", i.PublicKey)
	for n, arg := range args {
		args[n] = quoteUnitArg(arg)
	}
	return `[Unit]
Description=script.sh agent: keeps this server on its playbooks' latest versions
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=` + strings.Join(args, " ") + `
Restart=always
RestartSec=30
KillMode=mixed
TimeoutStopSec=15min

[Install]
WantedBy=multi-user.target
`
}

func copyFile(from, to string, mode os.FileMode) error {
	source, err := os.Open(from)
	if err != nil {
		return err
	}
	defer source.Close()
	if err := os.MkdirAll(filepath.Dir(to), 0o755); err != nil {
		return err
	}
	temp, err := os.CreateTemp(filepath.Dir(to), "."+filepath.Base(to)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(temp.Name())
	if _, err := io.Copy(temp, source); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Chmod(mode); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	return os.Rename(temp.Name(), to)
}

func writeFile(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	if err := writeAtomically(path, data); err != nil {
		return err
	}
	return os.Chmod(path, mode)
}

func systemctl(args ...string) error {
	output, err := exec.Command("systemctl", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(output)))
	}
	return nil
}

func ServiceManagerReady(root string) error {
	if root != "" && root != "/" {
		return nil
	}
	return serviceManagerAt("/run/systemd/system", exec.LookPath)
}

func serviceManagerAt(runDir string, lookPath func(string) (string, error)) error {
	info, err := os.Stat(runDir)
	if err == nil && info.IsDir() {
		if _, err := lookPath("systemctl"); err == nil {
			return nil
		}
	}
	return errors.New("this server does not run systemd, and the agent installs as a systemd service: run `scriptsh agent run` under your own init system instead")
}

func AlreadyConnected(state State, tokenGiven bool) error {
	if state.Credential == "" || !tokenGiven {
		return nil
	}
	name := ""
	if state.MachineName != "" {
		name = " (" + state.MachineName + ")"
	}
	return fmt.Errorf("this server is already connected as machine %s%s; to move it, run: sudo scriptsh agent enroll --replace", state.MachineID, name)
}

func (i Install) Apply() (Paths, error) {
	if !i.Enrolled && !strings.HasPrefix(i.Token, "ssmt_") {
		return Paths{}, errors.New("the agent needs a machine token (ssmt_…); create one in the workspace's Settings → Machine tokens")
	}
	if len(i.Playbooks) == 0 && !i.Enrolled {
		return Paths{}, errors.New("no playbooks to follow: pass --playbook <id>, or enrol the machine to take jobs")
	}
	if i.PublicKey == "" {
		return Paths{}, errors.New("the agent needs the server's signing key: pass --public-key or --key-id")
	}
	live := i.Root == "" || i.Root == "/"
	if live && os.Geteuid() != 0 {
		return Paths{}, errors.New("installing the agent needs root: run it with sudo")
	}
	paths := PathsUnder(i.Root)
	if i.Binary != paths.Binary {
		if err := copyFile(i.Binary, paths.Binary, 0o755); err != nil {
			return Paths{}, fmt.Errorf("copying the binary to %s: %w", paths.Binary, err)
		}
	}
	if !i.Enrolled {
		if err := writeFile(paths.Token, []byte(i.Token+"\n"), 0o600); err != nil {
			return Paths{}, err
		}
	}
	withEnv := i.EnvFile != ""
	if withEnv {
		if err := copyFile(i.EnvFile, paths.Env, 0o600); err != nil {
			return Paths{}, err
		}
	}
	if err := writeFile(paths.Unit, []byte(i.unit(paths, withEnv)), 0o644); err != nil {
		return Paths{}, err
	}
	if !live {
		return paths, nil
	}
	if err := systemctl("daemon-reload"); err != nil {
		return paths, err
	}
	if err := systemctl("enable", "--now", unitName); err != nil {
		return paths, err
	}
	return paths, systemctl("restart", unitName)
}

func Uninstall(root string) error {
	live := root == "" || root == "/"
	if live && os.Geteuid() != 0 {
		return errors.New("removing the agent needs root: run it with sudo")
	}
	paths := PathsUnder(root)
	if live {
		_ = systemctl("disable", "--now", unitName)
	}
	for _, path := range []string{paths.Unit, paths.Token, paths.Env} {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	_ = os.Remove(filepath.Dir(paths.Token))
	if live {
		return systemctl("daemon-reload")
	}
	return nil
}

func ReplaceKey(stateDir, server, publicKey string) error {
	s := store{dir: stateDir}
	release, err := s.lock()
	if err != nil {
		return err
	}
	defer release()
	state, err := s.load()
	if err != nil {
		return err
	}
	if state.Server != "" && state.Server != strings.TrimRight(server, "/") {
		return fmt.Errorf("the state in %s belongs to %s", stateDir, state.Server)
	}
	state.Server = strings.TrimRight(server, "/")
	state.PublicKey = publicKey
	return s.save(state)
}

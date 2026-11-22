package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"time"

	"golang.org/x/sys/unix"
)

const keptLogs = 20

type Followed struct {
	ETag      string    `json:"etag,omitempty"`
	Version   string    `json:"version,omitempty"`
	Number    int       `json:"number,omitempty"`
	SHA256    string    `json:"sha256,omitempty"`
	Held      string    `json:"held,omitempty"`
	Result    string    `json:"result,omitempty"`
	ExitCode  int       `json:"exit_code"`
	RanAt     time.Time `json:"ran_at,omitzero"`
	Check     string    `json:"check,omitempty"`
	CheckedAt time.Time `json:"checked_at,omitzero"`
	SeenAt    time.Time `json:"seen_at,omitzero"`
	Problem   string    `json:"problem,omitempty"`
}

type State struct {
	Server      string               `json:"server"`
	PublicKey   string               `json:"public_key,omitempty"`
	MachineID   string               `json:"machine_id,omitempty"`
	MachineName string               `json:"machine_name,omitempty"`
	Credential  string               `json:"credential,omitempty"`
	FactsHash   string               `json:"facts_hash,omitempty"`
	FactsSentAt time.Time            `json:"facts_sent_at,omitzero"`
	Playbooks   map[string]*Followed `json:"playbooks"`
}

type store struct {
	dir string
}

func (s store) path(parts ...string) string {
	return filepath.Join(append([]string{s.dir}, parts...)...)
}

func (s store) lock() (func(), error) {
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(s.path("agent.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		file.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, fmt.Errorf("another agent is running on %s", s.dir)
		}
		return nil, err
	}
	return func() {
		_ = unix.Flock(int(file.Fd()), unix.LOCK_UN)
		_ = file.Close()
	}, nil
}

func ReadState(dir string) (*State, error) {
	return store{dir: dir}.load()
}

func (s store) load() (*State, error) {
	state := &State{Playbooks: map[string]*Followed{}}
	data, err := os.ReadFile(s.path("agent.json"))
	if errors.Is(err, fs.ErrNotExist) {
		return state, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, state); err != nil {
		return nil, fmt.Errorf("%s is not valid: %w", s.path("agent.json"), err)
	}
	if state.Playbooks == nil {
		state.Playbooks = map[string]*Followed{}
	}
	return state, nil
}

func (s store) save(state *State) error {
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomically(s.path("agent.json"), append(data, '\n'))
}

func writeAtomically(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	temp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(temp.Name())
	if err := temp.Chmod(0o600); err != nil {
		temp.Close()
		return err
	}
	if _, err := temp.Write(data); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	return os.Rename(temp.Name(), path)
}

func (s store) keepScript(playbook string, script []byte, signature string) error {
	if err := writeAtomically(s.path("scripts", playbook+".sh"), script); err != nil {
		return err
	}
	return writeAtomically(s.path("scripts", playbook+".sh.minisig"), []byte(signature))
}

func (s store) keptScript(playbook string) ([]byte, string, error) {
	script, err := os.ReadFile(s.path("scripts", playbook+".sh"))
	if err != nil {
		return nil, "", err
	}
	signature, err := os.ReadFile(s.path("scripts", playbook+".sh.minisig"))
	return script, string(signature), err
}

func (s store) newReport() (string, error) {
	dir, err := filepath.Abs(s.path("reports"))
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	file, err := os.CreateTemp(dir, "run-*.query")
	if err != nil {
		return "", err
	}
	return file.Name(), file.Close()
}

func (s store) newLog(playbook, kind string, at time.Time) (*os.File, error) {
	dir := s.path("logs", playbook)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err == nil && len(entries) >= keptLogs {
		names := make([]string, 0, len(entries))
		for _, entry := range entries {
			names = append(names, entry.Name())
		}
		sort.Strings(names)
		for _, name := range names[:len(names)-keptLogs+1] {
			_ = os.Remove(filepath.Join(dir, name))
		}
	}
	name := at.UTC().Format("20060102T150405.000Z") + "-" + kind + ".log"
	return os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
}

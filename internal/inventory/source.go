package inventory

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"time"
)

var DefaultScanRoots = []string{"/opt", "/srv", "/var/www", "/home/*", "/root"}

const DockerSocket = "/var/run/docker.sock"

type Source struct {
	Root         string
	Run          func(ctx context.Context, name string, args ...string) ([]byte, error)
	Now          func() time.Time
	ScanRoots    []string
	DockerSocket string
}

func System(scanRoots []string) Source {
	if len(scanRoots) == 0 {
		scanRoots = DefaultScanRoots
	}
	return Source{
		Root:         "/",
		Run:          lowPriority,
		Now:          time.Now,
		ScanRoots:    scanRoots,
		DockerSocket: DockerSocket,
	}
}

func lowPriority(ctx context.Context, name string, args ...string) ([]byte, error) {
	if _, err := exec.LookPath(name); err != nil {
		return nil, err
	}
	command := append([]string{name}, args...)
	if _, err := exec.LookPath("ionice"); err == nil {
		command = append([]string{"ionice", "-c3"}, command...)
	}
	if _, err := exec.LookPath("nice"); err == nil {
		command = append([]string{"nice", "-n", "10"}, command...)
	}
	cmd := exec.CommandContext(ctx, command[0], command[1:]...)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	return cmd.Output()
}

func (s Source) path(absolute string) string {
	return strings.TrimRight(s.Root, "/") + absolute
}

func (s Source) read(absolute string) string {
	data, err := ReadRegular(s.path(absolute))
	if err != nil {
		return ""
	}
	return string(data)
}

func (s Source) now() time.Time {
	if s.Now == nil {
		return time.Now()
	}
	return s.Now()
}

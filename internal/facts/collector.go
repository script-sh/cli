package facts

import (
	"context"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

var packageDatabases = []string{"/var/lib/dpkg/status", "/lib/apk/db/installed"}

type databaseStamp struct {
	path  string
	mtime int64
	size  int64
}

type Collector struct {
	source  Source
	mutex   sync.Mutex
	stamp   databaseStamp
	cached  *Packages
	scanned bool
}

func NewCollector(source Source) *Collector {
	return &Collector{source: source}
}

func (c *Collector) stampNow() (databaseStamp, bool) {
	for _, path := range packageDatabases {
		info, err := os.Stat(strings.TrimRight(c.source.Root, "/") + path)
		if err == nil {
			return databaseStamp{path: path, mtime: info.ModTime().UnixNano(), size: info.Size()}, true
		}
	}
	return databaseStamp{}, false
}

func (c *Collector) packages(ctx context.Context) *Packages {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	stamp, found := c.stampNow()
	if found && c.scanned && stamp == c.stamp {
		return c.cached
	}
	c.cached = packages(ctx, c.source)
	c.stamp, c.scanned = stamp, found
	return c.cached
}

func (c *Collector) Collect(ctx context.Context, schema int) Facts {
	s := c.source
	hostname, _ := os.Hostname()
	facts := Facts{
		Schema:        schema,
		Hostname:      hostname,
		OS:            ParseOSRelease(s.read("/etc/os-release")),
		CPUs:          runtime.NumCPU(),
		MemoryMB:      memoryMB(s.read("/proc/meminfo")),
		Disks:         disks(s.read("/proc/mounts")),
		Services:      []Service{},
		UptimeSeconds: uptime(s.read("/proc/uptime")),
		CollectedAt:   s.Now().UTC().Truncate(time.Second),
	}
	var name unix.Utsname
	if unix.Uname(&name) == nil {
		facts.Kernel = unix.ByteSliceToString(name.Release[:])
		facts.Arch = unix.ByteSliceToString(name.Machine[:])
	}
	facts.Packages = c.packages(ctx)
	facts.Services = services(ctx, s)
	if schema >= 2 {
		facts.Services = markFailed(ctx, s, facts.Services)
		users := ParsePasswd(s.read("/etc/passwd"), s.read("/etc/group"))
		facts.Users = users
		facts.Listening = Listen(s, users)
	}
	return facts
}

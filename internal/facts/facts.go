package facts

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const (
	maxPackages = 10_000
	maxServices = 1_000
	maxDisks    = 20
)

type OS struct {
	ID         string `json:"id"`
	VersionID  string `json:"version_id"`
	PrettyName string `json:"pretty_name"`
}

type Disk struct {
	Mount  string `json:"mount"`
	SizeMB int64  `json:"size_mb"`
	FreeMB int64  `json:"free_mb"`
}

type Packages struct {
	Manager   string            `json:"manager"`
	Items     map[string]string `json:"items"`
	Truncated bool              `json:"truncated"`
}

type Service struct {
	Name    string `json:"name"`
	Active  bool   `json:"active"`
	Enabled bool   `json:"enabled"`
}

type Facts struct {
	Schema        int       `json:"schema"`
	Hostname      string    `json:"hostname"`
	OS            OS        `json:"os"`
	Kernel        string    `json:"kernel"`
	Arch          string    `json:"arch"`
	CPUs          int       `json:"cpus"`
	MemoryMB      int64     `json:"memory_mb"`
	Disks         []Disk    `json:"disks"`
	Packages      *Packages `json:"packages,omitempty"`
	Services      []Service `json:"services"`
	UptimeSeconds int64     `json:"uptime_seconds"`
	CollectedAt   time.Time `json:"collected_at"`
}

func (f Facts) Hash() string {
	stable := f
	stable.CollectedAt = time.Time{}
	stable.UptimeSeconds = 0
	stable.Disks = nil
	data, _ := json.Marshal(stable)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

type Source struct {
	Root string
	Run  func(ctx context.Context, name string, args ...string) ([]byte, error)
	Now  func() time.Time
}

func System() Source {
	return Source{
		Root: "/",
		Run: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			if _, err := exec.LookPath(name); err != nil {
				return nil, err
			}
			return exec.CommandContext(ctx, name, args...).Output()
		},
		Now: time.Now,
	}
}

func (s Source) read(path string) string {
	data, err := os.ReadFile(strings.TrimRight(s.Root, "/") + path)
	if err != nil {
		return ""
	}
	return string(data)
}

func Collect(ctx context.Context, s Source) Facts {
	hostname, _ := os.Hostname()
	facts := Facts{
		Schema:        1,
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
	facts.Packages = packages(ctx, s)
	facts.Services = services(ctx, s)
	return facts
}

func ParseOSRelease(text string) OS {
	values := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		key, value, found := strings.Cut(strings.TrimSpace(line), "=")
		if found {
			values[key] = strings.Trim(value, `"'`)
		}
	}
	return OS{ID: values["ID"], VersionID: values["VERSION_ID"], PrettyName: values["PRETTY_NAME"]}
}

func memoryMB(meminfo string) int64 {
	for _, line := range strings.Split(meminfo, "\n") {
		if fields := strings.Fields(line); len(fields) >= 2 && fields[0] == "MemTotal:" {
			kb, _ := strconv.ParseInt(fields[1], 10, 64)
			return kb / 1024
		}
	}
	return 0
}

func uptime(text string) int64 {
	fields := strings.Fields(text)
	if len(fields) == 0 {
		return 0
	}
	seconds, _ := strconv.ParseFloat(fields[0], 64)
	return int64(seconds)
}

var realFilesystems = map[string]bool{
	"ext2": true, "ext3": true, "ext4": true, "xfs": true, "btrfs": true, "zfs": true,
	"vfat": true, "f2fs": true, "jfs": true, "reiserfs": true, "overlay": true,
}

func disks(mounts string) []Disk {
	var found []Disk
	seen := map[string]bool{}
	for _, line := range strings.Split(mounts, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || !realFilesystems[fields[2]] || seen[fields[0]] || len(found) >= maxDisks {
			continue
		}
		if info, err := os.Stat(fields[1]); err != nil || !info.IsDir() {
			continue
		}
		var stat unix.Statfs_t
		if unix.Statfs(fields[1], &stat) != nil {
			continue
		}
		seen[fields[0]] = true
		block := int64(stat.Bsize)
		found = append(found, Disk{
			Mount:  fields[1],
			SizeMB: int64(stat.Blocks) * block / (1 << 20),
			FreeMB: int64(stat.Bavail) * block / (1 << 20),
		})
	}
	return found
}

func packages(ctx context.Context, s Source) *Packages {
	if out, err := s.Run(ctx, "dpkg-query", "-W", "-f=${Package}\t${Version}\t${db:Status-Status}\n"); err == nil {
		return ParseDpkg(out)
	}
	if out, err := s.Run(ctx, "apk", "list", "-I"); err == nil {
		return ParseApk(out)
	}
	return nil
}

func bounded(manager string, items map[string]string) *Packages {
	result := &Packages{Manager: manager, Items: items}
	if len(items) <= maxPackages {
		return result
	}
	names := make([]string, 0, len(items))
	for name := range items {
		names = append(names, name)
	}
	sort.Strings(names)
	kept := make(map[string]string, maxPackages)
	for _, name := range names[:maxPackages] {
		kept[name] = items[name]
	}
	return &Packages{Manager: manager, Items: kept, Truncated: true}
}

func ParseDpkg(out []byte) *Packages {
	items := map[string]string{}
	scanner := bufio.NewScanner(bytes.NewReader(out))
	for scanner.Scan() {
		fields := strings.Split(scanner.Text(), "\t")
		if len(fields) == 3 && fields[2] == "installed" {
			items[fields[0]] = fields[1]
		}
	}
	return bounded("apt", items)
}

var apkPackage = regexp.MustCompile(`^(.+)-([0-9][^-]*-r[0-9]+)$`)

func ParseApk(out []byte) *Packages {
	items := map[string]string{}
	scanner := bufio.NewScanner(bytes.NewReader(out))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) == 0 {
			continue
		}
		if match := apkPackage.FindStringSubmatch(fields[0]); match != nil {
			items[match[1]] = match[2]
		}
	}
	return bounded("apk", items)
}

func services(ctx context.Context, s Source) []Service {
	if files, err := s.Run(ctx, "systemctl", "list-unit-files", "--type=service", "--no-legend", "--no-pager"); err == nil {
		active, _ := s.Run(ctx, "systemctl", "list-units", "--type=service", "--state=active", "--no-legend", "--no-pager", "--plain")
		return ParseSystemd(files, active)
	}
	if enabled, err := s.Run(ctx, "rc-update", "show"); err == nil {
		started, _ := s.Run(ctx, "rc-status", "--servicelist")
		return ParseOpenRC(enabled, started)
	}
	return []Service{}
}

func ParseSystemd(files, active []byte) []Service {
	running := map[string]bool{}
	for _, line := range strings.Split(string(active), "\n") {
		if fields := strings.Fields(line); len(fields) > 0 {
			running[strings.TrimSuffix(fields[0], ".service")] = true
		}
	}
	var found []Service
	for _, line := range strings.Split(string(files), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || !strings.HasSuffix(fields[0], ".service") || strings.Contains(fields[0], "@") {
			continue
		}
		name := strings.TrimSuffix(fields[0], ".service")
		found = append(found, Service{Name: name, Active: running[name], Enabled: fields[1] == "enabled"})
		if len(found) == maxServices {
			break
		}
	}
	return found
}

var openrcStatus = regexp.MustCompile(`^\s*(\S+)\s+\[\s*(\w+)\s*\]`)

func ParseOpenRC(enabled, started []byte) []Service {
	states := map[string]bool{}
	for _, line := range strings.Split(string(started), "\n") {
		if match := openrcStatus.FindStringSubmatch(line); match != nil {
			states[match[1]] = match[2] == "started"
		}
	}
	names := map[string]bool{}
	for _, line := range strings.Split(string(enabled), "\n") {
		name, _, found := strings.Cut(line, "|")
		if found && strings.TrimSpace(name) != "" {
			names[strings.TrimSpace(name)] = true
		}
	}
	for name := range states {
		if !names[name] {
			names[name] = false
		}
	}
	sorted := make([]string, 0, len(names))
	for name := range names {
		sorted = append(sorted, name)
	}
	sort.Strings(sorted)
	found := []Service{}
	for _, name := range sorted {
		found = append(found, Service{Name: name, Active: states[name], Enabled: names[name]})
		if len(found) == maxServices {
			break
		}
	}
	return found
}

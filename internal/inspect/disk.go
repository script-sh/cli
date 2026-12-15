package inspect

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
)

const (
	maxDepth   = 3
	maxEntries = 300
	diskBudget = 20 * time.Second
	blockBytes = 512
)

var pseudo = map[string]bool{
	"proc": true, "sysfs": true, "devtmpfs": true, "devpts": true, "cgroup": true, "cgroup2": true,
	"securityfs": true, "debugfs": true, "tracefs": true, "pstore": true, "bpf": true, "configfs": true,
	"fusectl": true, "mqueue": true, "hugetlbfs": true, "autofs": true, "binfmt_misc": true, "nsfs": true,
	"selinuxfs": true, "efivarfs": true, "squashfs": true,
}

type diskParams struct {
	Path  string `json:"path"`
	Depth int    `json:"depth"`
}

type diskEntry struct {
	Path  string `json:"path"`
	Bytes int64  `json:"bytes"`
}

type mount struct{ point, fstype string }

func mounts(root string) []mount {
	raw, err := os.ReadFile(filepath.Join(root, "proc", "self", "mounts"))
	if err != nil {
		return nil
	}
	var found []mount
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 3 {
			found = append(found, mount{point: strings.ReplaceAll(fields[1], `\040`, " "), fstype: fields[2]})
		}
	}
	return found
}

func within(path, point string) bool {
	return point == "/" || path == point || strings.HasPrefix(path, point+"/")
}

func mountOf(path string, all []mount) (mount, bool) {
	best, found := mount{}, false
	for _, candidate := range all {
		if within(path, candidate.point) && (!found || len(candidate.point) > len(best.point)) {
			best, found = candidate, true
		}
	}
	return best, found
}

func checkPath(path string, all []mount) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.Contains(path, "..") {
		return errors.New("path is absolute and clean, without ..")
	}
	where, found := mountOf(path, all)
	if !found || pseudo[where.fstype] {
		return errors.New("path is not on a disk")
	}
	return nil
}

func deviceOf(info fs.FileInfo) (uint64, bool) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return uint64(stat.Dev), true
}

func usedBytes(info fs.FileInfo) int64 {
	if stat, ok := info.Sys().(*syscall.Stat_t); ok {
		return stat.Blocks * blockBytes
	}
	return info.Size()
}

func diskUsage(ctx context.Context, host Host, raw json.RawMessage) (any, error) {
	params := diskParams{Depth: 2}
	if err := decode(raw, &params); err != nil {
		return nil, err
	}
	if params.Depth < 1 || params.Depth > maxDepth {
		return nil, errors.New("depth is between 1 and 3")
	}
	if err := checkPath(params.Path, mounts(host.Root)); err != nil {
		return nil, err
	}
	top, err := os.Lstat(params.Path)
	if err != nil || !top.IsDir() {
		return nil, errors.New("path is not a directory")
	}
	device, known := deviceOf(top)
	ctx, cancel := context.WithTimeout(ctx, diskBudget)
	defer cancel()
	sizes := map[string]int64{}
	complete := true
	walkErr := filepath.WalkDir(params.Path, func(path string, entry fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			complete = false
			return filepath.SkipAll
		}
		if err != nil {
			return nil
		}
		info, infoErr := entry.Info()
		if infoErr != nil {
			return nil
		}
		if entry.IsDir() && path != params.Path {
			if other, ok := deviceOf(info); known && ok && other != device {
				return filepath.SkipDir
			}
		}
		size := usedBytes(info)
		for at := path; ; at = filepath.Dir(at) {
			if depthBelow(params.Path, at) <= params.Depth {
				sizes[at] += size
			}
			if at == params.Path {
				break
			}
		}
		return nil
	})
	if walkErr != nil {
		return nil, walkErr
	}
	entries := make([]diskEntry, 0, len(sizes))
	for path, bytes := range sizes {
		entries = append(entries, diskEntry{Path: path, Bytes: bytes})
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Bytes != entries[j].Bytes {
			return entries[i].Bytes > entries[j].Bytes
		}
		return entries[i].Path < entries[j].Path
	})
	truncated := len(entries) > maxEntries
	if truncated {
		entries = entries[:maxEntries]
	}
	return map[string]any{"path": params.Path, "entries": entries, "truncated": truncated, "complete": complete}, nil
}

func depthBelow(top, path string) int {
	if path == top {
		return 0
	}
	relative := strings.TrimPrefix(strings.TrimPrefix(path, top), "/")
	return strings.Count(relative, "/") + 1
}

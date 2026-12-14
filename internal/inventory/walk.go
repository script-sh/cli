package inventory

import (
	"bufio"
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

const (
	maxRoots        = 50
	maxItemsPerRoot = 5000
	maxItemsTotal   = 20000
	maxDepth        = 4
)

var skippedNames = map[string]bool{".git": true, "proc": true, "sys": true, "dev": true}

type Budget struct {
	perRoot   int
	total     int
	Truncated bool
}

func (b *Budget) startRoot() { b.perRoot = 0 }

func (b *Budget) Take() bool {
	if b.perRoot >= maxItemsPerRoot || b.total >= maxItemsTotal {
		b.Truncated = true
		return false
	}
	b.perRoot++
	b.total++
	return true
}

func remoteMounts(mountinfo string) map[string]bool {
	mounts := map[string]bool{}
	scanner := bufio.NewScanner(strings.NewReader(mountinfo))
	for scanner.Scan() {
		before, after, found := strings.Cut(scanner.Text(), " - ")
		if !found {
			continue
		}
		fields := strings.Fields(before)
		kind := strings.Fields(after)
		if len(fields) < 5 || len(kind) == 0 {
			continue
		}
		fstype := kind[0]
		if strings.HasPrefix(fstype, "nfs") || fstype == "cifs" || strings.HasPrefix(fstype, "smb") ||
			strings.HasPrefix(fstype, "fuse.") || fstype == "9p" {
			mounts[fields[4]] = true
		}
	}
	return mounts
}

func expandRoots(patterns []string) []string {
	var roots []string
	seen := map[string]bool{}
	for _, pattern := range patterns {
		matches, err := filepath.Glob(pattern)
		if err != nil {
			continue
		}
		for _, match := range matches {
			if seen[match] || len(roots) >= maxRoots {
				continue
			}
			info, err := os.Lstat(match)
			if err != nil || !info.IsDir() {
				continue
			}
			seen[match] = true
			roots = append(roots, match)
		}
	}
	return roots
}

type Visit func(path string, entry fs.DirEntry, depth int) (descend bool)

func walkRoot(ctx context.Context, root string, remote map[string]bool, visit Visit) {
	_ = filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			if entry != nil && entry.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if entry.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		if !entry.IsDir() {
			visit(path, entry, depthOf(root, path))
			return nil
		}
		if path != root && (skippedNames[entry.Name()] || remote[path]) {
			return filepath.SkipDir
		}
		depth := depthOf(root, path)
		if depth > maxDepth {
			return filepath.SkipDir
		}
		if !visit(path, entry, depth) {
			return filepath.SkipDir
		}
		return nil
	})
}

func depthOf(root, path string) int {
	relative, err := filepath.Rel(root, path)
	if err != nil || relative == "." {
		return 0
	}
	return strings.Count(relative, string(filepath.Separator)) + 1
}

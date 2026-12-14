package inventory

import (
	"context"
	"encoding/json"
	"io/fs"
	"path/filepath"
	"sort"
)

func ParsePackageJSON(data []byte) (name, version string) {
	var parsed struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	if json.Unmarshal(data, &parsed) != nil {
		return "", ""
	}
	name = Clean(parsed.Name)
	if !nodeName.MatchString(name) {
		return "", ""
	}
	return name, Clean(parsed.Version)
}

func (s Source) nodeIn(modules, location string, budget *Budget, items *[]Library) {
	manifests, _ := filepath.Glob(filepath.Join(modules, "*", "package.json"))
	scoped, _ := filepath.Glob(filepath.Join(modules, "@*", "*", "package.json"))
	manifests = append(manifests, scoped...)
	sort.Strings(manifests)
	for _, manifest := range manifests {
		if !Within(modules, manifest) {
			continue
		}
		data, err := ReadRegular(manifest)
		if err != nil {
			continue
		}
		name, version := ParsePackageJSON(data)
		if name == "" || !budget.Take() {
			continue
		}
		*items = append(*items, Library{Name: name, Version: version, Location: location})
	}
}

func (s Source) node(ctx context.Context) Libraries {
	budget := &Budget{}
	items := []Library{}
	for _, modules := range []string{s.path("/usr/lib/node_modules"), s.path("/usr/local/lib/node_modules")} {
		budget.startRoot()
		s.nodeIn(modules, "global", budget, &items)
	}
	remote := remoteMounts(s.read("/proc/self/mountinfo"))
	for _, root := range expandRoots(s.ScanRoots) {
		budget.startRoot()
		walkRoot(ctx, root, remote, func(path string, entry fs.DirEntry, depth int) bool {
			if !isDir(entry) {
				return true
			}
			if entry.Name() == "node_modules" {
				if Within(root, path) {
					s.nodeIn(path, filepath.Dir(path), budget, &items)
				}
				return false
			}
			return true
		})
	}
	sort.Slice(items, func(a, b int) bool {
		if items[a].Location != items[b].Location {
			return items[a].Location < items[b].Location
		}
		return items[a].Name < items[b].Name
	})
	return Libraries{Items: items, Truncated: budget.Truncated}
}

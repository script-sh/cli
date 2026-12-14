package inventory

import (
	"context"
	"io/fs"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

type Library struct {
	Name      string `json:"name"`
	Version   string `json:"version"`
	Location  string `json:"location"`
	Installer string `json:"installer,omitempty"`
}

type Libraries struct {
	Items     []Library `json:"items"`
	Truncated bool      `json:"truncated"`
}

var (
	pythonName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
	nodeName   = regexp.MustCompile(`^(@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*$`)
)

func ParseMetadata(text string) (name, version string) {
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			break
		}
		key, value, found := strings.Cut(line, ": ")
		if !found {
			continue
		}
		switch key {
		case "Name":
			if name == "" {
				name = Clean(value)
			}
		case "Version":
			if version == "" {
				version = Clean(value)
			}
		}
	}
	if !pythonName.MatchString(name) {
		return "", ""
	}
	return name, version
}

func (s Source) pythonIn(site, location string, budget *Budget, items *[]Library) {
	entries, err := filepath.Glob(filepath.Join(site, "*.dist-info"))
	if err != nil {
		return
	}
	sort.Strings(entries)
	for _, directory := range entries {
		if !Within(site, directory) {
			continue
		}
		metadata, err := ReadRegular(filepath.Join(directory, "METADATA"))
		if err != nil {
			continue
		}
		name, version := ParseMetadata(string(metadata))
		if name == "" || !budget.Take() {
			continue
		}
		installer := ""
		if data, err := ReadRegular(filepath.Join(directory, "INSTALLER")); err == nil {
			installer = Clean(string(data))
		}
		*items = append(*items, Library{Name: name, Version: version, Location: location, Installer: installer})
	}
}

func (s Source) python(ctx context.Context) Libraries {
	budget := &Budget{}
	items := []Library{}
	for _, pattern := range []string{
		s.path("/usr/lib/python3/dist-packages"),
		s.path("/usr/lib/python3*/site-packages"),
		s.path("/usr/local/lib/python3*/dist-packages"),
		s.path("/usr/local/lib/python3*/site-packages"),
		s.path("/usr/lib/python3*/dist-packages"),
	} {
		sites, _ := filepath.Glob(pattern)
		for _, site := range sites {
			budget.startRoot()
			s.pythonIn(site, "system", budget, &items)
		}
	}
	remote := remoteMounts(s.read("/proc/self/mountinfo"))
	for _, root := range expandRoots(s.ScanRoots) {
		budget.startRoot()
		walkRoot(ctx, root, remote, func(path string, entry fs.DirEntry, depth int) bool {
			if !isDir(entry) {
				return true
			}
			if _, err := ReadRegular(filepath.Join(path, "pyvenv.cfg")); err != nil {
				return true
			}
			sites, _ := filepath.Glob(filepath.Join(path, "lib", "python3*", "site-packages"))
			for _, site := range sites {
				if Within(root, site) {
					s.pythonIn(site, path, budget, &items)
				}
			}
			return false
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

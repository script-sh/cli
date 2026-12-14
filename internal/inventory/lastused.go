package inventory

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	maxCandidates      = 300
	maxFilesPerPackage = 60
	maxDependentsShown = 10
)

type LastUsedItem struct {
	ATime   *time.Time `json:"atime"`
	Files   int        `json:"files"`
	Running bool       `json:"running"`
}

type LastUsed struct {
	Items        map[string]LastUsedItem `json:"items"`
	Dependents   map[string][]string     `json:"dependents"`
	ATimeTracked bool                    `json:"atime_tracked"`
	Truncated    bool                    `json:"truncated"`
}

var relationName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9+._-]*`)

func relationNames(field string) []string {
	var names []string
	for _, clause := range strings.Split(field, ",") {
		for _, alternative := range strings.Split(clause, "|") {
			name := relationName.FindString(strings.TrimSpace(alternative))
			if name != "" {
				names = append(names, name)
			}
		}
	}
	return names
}

func ParseDpkgDepends(output string) map[string][]string {
	dependents := map[string][]string{}
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Split(line, "\t")
		if len(fields) < 4 || strings.TrimSpace(fields[3]) != "installed" || !packageName.MatchString(fields[0]) {
			continue
		}
		seen := map[string]bool{}
		for _, dependency := range append(relationNames(fields[1]), relationNames(fields[2])...) {
			if dependency != fields[0] && !seen[dependency] {
				seen[dependency] = true
				dependents[dependency] = append(dependents[dependency], fields[0])
			}
		}
	}
	return dependents
}

type ApkDatabase struct {
	Dependents map[string][]string
	Files      map[string][]string
}

func ParseApkDatabase(database string) ApkDatabase {
	type entry struct {
		name     string
		depends  []string
		provides []string
		files    []string
	}
	var entries []*entry
	var current *entry
	directory := ""
	for _, line := range strings.Split(database, "\n") {
		if line == "" {
			current = nil
			directory = ""
			continue
		}
		if len(line) < 2 || line[1] != ':' {
			continue
		}
		value := line[2:]
		if line[0] == 'P' {
			current = &entry{name: value}
			entries = append(entries, current)
			continue
		}
		if current == nil {
			continue
		}
		switch line[0] {
		case 'D':
			current.depends = append(current.depends, strings.Fields(value)...)
		case 'p':
			current.provides = append(current.provides, strings.Fields(value)...)
		case 'F':
			directory = value
		case 'R':
			if directory != "" {
				current.files = append(current.files, "/"+directory+"/"+value)
			}
		}
	}
	provider := map[string]string{}
	for _, each := range entries {
		for _, provided := range each.provides {
			provider[strings.SplitN(provided, "=", 2)[0]] = each.name
		}
	}
	result := ApkDatabase{Dependents: map[string][]string{}, Files: map[string][]string{}}
	for _, each := range entries {
		result.Files[each.name] = each.files
		seen := map[string]bool{}
		for _, raw := range each.depends {
			if strings.HasPrefix(raw, "!") {
				continue
			}
			name := strings.SplitN(strings.SplitN(strings.SplitN(raw, "=", 2)[0], ">", 2)[0], "<", 2)[0]
			if target, ok := provider[name]; ok {
				name = target
			}
			if name != each.name && !seen[name] && packageName.MatchString(name) {
				seen[name] = true
				result.Dependents[name] = append(result.Dependents[name], each.name)
			}
		}
	}
	return result
}

func usedPath(name, path string) bool {
	for _, directory := range []string{"/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/usr/lib/" + name + "/"} {
		if strings.HasPrefix(path, directory) {
			return true
		}
	}
	return false
}

func ATimeTracked(mounts string) bool {
	best, tracked := -1, true
	for _, line := range strings.Split(mounts, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		point := fields[1]
		covers := point == "/" || strings.HasPrefix("/usr/bin", strings.TrimRight(point, "/")+"/")
		if covers && len(point) > best {
			best = len(point)
			tracked = !contains(strings.Split(fields[3], ","), "noatime")
		}
	}
	return tracked
}

func contains(items []string, wanted string) bool {
	for _, item := range items {
		if item == wanted {
			return true
		}
	}
	return false
}

func (s Source) runningExecutables() map[string]bool {
	running := map[string]bool{}
	entries, err := os.ReadDir(s.path("/proc"))
	if err != nil {
		return running
	}
	for _, entry := range entries {
		target, err := os.Readlink(filepath.Join(s.path("/proc"), entry.Name(), "exe"))
		if err == nil {
			running[strings.TrimSuffix(target, " (deleted)")] = true
		}
	}
	return running
}

func (s Source) dpkgFiles(name string) []string {
	matches, _ := filepath.Glob(s.path("/var/lib/dpkg/info/" + name + ".list"))
	more, _ := filepath.Glob(s.path("/var/lib/dpkg/info/" + name + ":*.list"))
	var files []string
	for _, list := range append(matches, more...) {
		data, err := ReadRegular(list)
		if err != nil {
			continue
		}
		files = append(files, strings.Split(string(data), "\n")...)
	}
	return files
}

func (s Source) lastUsed(ctx context.Context, packages PackageSection, apk bool) (LastUsed, error) {
	result := LastUsed{Items: map[string]LastUsedItem{}, Dependents: map[string][]string{}}
	result.ATimeTracked = ATimeTracked(s.read("/proc/mounts"))
	var dependents map[string][]string
	var apkFiles map[string][]string
	if apk {
		database := ParseApkDatabase(s.read("/lib/apk/db/installed"))
		dependents, apkFiles = database.Dependents, database.Files
	} else {
		out, err := s.Run(ctx, "dpkg-query", "-W", "-f",
			"${Package}\t${Depends}\t${Pre-Depends}\t${db:Status-Status}\n")
		if err != nil {
			return result, err
		}
		dependents = ParseDpkgDepends(string(out))
	}
	manual := append([]string(nil), packages.Manual...)
	sort.Strings(manual)
	var candidates []string
	for _, name := range manual {
		if _, installed := packages.Packages[name]; !installed {
			continue
		}
		if users := dependents[name]; len(users) > 0 {
			sort.Strings(users)
			if len(users) > maxDependentsShown {
				users = users[:maxDependentsShown]
			}
			if len(result.Dependents) < maxCandidates {
				result.Dependents[name] = users
			}
			continue
		}
		if len(candidates) >= maxCandidates {
			result.Truncated = true
			continue
		}
		candidates = append(candidates, name)
	}
	running := s.runningExecutables()
	for _, name := range candidates {
		if ctx.Err() != nil {
			return result, ctx.Err()
		}
		var files []string
		if apk {
			files = apkFiles[name]
		} else {
			files = s.dpkgFiles(name)
		}
		item := LastUsedItem{}
		var newest time.Time
		for _, path := range files {
			if !usedPath(name, path) || item.Files >= maxFilesPerPackage {
				continue
			}
			info, err := os.Lstat(s.path(path))
			if err != nil || !info.Mode().IsRegular() {
				continue
			}
			item.Files++
			if running[path] {
				item.Running = true
			}
			if at := accessTime(info); at.After(newest) {
				newest = at
			}
		}
		if result.ATimeTracked && item.Files > 0 {
			utc := newest.UTC()
			item.ATime = &utc
		}
		result.Items[name] = item
	}
	return result, nil
}

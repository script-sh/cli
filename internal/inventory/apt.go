package inventory

import (
	"context"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

type Upgradable struct {
	Name      string `json:"name"`
	Current   string `json:"current"`
	Candidate string `json:"candidate"`
	Security  bool   `json:"security"`
}

type PackageDetail struct {
	Source        string `json:"source"`
	SourceVersion string `json:"source_version"`
	Priority      string `json:"priority"`
	Essential     bool   `json:"essential"`
	SizeKB        int64  `json:"size_kb"`
	Section       string `json:"section"`
	Version       string `json:"version"`
}

type PackageSection struct {
	Upgradable      []Upgradable             `json:"upgradable"`
	Autoremovable   []string                 `json:"autoremovable"`
	ResidualConfigs []string                 `json:"residual_configs"`
	Manual          []string                 `json:"manual"`
	Packages        map[string]PackageDetail `json:"packages"`
	CacheAgeSeconds *int64                   `json:"cache_age_seconds"`
	Truncated       bool                     `json:"truncated"`
}

const maxPackages = 20000

var packageName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9+._-]*$`)

func ParseAptUpgradable(output string) []Upgradable {
	found := []Upgradable{}
	for _, line := range strings.Split(output, "\n") {
		name, rest, ok := strings.Cut(line, "/")
		if !ok || !packageName.MatchString(name) {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) < 2 {
			continue
		}
		suites := fields[0]
		current := ""
		if _, after, ok := strings.Cut(line, "[upgradable from: "); ok {
			current = strings.TrimSuffix(strings.TrimSpace(after), "]")
		}
		found = append(found, Upgradable{
			Name:      name,
			Current:   Clean(current),
			Candidate: Clean(fields[1]),
			Security:  strings.Contains(suites, "-security"),
		})
	}
	return found
}

func ParseAptAutoremove(output string) []string {
	names := []string{}
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "Remv" && packageName.MatchString(fields[1]) {
			names = append(names, fields[1])
		}
	}
	sort.Strings(names)
	return names
}

func ParseLines(output string) []string {
	names := []string{}
	for _, line := range strings.Split(output, "\n") {
		if name := strings.TrimSpace(line); packageName.MatchString(name) {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

func ParseDpkgQuery(output string) (map[string]PackageDetail, []string, bool) {
	packages := map[string]PackageDetail{}
	residual := []string{}
	truncated := false
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Split(line, "\t")
		if len(fields) < 9 || !packageName.MatchString(fields[0]) {
			continue
		}
		switch strings.TrimSpace(fields[8]) {
		case "config-files":
			residual = append(residual, fields[0])
		case "installed":
			if len(packages) >= maxPackages {
				truncated = true
				continue
			}
			size, _ := strconv.ParseInt(strings.TrimSpace(fields[6]), 10, 64)
			packages[fields[0]] = PackageDetail{
				Version:       Clean(fields[1]),
				Source:        Clean(fields[2]),
				SourceVersion: Clean(fields[3]),
				Priority:      Clean(fields[4]),
				Essential:     strings.TrimSpace(fields[5]) == "yes",
				SizeKB:        size,
				Section:       Clean(fields[7]),
			}
		}
	}
	sort.Strings(residual)
	return packages, residual, truncated
}

func (s Source) cacheAge(directory string) *int64 {
	info, err := os.Stat(s.path(directory))
	if err != nil {
		return nil
	}
	age := int64(s.now().Sub(info.ModTime()).Seconds())
	if age < 0 {
		age = 0
	}
	return &age
}

func (s Source) apt(ctx context.Context) (PackageSection, error) {
	query, err := s.Run(ctx, "dpkg-query", "-W", "-f",
		"${Package}\t${Version}\t${source:Package}\t${source:Version}\t${Priority}\t${Essential}\t${Installed-Size}\t${Section}\t${db:Status-Status}\n")
	if err != nil {
		return PackageSection{}, err
	}
	packages, residual, truncated := ParseDpkgQuery(string(query))
	section := PackageSection{
		Packages:        packages,
		ResidualConfigs: residual,
		Truncated:       truncated,
		CacheAgeSeconds: s.cacheAge("/var/lib/apt/lists"),
		Upgradable:      []Upgradable{},
		Autoremovable:   []string{},
		Manual:          []string{},
	}
	if out, err := s.Run(ctx, "apt", "list", "--upgradable"); err == nil {
		section.Upgradable = ParseAptUpgradable(string(out))
	}
	if out, err := s.Run(ctx, "apt-get", "-s", "-o", "Debug::NoLocking=1", "autoremove"); err == nil {
		section.Autoremovable = ParseAptAutoremove(string(out))
	}
	if out, err := s.Run(ctx, "apt-mark", "showmanual"); err == nil {
		section.Manual = ParseLines(string(out))
	}
	return section, nil
}

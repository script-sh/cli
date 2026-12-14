package inventory

import (
	"context"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var (
	apkListed   = regexp.MustCompile(`^(.+)-([0-9][^-\s]*-r[0-9]+) \S+ \{([^}]*)\}`)
	apkOutdated = regexp.MustCompile(`^(.+)-([0-9][^-\s]*-r[0-9]+) < (\S+)$`)
)

func ParseApkList(output string) map[string]PackageDetail {
	packages := map[string]PackageDetail{}
	for _, line := range strings.Split(output, "\n") {
		match := apkListed.FindStringSubmatch(line)
		if match == nil || !packageName.MatchString(match[1]) || len(packages) >= maxPackages {
			continue
		}
		packages[match[1]] = PackageDetail{
			Version:       Clean(match[2]),
			Source:        Clean(match[3]),
			SourceVersion: Clean(match[2]),
		}
	}
	return packages
}

func ParseApkOutdated(output string) []Upgradable {
	found := []Upgradable{}
	for _, line := range strings.Split(output, "\n") {
		match := apkOutdated.FindStringSubmatch(strings.TrimSpace(line))
		if match == nil || !packageName.MatchString(match[1]) {
			continue
		}
		found = append(found, Upgradable{Name: match[1], Current: Clean(match[2]), Candidate: Clean(match[3])})
	}
	return found
}

func ParseApkWorld(world string) []string {
	names := []string{}
	for _, line := range strings.Split(world, "\n") {
		name := strings.TrimSpace(line)
		if cut := strings.IndexAny(name, "<>=~"); cut > 0 {
			name = name[:cut]
		}
		if packageName.MatchString(name) {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

func ParseApkSizes(database string) map[string]int64 {
	sizes := map[string]int64{}
	name := ""
	for _, line := range strings.Split(database, "\n") {
		switch {
		case strings.HasPrefix(line, "P:"):
			name = strings.TrimPrefix(line, "P:")
		case strings.HasPrefix(line, "I:") && name != "":
			bytes, _ := strconv.ParseInt(strings.TrimPrefix(line, "I:"), 10, 64)
			sizes[name] = bytes / 1024
		}
	}
	return sizes
}

func (s Source) apk(ctx context.Context) (PackageSection, error) {
	listed, err := s.Run(ctx, "apk", "list", "-I")
	if err != nil {
		return PackageSection{}, err
	}
	packages := ParseApkList(string(listed))
	for name, size := range ParseApkSizes(s.read("/lib/apk/db/installed")) {
		if detail, ok := packages[name]; ok {
			detail.SizeKB = size
			packages[name] = detail
		}
	}
	section := PackageSection{
		Packages:        packages,
		Manual:          ParseApkWorld(s.read("/etc/apk/world")),
		CacheAgeSeconds: s.cacheAge("/var/cache/apk"),
		Upgradable:      []Upgradable{},
		Autoremovable:   []string{},
		ResidualConfigs: []string{},
	}
	if out, err := s.Run(ctx, "apk", "version", "-l", "<"); err == nil {
		section.Upgradable = ParseApkOutdated(string(out))
	}
	return section, nil
}

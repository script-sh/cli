package inventory

import (
	"context"
	"os"
	"regexp"
	"sort"
	"strings"
)

type Kernels struct {
	Running   string   `json:"running"`
	Installed []string `json:"installed"`
}

var kernelPackage = regexp.MustCompile(`^linux-image-([0-9][a-zA-Z0-9.+_-]*)$`)

func KernelsFrom(running string, packageNames []string) Kernels {
	installed := []string{}
	for _, name := range packageNames {
		if match := kernelPackage.FindStringSubmatch(name); match != nil {
			installed = append(installed, match[1])
		}
	}
	sort.Strings(installed)
	return Kernels{Running: Clean(running), Installed: installed}
}

func (s Source) kernels(ctx context.Context, packages map[string]PackageDetail) (Kernels, error) {
	out, err := s.Run(ctx, "uname", "-r")
	if err != nil {
		return Kernels{}, err
	}
	running := strings.TrimSpace(string(out))
	names := make([]string, 0, len(packages))
	for name := range packages {
		names = append(names, name)
	}
	found := KernelsFrom(running, names)
	if len(found.Installed) == 0 {
		entries, _ := os.ReadDir(s.path("/lib/modules"))
		for _, entry := range entries {
			if entry.IsDir() {
				found.Installed = append(found.Installed, Clean(entry.Name()))
			}
		}
		sort.Strings(found.Installed)
	}
	return found, nil
}

type RebootRequired struct {
	Required bool     `json:"required"`
	Packages []string `json:"packages"`
}

func (s Source) reboot() RebootRequired {
	if _, err := os.Stat(s.path("/var/run/reboot-required")); err != nil {
		return RebootRequired{Packages: []string{}}
	}
	return RebootRequired{Required: true, Packages: ParseLines(s.read("/var/run/reboot-required.pkgs"))}
}

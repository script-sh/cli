package inventory

import (
	"context"
	"errors"
	"os"
	"time"
)

const (
	SchemaVersion  = 1
	TotalBudget    = 30 * time.Second
	SectionBudget  = 10 * time.Second
	MaxRawBytes    = 8 << 20
	MaxPackedBytes = 2 << 20
)

type Document struct {
	Schema     int               `json:"schema"`
	ScannedAt  time.Time         `json:"scanned_at"`
	DurationMS int64             `json:"duration_ms"`
	Sections   map[string]any    `json:"sections"`
	Errors     map[string]string `json:"errors,omitempty"`
}

func failure(err error) string {
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	if errors.Is(err, os.ErrNotExist) {
		return "unavailable"
	}
	return "failed"
}

func (s Source) Scan(ctx context.Context) Document {
	started := s.now()
	ctx, cancel := context.WithTimeout(ctx, TotalBudget)
	defer cancel()
	document := Document{
		Schema:    SchemaVersion,
		ScannedAt: started.UTC(),
		Sections:  map[string]any{},
		Errors:    map[string]string{},
	}
	section := func(name string, optional bool, run func(context.Context) (any, error)) {
		inner, release := context.WithTimeout(ctx, SectionBudget)
		defer release()
		value, err := run(inner)
		if err != nil {
			if reason := failure(err); !optional || reason != "unavailable" {
				document.Errors[name] = reason
			}
			return
		}
		document.Sections[name] = value
	}

	var packages map[string]PackageDetail
	var packageSection PackageSection
	onApk := false
	section("packages", false, func(c context.Context) (any, error) {
		found, err := s.apt(c)
		if err != nil {
			found, err = s.apk(c)
			onApk = err == nil
		}
		packages = found.Packages
		packageSection = found
		if err != nil {
			return nil, err
		}
		return found, nil
	})
	section("kernels", false, func(c context.Context) (any, error) {
		found, err := s.kernels(c, packages)
		if err != nil {
			return nil, err
		}
		return found, nil
	})
	section("last_used", false, func(c context.Context) (any, error) {
		if packages == nil {
			return nil, os.ErrNotExist
		}
		found, err := s.lastUsed(c, packageSection, onApk)
		if err != nil {
			return nil, err
		}
		return found, nil
	})
	section("python", false, func(c context.Context) (any, error) { return s.python(c), c.Err() })
	section("node", false, func(c context.Context) (any, error) { return s.node(c), c.Err() })
	section("docker", true, func(c context.Context) (any, error) {
		containers, images, err := s.docker(c)
		if err != nil {
			return nil, err
		}
		document.Sections["images"] = images
		return containers, nil
	})
	section("reboot_required", false, func(context.Context) (any, error) { return s.reboot(), nil })

	if containers, ok := document.Sections["docker"]; ok {
		document.Sections["containers"] = containers
		delete(document.Sections, "docker")
	}
	if len(document.Errors) == 0 {
		document.Errors = nil
	}
	document.DurationMS = s.now().Sub(started).Milliseconds()
	return document
}

package playbookfile

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

type Playbook struct {
	Title    string           `json:"title" yaml:"title"`
	Targets  []string         `json:"targets,omitempty" yaml:"targets,omitempty"`
	OSTarget string           `json:"os_target,omitempty" yaml:"os_target,omitempty"`
	Context  map[string]any   `json:"context,omitempty" yaml:"context,omitempty"`
	Steps    []map[string]any `json:"steps" yaml:"steps"`
}

func Read(path string) (Playbook, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Playbook{}, err
	}
	return Parse(data, strings.ToLower(filepath.Ext(path)))
}

func Parse(data []byte, extension string) (Playbook, error) {
	var playbook Playbook
	switch extension {
	case ".json":
		decoder := json.NewDecoder(bytes.NewReader(data))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&playbook); err != nil {
			return Playbook{}, fmt.Errorf("the playbook file is not valid: %w", err)
		}
	case ".yaml", ".yml":
		decoder := yaml.NewDecoder(bytes.NewReader(data))
		decoder.KnownFields(true)
		if err := decoder.Decode(&playbook); err != nil {
			return Playbook{}, fmt.Errorf("the playbook file is not valid: %w", err)
		}
	default:
		return Playbook{}, fmt.Errorf("a playbook file is .yaml, .yml or .json, not %q", extension)
	}
	if len(playbook.Steps) == 0 {
		return Playbook{}, errors.New("the playbook file has no steps")
	}
	if len(playbook.Targets) > 0 && playbook.OSTarget != "" {
		return Playbook{}, errors.New("the playbook file names targets and os_target; keep targets")
	}
	return playbook, nil
}

func (p Playbook) stepRequests() ([]map[string]any, error) {
	steps := make([]map[string]any, 0, len(p.Steps))
	for i, step := range p.Steps {
		payload, long := step["payload"]
		if !long {
			if _, ok := step["module"]; !ok {
				return nil, fmt.Errorf("step %d names no module", i+1)
			}
			steps = append(steps, map[string]any{"payload": step})
			continue
		}
		for key := range step {
			if key != "payload" && key != "context" {
				return nil, fmt.Errorf("step %d: %q beside payload; a step is {payload, context} or the payload alone", i+1, key)
			}
		}
		request := map[string]any{"payload": payload}
		if context, ok := step["context"]; ok {
			request["context"] = context
		}
		steps = append(steps, request)
	}
	return steps, nil
}

func (p Playbook) CreateRequest(workspace string) (map[string]any, error) {
	steps, err := p.stepRequests()
	if err != nil {
		return nil, err
	}
	if p.Title == "" {
		return nil, errors.New("a new playbook needs a title")
	}
	body := map[string]any{"title": p.Title, "steps": steps}
	p.addTargets(body)
	if p.Context != nil {
		body["context"] = p.Context
	}
	if workspace != "" {
		body["workspace_id"] = workspace
	}
	return body, nil
}

func (p Playbook) VersionRequest() (map[string]any, error) {
	steps, err := p.stepRequests()
	if err != nil {
		return nil, err
	}
	body := map[string]any{"steps": steps}
	p.addTargets(body)
	if p.Context != nil {
		body["context"] = p.Context
	}
	return body, nil
}

func (p Playbook) addTargets(body map[string]any) {
	switch {
	case len(p.Targets) > 0:
		body["targets"] = p.Targets
	case p.OSTarget != "":
		body["targets"] = []string{p.OSTarget}
	}
}

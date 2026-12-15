package inspect

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
)

const MaxResultBytes = 256 << 10

var ErrUnknown = errors.New("this agent does not know that inspection")

type Host struct {
	Root    string
	Sleep   func(context.Context, int)
	Command func(ctx context.Context, name string, args ...string) ([]byte, error)
}

type inspection func(ctx context.Context, host Host, params json.RawMessage) (any, error)

var table = map[string]inspection{
	"top_processes": topProcesses,
	"process_tree":  processTree,
	"service_log":   serviceLog,
	"disk_usage":    diskUsage,
	"connections":   connections,
}

func Names() []string {
	return []string{"connections", "disk_usage", "process_tree", "service_log", "top_processes"}
}

func Run(ctx context.Context, host Host, name string, params json.RawMessage) ([]byte, error) {
	run, found := table[name]
	if !found {
		return nil, fmt.Errorf("%w: %q", ErrUnknown, name)
	}
	result, err := run(ctx, host, params)
	if err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		return nil, err
	}
	if len(encoded) > MaxResultBytes {
		return nil, fmt.Errorf("the result is %d bytes and at most %d are sent", len(encoded), MaxResultBytes)
	}
	return encoded, nil
}

func decode(params json.RawMessage, into any) error {
	if len(bytes.TrimSpace(params)) == 0 {
		return nil
	}
	decoder := json.NewDecoder(bytes.NewReader(params))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(into); err != nil {
		return fmt.Errorf("the parameters are not valid: %w", err)
	}
	if decoder.More() {
		return errors.New("the parameters are not valid: trailing data")
	}
	return nil
}

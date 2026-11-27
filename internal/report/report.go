package report

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
)

const MaxBytes = 256 << 10

var keys = []string{"status", "step", "total", "exit", "seconds", "os", "drifted", "unchecked", "packages"}

func Query(written []byte) string {
	parsed, _ := url.ParseQuery(strings.TrimSpace(string(written)))
	kept := url.Values{}
	for _, key := range keys {
		if values := parsed[key]; len(values) > 0 {
			kept.Set(key, values[0])
		}
	}
	return kept.Encode()
}

func ReadQuery(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	written, err := io.ReadAll(io.LimitReader(file, MaxBytes))
	if err != nil {
		return "", err
	}
	return Query(written), nil
}

type Step struct {
	Index   int    `json:"index"`
	Status  string `json:"status"`
	Seconds int    `json:"seconds"`
}

func ParseStep(line string) (Step, bool) {
	fields := strings.Fields(line)
	if len(fields) != 4 || fields[0] != "step" {
		return Step{}, false
	}
	index, indexErr := strconv.Atoi(fields[1])
	seconds, secondsErr := strconv.Atoi(fields[3])
	if indexErr != nil || secondsErr != nil {
		return Step{}, false
	}
	return Step{Index: index, Status: fields[2], Seconds: seconds}, true
}

func ReadSteps(path string) []Step {
	file, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer file.Close()
	seen := map[int]bool{}
	var steps []Step
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		step, ok := ParseStep(scanner.Text())
		if !ok || seen[step.Index] {
			continue
		}
		seen[step.Index] = true
		steps = append(steps, step)
	}
	return steps
}

type Sender struct {
	HTTP      *http.Client
	Server    string
	Bearer    string
	UserAgent string
}

func (s Sender) Post(ctx context.Context, version, query string) error {
	address := s.Server + "/pull/" + url.PathEscape(version) + "/runs?" + query
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, address, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", s.UserAgent)
	if s.Bearer != "" {
		req.Header.Set("Authorization", "Bearer "+s.Bearer)
	}
	resp, err := s.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("cannot reach %s: %w", s.Server, err)
	}
	defer resp.Body.Close()
	answer, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("%d %s", resp.StatusCode, strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(string(answer)), "#")))
	}
	return nil
}

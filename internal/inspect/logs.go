package inspect

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	maxLogLines   = 500
	maxMessage    = 1000
	redactedValue = "[redacted]"
)

var (
	unitName    = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9@._:-]{0,254}$`)
	priorities  = map[string]string{"err": "3", "warning": "4", "info": "6"}
	secretValue = regexp.MustCompile(`(?i)\b(pass(?:word|wd)?|secret|token|api[_-]?key|authorization|bearer|credential)s?(["']?\s*[:=]\s*["']?|\s+)[^\s"',;]+`)
	urlSecret   = regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://[^/\s:@]+):[^@\s/]+@`)
	longToken   = regexp.MustCompile(`[A-Za-z0-9+/_=-]{32,}`)
)

func Redact(line string) string {
	line = urlSecret.ReplaceAllString(line, "${1}:"+redactedValue+"@")
	line = secretValue.ReplaceAllString(line, "${1}${2}"+redactedValue)
	return longToken.ReplaceAllString(line, redactedValue)
}

type logParams struct {
	Unit     string `json:"unit"`
	Lines    int    `json:"lines"`
	Priority string `json:"priority"`
}

type logLine struct {
	Time     string `json:"time"`
	Priority int    `json:"priority"`
	Message  string `json:"message"`
}

func serviceLog(ctx context.Context, host Host, raw json.RawMessage) (any, error) {
	params := logParams{Lines: 100, Priority: "warning"}
	if err := decode(raw, &params); err != nil {
		return nil, err
	}
	if !unitName.MatchString(params.Unit) {
		return nil, errors.New("unit is a systemd unit name")
	}
	if params.Lines < 1 || params.Lines > maxLogLines {
		return nil, errors.New("lines is between 1 and " + strconv.Itoa(maxLogLines))
	}
	level, known := priorities[params.Priority]
	if !known {
		return nil, errors.New("priority is err, warning or info")
	}
	out, err := host.Command(ctx, "journalctl", "-u", params.Unit, "-n", strconv.Itoa(params.Lines),
		"-p", level, "-o", "json", "--no-pager")
	if err != nil {
		return nil, errors.New("journalctl failed: " + err.Error())
	}
	return map[string]any{"unit": params.Unit, "lines": parseJournal(out)}, nil
}

func parseJournal(out []byte) []logLine {
	var lines []logLine
	scanner := bufio.NewScanner(bytes.NewReader(out))
	scanner.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for scanner.Scan() {
		var entry map[string]any
		if json.Unmarshal(scanner.Bytes(), &entry) != nil {
			continue
		}
		message, _ := entry["MESSAGE"].(string)
		line := logLine{Priority: 6, Message: cut(Redact(strings.ToValidUTF8(message, "�")), maxMessage)}
		if text, ok := entry["PRIORITY"].(string); ok {
			line.Priority, _ = strconv.Atoi(text)
		}
		if text, ok := entry["__REALTIME_TIMESTAMP"].(string); ok {
			if micros, err := strconv.ParseInt(text, 10, 64); err == nil {
				line.Time = time.UnixMicro(micros).UTC().Format(time.RFC3339)
			}
		}
		lines = append(lines, line)
	}
	return lines
}

func cut(text string, limit int) string {
	if len(text) <= limit {
		return text
	}
	text = text[:limit]
	for !utf8.ValidString(text) {
		text = text[:len(text)-1]
	}
	return text
}

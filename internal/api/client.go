package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/script-sh/cli/internal/config"
)

var BuildVersion = "dev"

type Client struct {
	Server string
	HTTP   *http.Client
	dir    config.Dir
}

func New(server string, dir config.Dir) *Client {
	return &Client{
		Server: strings.TrimRight(server, "/"),
		HTTP:   &http.Client{Timeout: 60 * time.Second},
		dir:    dir,
	}
}

func UserAgent() string {
	return "scriptsh/" + BuildVersion
}

type FieldError struct {
	Field   string `json:"field"`
	Message string `json:"message"`
}

type Error struct {
	Status  int
	Code    string       `json:"code"`
	Message string       `json:"message"`
	Fields  []FieldError `json:"fields"`
}

func (e *Error) Error() string {
	var text strings.Builder
	if e.Message != "" {
		text.WriteString(e.Message)
	} else {
		text.WriteString(http.StatusText(e.Status))
	}
	if e.Code != "" {
		fmt.Fprintf(&text, " (%s)", e.Code)
	}
	for _, field := range e.Fields {
		fmt.Fprintf(&text, "\n  %s: %s", field.Field, field.Message)
	}
	return text.String()
}

func IsCode(err error, code string) bool {
	var apiErr *Error
	return errors.As(err, &apiErr) && apiErr.Code == code
}

func (c *Client) request(ctx context.Context, method, path string, query url.Values, body any, bearer string) (*http.Response, error) {
	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		reader = bytes.NewReader(encoded)
	}
	target := c.Server + path
	if len(query) > 0 {
		target += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, target, reader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", UserAgent())
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("cannot reach %s: %w", c.Server, err)
	}
	return resp, nil
}

func decode(resp *http.Response, out any) error {
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 400 {
		return errorFrom(resp.StatusCode, data)
	}
	if out == nil || len(data) == 0 {
		return nil
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("unexpected answer from the server: %w", err)
	}
	return nil
}

func errorFrom(status int, data []byte) *Error {
	var envelope struct {
		Error *Error `json:"error"`
	}
	if json.Unmarshal(data, &envelope) == nil && envelope.Error != nil {
		envelope.Error.Status = status
		return envelope.Error
	}
	message := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(string(data)), "#"))
	if len(message) > 200 {
		message = message[:200]
	}
	return &Error{Status: status, Message: message}
}

func (c *Client) Anonymous(ctx context.Context, method, path string, query url.Values, body, out any) error {
	resp, err := c.request(ctx, method, path, query, body, "")
	if err != nil {
		return err
	}
	return decode(resp, out)
}

func (c *Client) Call(ctx context.Context, method, path string, query url.Values, body, out any) error {
	token, err := c.accessToken(ctx, false)
	if err != nil {
		return err
	}
	resp, err := c.request(ctx, method, path, query, body, token)
	if err != nil {
		return err
	}
	if resp.StatusCode == http.StatusUnauthorized {
		resp.Body.Close()
		if token, err = c.accessToken(ctx, true); err != nil {
			return err
		}
		if resp, err = c.request(ctx, method, path, query, body, token); err != nil {
			return err
		}
	}
	return decode(resp, out)
}

func CheckServer(server string, insecure bool) error {
	parsed, err := url.Parse(server)
	if err != nil || parsed.Host == "" {
		return fmt.Errorf("%q is not a server address", server)
	}
	switch {
	case parsed.Scheme == "https":
		return nil
	case parsed.Scheme != "http":
		return fmt.Errorf("%q is not an http(s) address", server)
	case insecure || isLoopback(parsed.Hostname()):
		return nil
	}
	return fmt.Errorf("refusing %s: plain http would expose the token and the script on the way; use https, or pass --insecure", server)
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	address, err := netip.ParseAddr(host)
	return err == nil && address.Unmap().IsLoopback()
}

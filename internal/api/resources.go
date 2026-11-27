package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

type User struct {
	ID              int64      `json:"id"`
	Email           string     `json:"email"`
	Username        *string    `json:"username"`
	EmailVerifiedAt *time.Time `json:"email_verified_at"`
	HasPassword     bool       `json:"has_password"`
}

type Workspace struct {
	ID          string `json:"id"`
	Kind        string `json:"kind"`
	Name        string `json:"name"`
	Role        string `json:"role"`
	MemberCount int    `json:"member_count"`
}

type VersionSummary struct {
	ID            string     `json:"id"`
	VersionNumber int        `json:"version_number"`
	Targets       []string   `json:"targets"`
	StepCount     int        `json:"step_count"`
	RevokedAt     *time.Time `json:"revoked_at"`
	Pullable      bool       `json:"pullable"`
}

type PlaybookSummary struct {
	ID                string         `json:"id"`
	WorkspaceID       string         `json:"workspace_id"`
	Title             string         `json:"title"`
	DefaultTargets    []string       `json:"default_targets"`
	Visibility        string         `json:"visibility"`
	LatestLinkEnabled bool           `json:"latest_link_enabled"`
	Tags              []string       `json:"tags"`
	CurrentVersion    VersionSummary `json:"current_version"`
	UpdatedAt         time.Time      `json:"updated_at"`
}

type PlaybookPage struct {
	Items []PlaybookSummary `json:"items"`
	Total int               `json:"total"`
}

type Version struct {
	ID                string   `json:"id"`
	ShortID           string   `json:"short_id"`
	PlaybookID        string   `json:"playbook_id"`
	VersionNumber     int      `json:"version_number"`
	Targets           []string `json:"targets"`
	Pullable          bool     `json:"pullable"`
	RequiredVariables []string `json:"required_variables"`
	RestoredFrom      *string  `json:"restored_from_version_id"`
}

type Playbook struct {
	ID                string  `json:"id"`
	WorkspaceID       string  `json:"workspace_id"`
	Title             string  `json:"title"`
	Visibility        string  `json:"visibility"`
	LatestLinkEnabled bool    `json:"latest_link_enabled"`
	CurrentVersion    Version `json:"current_version"`
}

type CreatedToken struct {
	ID     int64  `json:"id"`
	Name   string `json:"name"`
	Prefix string `json:"prefix"`
	Token  string `json:"token"`
}

type SigningKey struct {
	Enabled   bool    `json:"enabled"`
	KeyID     *string `json:"key_id"`
	PublicKey *string `json:"public_key"`
}

func (c *Client) Me(ctx context.Context) (User, error) {
	var user User
	return user, c.Call(ctx, http.MethodGet, "/api/v1/users/me", nil, nil, &user)
}

func (c *Client) Workspaces(ctx context.Context) ([]Workspace, json.RawMessage, error) {
	var raw json.RawMessage
	if err := c.Call(ctx, http.MethodGet, "/api/v1/workspaces", nil, nil, &raw); err != nil {
		return nil, nil, err
	}
	var page struct {
		Items []Workspace `json:"items"`
	}
	return page.Items, raw, json.Unmarshal(raw, &page)
}

type PlaybookQuery struct {
	Workspace string
	Text      string
	Tag       string
	Limit     int
	Offset    int
}

func (c *Client) Playbooks(ctx context.Context, q PlaybookQuery) (PlaybookPage, json.RawMessage, error) {
	query := url.Values{}
	for key, value := range map[string]string{"workspace": q.Workspace, "q": q.Text, "tag": q.Tag} {
		if value != "" {
			query.Set(key, value)
		}
	}
	if q.Limit > 0 {
		query.Set("limit", strconv.Itoa(q.Limit))
	}
	if q.Offset > 0 {
		query.Set("offset", strconv.Itoa(q.Offset))
	}
	var raw json.RawMessage
	if err := c.Call(ctx, http.MethodGet, "/api/v1/playbooks", query, nil, &raw); err != nil {
		return PlaybookPage{}, nil, err
	}
	var page PlaybookPage
	return page, raw, json.Unmarshal(raw, &page)
}

func (c *Client) CreatePlaybook(ctx context.Context, body map[string]any) (Playbook, error) {
	var created Playbook
	return created, c.Call(ctx, http.MethodPost, "/api/v1/playbooks", nil, body, &created)
}

func (c *Client) MintVersion(ctx context.Context, playbookID string, body map[string]any) (Version, error) {
	var created Version
	return created, c.Call(ctx, http.MethodPost, "/api/v1/playbooks/"+url.PathEscape(playbookID)+"/versions", nil, body, &created)
}

func (c *Client) Playbook(ctx context.Context, playbookID string) (Playbook, error) {
	var playbook Playbook
	return playbook, c.Call(ctx, http.MethodGet, "/api/v1/playbooks/"+url.PathEscape(playbookID), nil, nil, &playbook)
}

func (c *Client) CreatePullToken(ctx context.Context, name string) (CreatedToken, error) {
	var created CreatedToken
	return created, c.Call(ctx, http.MethodPost, "/api/v1/users/me/tokens", nil, map[string]string{"name": name}, &created)
}

func (c *Client) PullTokenAlive(ctx context.Context, id int64) (bool, error) {
	var page struct {
		Items []struct {
			ID        int64      `json:"id"`
			RevokedAt *time.Time `json:"revoked_at"`
		} `json:"items"`
	}
	if err := c.Call(ctx, http.MethodGet, "/api/v1/users/me/tokens", nil, nil, &page); err != nil {
		return false, err
	}
	for _, token := range page.Items {
		if token.ID == id {
			return token.RevokedAt == nil, nil
		}
	}
	return false, nil
}

func (c *Client) RevokePullToken(ctx context.Context, id int64) error {
	err := c.Call(ctx, http.MethodDelete, fmt.Sprintf("/api/v1/users/me/tokens/%d", id), nil, nil, nil)
	if IsCode(err, "token_not_found") {
		return nil
	}
	return err
}

func (c *Client) SigningKey(ctx context.Context) (SigningKey, error) {
	var key SigningKey
	return key, c.Anonymous(ctx, http.MethodGet, "/api/v1/signing-key", nil, nil, &key)
}

func (c *Client) VersionByNumber(ctx context.Context, playbookID string, number int) (VersionSummary, error) {
	for offset := 0; ; offset += 100 {
		var page struct {
			Items []VersionSummary `json:"items"`
			Total int              `json:"total"`
		}
		query := url.Values{"limit": {"100"}, "offset": {strconv.Itoa(offset)}}
		if err := c.Call(ctx, http.MethodGet, "/api/v1/playbooks/"+url.PathEscape(playbookID)+"/versions", query, nil, &page); err != nil {
			return VersionSummary{}, err
		}
		for _, version := range page.Items {
			if version.VersionNumber == number {
				return version, nil
			}
		}
		if offset+len(page.Items) >= page.Total || len(page.Items) == 0 {
			return VersionSummary{}, fmt.Errorf("playbook %s has no version %d", playbookID, number)
		}
	}
}

func (c *Client) Restore(ctx context.Context, playbookID, versionID string) (Version, error) {
	var restored Version
	body := map[string]string{"version_id": versionID}
	return restored, c.Call(ctx, http.MethodPost, "/api/v1/playbooks/"+url.PathEscape(playbookID)+"/restore", nil, body, &restored)
}

type ShortID struct {
	ShortID    string  `json:"short_id"`
	PlaybookID string  `json:"playbook_id"`
	VersionID  *string `json:"version_id"`
}

func (c *Client) ResolveShortID(ctx context.Context, short string) (ShortID, error) {
	var resolved ShortID
	return resolved, c.Call(ctx, http.MethodGet, "/api/v1/short-ids/"+url.PathEscape(short), nil, nil, &resolved)
}

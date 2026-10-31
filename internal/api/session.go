package api

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/script-sh/cli/internal/config"
)

const refreshMargin = 60 * time.Second

var ErrNotSignedIn = errors.New("not signed in: run scriptsh login")

var ErrSessionEnded = errors.New("the session has ended: run scriptsh login")

type tokenAnswer struct {
	AccessToken string `json:"access_token"`
	ExpiresIn   int    `json:"expires_in"`
	MfaToken    string `json:"mfa_token"`
}

type Challenge struct {
	MfaToken string
}

func refreshCookie(resp *http.Response) string {
	for _, cookie := range resp.Cookies() {
		if cookie.Name == "refresh_token" {
			return cookie.Value
		}
	}
	return ""
}

func (c *Client) signIn(ctx context.Context, path string, body any, email string) (*Challenge, error) {
	resp, err := c.request(ctx, http.MethodPost, path, nil, body, "")
	if err != nil {
		return nil, err
	}
	refresh := refreshCookie(resp)
	var answer tokenAnswer
	if err := decode(resp, &answer); err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusAccepted || answer.MfaToken != "" {
		return &Challenge{MfaToken: answer.MfaToken}, nil
	}
	if answer.AccessToken == "" || refresh == "" {
		return nil, errors.New("the server answered without a session")
	}
	lock, err := c.dir.LockCredentials()
	if err != nil {
		return nil, err
	}
	defer lock.Release()
	previous, err := c.dir.LoadSession()
	if err != nil {
		return nil, err
	}
	session := &config.Session{
		Server:          c.Server,
		Email:           email,
		RefreshToken:    refresh,
		AccessToken:     answer.AccessToken,
		AccessExpiresAt: expiry(answer.ExpiresIn),
	}
	if previous != nil && previous.Server == c.Server {
		session.PullToken, session.PullTokenID = previous.PullToken, previous.PullTokenID
		if session.Email == "" {
			session.Email = previous.Email
		}
	}
	return nil, c.dir.SaveSession(session)
}

func expiry(seconds int) time.Time {
	return time.Now().Add(time.Duration(seconds) * time.Second)
}

func (c *Client) LoginWithPassword(ctx context.Context, email, password string) (*Challenge, error) {
	return c.signIn(ctx, "/api/v1/auth/login", map[string]string{"email": email, "password": password}, email)
}

func (c *Client) RequestCode(ctx context.Context, email string) error {
	return c.Anonymous(ctx, http.MethodPost, "/api/v1/auth/otp/request", nil, map[string]string{"email": email}, nil)
}

func (c *Client) LoginWithCode(ctx context.Context, email, code string) (*Challenge, error) {
	return c.signIn(ctx, "/api/v1/auth/otp/verify", map[string]string{"email": email, "code": code}, email)
}

func (c *Client) FinishMfa(ctx context.Context, challenge *Challenge, code, email string) error {
	next, err := c.signIn(ctx, "/api/v1/auth/mfa/verify", map[string]string{"mfa_token": challenge.MfaToken, "code": code}, email)
	if err == nil && next != nil {
		return errors.New("the server asked for a second code again")
	}
	return err
}

func (c *Client) accessToken(ctx context.Context, force bool) (string, error) {
	session, err := c.dir.LoadSession()
	if err != nil {
		return "", err
	}
	if !session.SignedIn() || session.Server != c.Server {
		return "", ErrNotSignedIn
	}
	if !force && time.Until(session.AccessExpiresAt) > refreshMargin {
		return session.AccessToken, nil
	}
	return c.refresh(ctx, session.AccessToken)
}

func (c *Client) refresh(ctx context.Context, stale string) (string, error) {
	lock, err := c.dir.LockCredentials()
	if err != nil {
		return "", err
	}
	defer lock.Release()
	session, err := c.dir.LoadSession()
	if err != nil {
		return "", err
	}
	if !session.SignedIn() || session.Server != c.Server {
		return "", ErrNotSignedIn
	}
	if session.AccessToken != stale && time.Until(session.AccessExpiresAt) > refreshMargin {
		return session.AccessToken, nil
	}
	resp, err := c.request(ctx, http.MethodPost, "/api/v1/auth/refresh", nil, map[string]string{"refresh_token": session.RefreshToken}, "")
	if err != nil {
		return "", err
	}
	rotated := refreshCookie(resp)
	var answer tokenAnswer
	if err := decode(resp, &answer); err != nil {
		if errors.As(err, new(*Error)) && resp.StatusCode == http.StatusUnauthorized {
			session.RefreshToken, session.AccessToken = "", ""
			if saveErr := c.dir.SaveSession(session); saveErr != nil {
				return "", saveErr
			}
			return "", ErrSessionEnded
		}
		return "", err
	}
	if rotated == "" || answer.AccessToken == "" {
		return "", errors.New("the server answered the refresh without a session")
	}
	session.RefreshToken = rotated
	session.AccessToken = answer.AccessToken
	session.AccessExpiresAt = expiry(answer.ExpiresIn)
	return session.AccessToken, c.dir.SaveSession(session)
}

func (c *Client) Logout(ctx context.Context) error {
	lock, err := c.dir.LockCredentials()
	if err != nil {
		return err
	}
	defer lock.Release()
	session, err := c.dir.LoadSession()
	if err != nil || session == nil {
		return err
	}
	if session.RefreshToken != "" {
		resp, err := c.request(ctx, http.MethodPost, "/api/v1/auth/logout", nil, map[string]string{"refresh_token": session.RefreshToken}, "")
		if err != nil {
			return err
		}
		if err := decode(resp, nil); err != nil {
			return err
		}
	}
	return c.dir.DeleteSession()
}

func (c *Client) Session() (*config.Session, error) {
	session, err := c.dir.LoadSession()
	if err != nil || session == nil || session.Server != c.Server {
		return nil, err
	}
	return session, nil
}

func (c *Client) StorePullToken(token string, id int64) error {
	lock, err := c.dir.LockCredentials()
	if err != nil {
		return err
	}
	defer lock.Release()
	session, err := c.dir.LoadSession()
	if err != nil {
		return err
	}
	if session == nil {
		return ErrNotSignedIn
	}
	session.PullToken, session.PullTokenID = token, id
	return c.dir.SaveSession(session)
}

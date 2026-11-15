package oauth

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Epic Games has no OAuth app registration for third parties. Tools that read
// a person's own Epic library (legendary, Heroic) sign in as the Epic Games
// Launcher's public client, whose id and secret the caller supplies as the
// credential's client_id and client_secret. The sign-in is out of band: the
// person, signed in to epicgames.com, opens the redirect page, which shows a
// JSON object whose authorizationCode is pasted back to /complete.
const (
	epicTokenURL          = "https://account-public-service-prod.ol.epicgames.com/account/api/oauth/token"
	epicLoginURL          = "https://www.epicgames.com/id/login"
	epicCodeRedirectURL   = "https://www.epicgames.com/id/api/redirect"
	epicExpiryBufferMilli = 5 * 60 * 1000
)

// Epic implements Provider for Epic Games accounts.
type Epic struct{}

// NewEpic returns the Epic Games provider.
func NewEpic() *Epic { return &Epic{} }

func (e *Epic) ID() string { return "epic" }

// BeginLogin returns the sign-in page that leads to the page showing the
// authorization code. The state is not part of Epic's flow; the caller keeps
// it to match the pasted code to this flow.
func (e *Epic) BeginLogin(_ context.Context, app AppCredentials, state string) (LoginResult, error) {
	if app.ClientID == "" || app.ClientSecret == "" {
		return LoginResult{}, fmt.Errorf("epic: client_id and client_secret required")
	}
	codePage := epicCodeRedirectURL + "?" + url.Values{"clientId": {app.ClientID}, "responseType": {"code"}}.Encode()
	authURL := epicLoginURL + "?" + url.Values{"redirectUrl": {codePage}}.Encode()
	return LoginResult{AuthURL: authURL, State: state, Manual: true}, nil
}

func (e *Epic) CompleteLogin(ctx context.Context, app AppCredentials, _, code, _ string) (TokenResult, error) {
	return e.postToken(ctx, app, url.Values{"grant_type": {"authorization_code"}, "code": {code}, "token_type": {"eg1"}})
}

func (e *Epic) Refresh(ctx context.Context, app AppCredentials, refreshToken string) (TokenResult, error) {
	if refreshToken == "" {
		return TokenResult{}, fmt.Errorf("epic: no refresh_token")
	}
	return e.postToken(ctx, app, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshToken}, "token_type": {"eg1"}})
}

func (e *Epic) postToken(ctx context.Context, app AppCredentials, form url.Values) (TokenResult, error) {
	if app.ClientID == "" || app.ClientSecret == "" {
		return TokenResult{}, fmt.Errorf("epic: client_id and client_secret required")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, epicTokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return TokenResult{}, err
	}
	req.SetBasicAuth(app.ClientID, app.ClientSecret)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return TokenResult{}, fmt.Errorf("epic token request: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return TokenResult{}, fmt.Errorf("epic token response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return TokenResult{}, fmt.Errorf("epic token returned %d: %s", resp.StatusCode, body)
	}
	var tr struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		ExpiresIn    int64  `json:"expires_in"`
		AccountID    string `json:"account_id"`
		DisplayName  string `json:"displayName"`
	}
	if err := json.Unmarshal(body, &tr); err != nil {
		return TokenResult{}, fmt.Errorf("parse epic token response: %w", err)
	}
	if tr.AccessToken == "" || tr.RefreshToken == "" {
		return TokenResult{}, fmt.Errorf("epic token response carries no access_token or refresh_token")
	}
	return TokenResult{
		AccessToken:  tr.AccessToken,
		RefreshToken: tr.RefreshToken,
		ExpiresAtMs:  time.Now().UnixMilli() + tr.ExpiresIn*1000 - epicExpiryBufferMilli,
	}, nil
}

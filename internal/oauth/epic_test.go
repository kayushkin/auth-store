package oauth

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"testing"
)

func TestEpicBeginLoginLeadsToTheCodePageForTheClient(t *testing.T) {
	res, err := NewEpic().BeginLogin(context.Background(), AppCredentials{ClientID: "client", ClientSecret: "secret"}, "state-1")
	if err != nil {
		t.Fatalf("BeginLogin: %v", err)
	}
	if !res.Manual {
		t.Fatal("Epic's sign-in shows a code to paste back, so Manual must be true")
	}
	u, err := url.Parse(res.AuthURL)
	if err != nil {
		t.Fatal(err)
	}
	redirect, err := url.Parse(u.Query().Get("redirectUrl"))
	if err != nil {
		t.Fatal(err)
	}
	if redirect.Host != "www.epicgames.com" || redirect.Query().Get("clientId") != "client" || redirect.Query().Get("responseType") != "code" {
		t.Fatalf("redirectUrl = %s", redirect)
	}
}

func TestEpicBeginLoginRequiresAppCredentials(t *testing.T) {
	if _, err := NewEpic().BeginLogin(context.Background(), AppCredentials{ClientID: "client"}, "s"); err == nil {
		t.Fatal("BeginLogin without client_secret succeeded")
	}
}

func TestEpicRefreshSendsTheRefreshTokenWithBasicAuth(t *testing.T) {
	origClient := http.DefaultClient
	defer func() { http.DefaultClient = origClient }()
	http.DefaultClient = &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.String() != epicTokenURL {
			t.Fatalf("url = %s", req.URL)
		}
		user, pass, ok := req.BasicAuth()
		if !ok || user != "client" || pass != "secret" {
			t.Fatalf("basic auth = %q %q %v", user, pass, ok)
		}
		body, _ := io.ReadAll(req.Body)
		form, _ := url.ParseQuery(string(body))
		if form.Get("grant_type") != "refresh_token" || form.Get("refresh_token") != "old-refresh" {
			t.Fatalf("form = %v", form)
		}
		return jsonResponse(http.StatusOK, `{"access_token":"access","refresh_token":"new-refresh","expires_in":7200,"account_id":"a"}`), nil
	})}
	res, err := NewEpic().Refresh(context.Background(), AppCredentials{ClientID: "client", ClientSecret: "secret"}, "old-refresh")
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if res.AccessToken != "access" || res.RefreshToken != "new-refresh" || res.ExpiresAtMs == 0 {
		t.Fatalf("result = %+v", res)
	}
}

func TestEpicRefreshFailsLoudOnARefusal(t *testing.T) {
	origClient := http.DefaultClient
	defer func() { http.DefaultClient = origClient }()
	http.DefaultClient = &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return jsonResponse(http.StatusBadRequest, `{"errorCode":"errors.com.epicgames.account.auth_token.invalid_refresh_token"}`), nil
	})}
	if _, err := NewEpic().Refresh(context.Background(), AppCredentials{ClientID: "client", ClientSecret: "secret"}, "dead"); err == nil {
		t.Fatal("a refused refresh returned no error")
	}
}

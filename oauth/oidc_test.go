package oauth

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"testing"

	"github.com/ahyattdev/minimal-fxa-server/auth/oidc"
	"github.com/ahyattdev/minimal-fxa-server/database"
)

// A sign-in can only be finished in the browser that started it.
// Needs a disposable Postgres database in TEST_DATABASE_URI
func TestOIDCStateBoundToBrowser(t *testing.T) {
	uri := os.Getenv("TEST_DATABASE_URI")
	if uri == "" {
		t.Skip("TEST_DATABASE_URI not set")
	}
	db, err := database.Connect(uri)
	if err != nil {
		t.Fatal(err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	var exchanges int
	idpMux := http.NewServeMux()
	idp := httptest.NewServer(idpMux)
	defer idp.Close()
	reply := func(w http.ResponseWriter, body any) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(body)
	}
	idpMux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		reply(w, oidc.OIDCMetadata{
			Issuer:                idp.URL,
			AuthorizationEndpoint: idp.URL + "/authorize",
			TokenEndpoint:         idp.URL + "/token",
			UserinfoEndpoint:      idp.URL + "/userinfo",
		})
	})
	idpMux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		exchanges++
		reply(w, oidc.TokenResponse{AccessToken: "access", TokenType: "bearer"})
	})
	idpMux.HandleFunc("GET /userinfo", func(w http.ResponseWriter, r *http.Request) {
		reply(w, oidc.UserInfo{Sub: "alice", Email: "alice@example.com", EmailVerified: true})
	})

	newServer := func(baseURL string) http.Handler {
		provider, err := oidc.NewProvider(oidc.Config{
			DB: db, IssuerURL: idp.URL, ClientID: "client", RedirectURL: baseURL + "/oidc/callback",
		})
		if err != nil {
			t.Fatal(err)
		}
		mux := http.NewServeMux()
		NewHandler(baseURL, provider, db, key, VAPIDConfig{}).RegisterRoutes(mux)
		return mux
	}
	server := newServer("https://auth.example.com")

	const stateCookie = "fxa_oidc_state"
	type cookies map[string]*http.Cookie
	// login starts a sign-in and returns its state and the browser's cookies
	login := func(server http.Handler) (string, cookies) {
		t.Helper()
		w := httptest.NewRecorder()
		server.ServeHTTP(w, httptest.NewRequest("GET", "/authorization?client_id=firefox&state=s&keys_jwk=k", nil))
		location, err := url.Parse(w.Header().Get("Location"))
		if err != nil || w.Code != http.StatusFound {
			t.Fatalf("login: got %d, %v", w.Code, err)
		}
		browser := cookies{}
		for _, c := range w.Result().Cookies() {
			browser[c.Name] = c
		}
		return location.Query().Get("state"), browser
	}
	callback := func(state string, browser cookies) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "/oidc/callback?"+url.Values{"code": {"code"}, "state": {state}}.Encode(), nil)
		for _, c := range browser {
			r.AddCookie(c)
		}
		w := httptest.NewRecorder()
		server.ServeHTTP(w, r)
		return w
	}

	state, browser := login(server)
	otherState, otherBrowser := login(server)

	// withState is the first browser, but with another state cookie
	withState := func(value string) cookies {
		return cookies{
			"fxa_oauth_params": browser["fxa_oauth_params"],
			stateCookie:        {Name: stateCookie, Value: value},
		}
	}
	for name, attempt := range map[string]struct {
		state   string
		browser cookies
	}{
		"no state cookie":        {state, cookies{"fxa_oauth_params": browser["fxa_oauth_params"]}},
		"empty state cookie":     {state, withState("")},
		"another browser":        {state, otherBrowser},
		"no state":               {"", browser},
		"no state, empty cookie": {"", withState("")},
		"unknown state":          {"unknown", withState("unknown")},
	} {
		if w := callback(attempt.state, attempt.browser); w.Code != http.StatusUnauthorized {
			t.Errorf("%s: got %d", name, w.Code)
		}
	}
	if exchanges != 0 {
		t.Errorf("%d codes exchanged for rejected callbacks", exchanges)
	}

	// The rejected attempts must not have used up either sign-in
	w := callback(state, browser)
	if w.Code != http.StatusOK {
		t.Errorf("same browser: got %d", w.Code)
	}
	cleared := false
	for _, c := range w.Result().Cookies() {
		cleared = cleared || c.Name == stateCookie && c.MaxAge < 0
	}
	if !cleared {
		t.Error("state cookie not cleared")
	}
	if w := callback(otherState, otherBrowser); w.Code != http.StatusOK {
		t.Errorf("second browser: got %d", w.Code)
	}
	if w := callback(state, browser); w.Code != http.StatusUnauthorized {
		t.Errorf("state used twice: got %d", w.Code)
	}

	c := browser[stateCookie]
	if c == nil {
		t.Fatal("no state cookie")
	}
	if !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteLaxMode || c.MaxAge != 600 {
		t.Errorf("unexpected cookie attributes: %s", c)
	}
	// Browsers may drop Secure cookies without HTTPS
	if _, browser := login(newServer("http://localhost:8080")); browser[stateCookie].Secure {
		t.Error("cookie is Secure without HTTPS")
	}
}

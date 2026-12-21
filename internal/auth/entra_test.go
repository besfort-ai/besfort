package auth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const (
	testClient = "22222222-2222-2222-2222-222222222222"
	homeTID    = "33333333-3333-3333-3333-333333333333"
)

// fakeEntra is a tiny stand-in for login.microsoftonline.com: discovery, keys and a token
// endpoint that returns whatever claims the test sets.
type fakeEntra struct {
	srv       *httptest.Server
	key       *rsa.PrivateKey
	claims    map[string]any
	gotForm   url.Values
	tokenFail bool
}

func newFakeEntra(t *testing.T) *fakeEntra {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeEntra{key: key}
	mux := http.NewServeMux()
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	base := f.srv.URL
	mux.HandleFunc("GET /organizations/v2.0/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                base + "/{tenantid}/v2.0",
			"authorization_endpoint":                base + "/organizations/oauth2/v2.0/authorize",
			"token_endpoint":                        base + "/organizations/oauth2/v2.0/token",
			"jwks_uri":                              base + "/organizations/discovery/v2.0/keys",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("GET /organizations/discovery/v2.0/keys", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}})
	})
	mux.HandleFunc("POST /organizations/oauth2/v2.0/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		f.gotForm = r.PostForm
		if f.tokenFail {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "at", "token_type": "Bearer", "expires_in": 3600, "id_token": f.sign(t),
		})
	})
	return f
}

func (f *fakeEntra) sign(t *testing.T) string {
	sig, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: f.key}, (&jose.SignerOptions{}).WithHeader("kid", "k1"))
	if err != nil {
		t.Fatal(err)
	}
	s, err := jwt.Signed(sig).Claims(f.claims).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (f *fakeEntra) goodClaims(tid, nonce string) map[string]any {
	return map[string]any{
		"iss":                f.srv.URL + "/" + tid + "/v2.0",
		"aud":                testClient,
		"exp":                time.Now().Add(time.Hour).Unix(),
		"iat":                time.Now().Unix(),
		"nonce":              nonce,
		"tid":                tid,
		"oid":                "00000000-0000-0000-0000-00000000000a",
		"name":               "Pat Example",
		"preferred_username": "pat@example.com",
		"amr":                []string{"pwd", "mfa"},
	}
}

func newTestEntra(t *testing.T, f *fakeEntra) *Entra {
	t.Helper()
	e, err := NewEntra(context.Background(), EntraConfig{
		Authority:   f.srv.URL,
		ClientID:    testClient,
		RedirectURL: "https://portal.example/auth/callback/microsoft",
		Assertion:   func(context.Context) (string, error) { return "mi-token", nil },
		Allowed:     func(tid string) bool { return tid == homeTID },
	})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestEntraAuthURL(t *testing.T) {
	f := newFakeEntra(t)
	e := newTestEntra(t, f)
	u, err := url.Parse(e.AuthURL("st", "no", "verifier-verifier-verifier-verifier-verifier"))
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	for k, want := range map[string]string{
		"client_id": testClient, "state": "st", "nonce": "no", "code_challenge_method": "S256",
		"response_type": "code", "redirect_uri": "https://portal.example/auth/callback/microsoft",
		"claims": `{"id_token":{"amr":{"essential":true,"values":["mfa"]}}}`,
	} {
		if q.Get(k) != want {
			t.Errorf("%s = %q, want %q", k, q.Get(k), want)
		}
	}
	if q.Get("code_challenge") == "" || strings.Contains(u.String(), "verifier-verifier") {
		t.Error("must send the S256 challenge and never the verifier")
	}
}

func TestEntraExchange(t *testing.T) {
	f := newFakeEntra(t)
	e := newTestEntra(t, f)
	ctx := context.Background()

	t.Run("good token", func(t *testing.T) {
		f.claims = f.goodClaims(homeTID, "n1")
		id, err := e.Exchange(ctx, "code", "ver", "n1")
		if err != nil {
			t.Fatal(err)
		}
		if id.IdP != "entra" || id.IdPTenantID != homeTID || id.Subject != "00000000-0000-0000-0000-00000000000a" ||
			id.Email != "pat@example.com" || id.TenantName != "example.com" {
			t.Fatalf("unexpected identity %+v", id)
		}
		if f.gotForm.Get("client_assertion") != "mi-token" || f.gotForm.Get("client_secret") != "" ||
			f.gotForm.Get("code_verifier") != "ver" {
			t.Fatalf("token request must use the client assertion and PKCE verifier, got %v", f.gotForm)
		}
	})

	bad := []struct {
		name string
		edit func(c map[string]any)
		want error
	}{
		{"other directory", func(c map[string]any) {
			c["tid"] = "aaaaaaaa-0000-0000-0000-000000000000"
			c["iss"] = f.srv.URL + "/aaaaaaaa-0000-0000-0000-000000000000/v2.0"
		}, ErrTenantNotAllowed},
		{"issuer does not match tid", func(c map[string]any) { c["iss"] = f.srv.URL + "/aaaaaaaa-0000-0000-0000-000000000000/v2.0" }, ErrBadToken},
		{"wrong audience", func(c map[string]any) { c["aud"] = "someone-else" }, ErrBadToken},
		{"expired", func(c map[string]any) { c["exp"] = time.Now().Add(-time.Hour).Unix() }, ErrBadToken},
		{"wrong nonce", func(c map[string]any) { c["nonce"] = "other" }, ErrBadToken},
		{"no MFA in amr", func(c map[string]any) { c["amr"] = []string{"pwd"} }, ErrNoMFA},
		{"no amr at all", func(c map[string]any) { delete(c, "amr") }, ErrMFAUnknown},
		{"empty amr", func(c map[string]any) { c["amr"] = []string{} }, ErrMFAUnknown},
		{"personal account", func(c map[string]any) {
			c["tid"] = "9188040d-6c67-4c5b-b112-36a304b66dad"
			c["iss"] = f.srv.URL + "/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0"
		}, ErrTenantNotAllowed},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			f.claims = f.goodClaims(homeTID, "n1")
			tc.edit(f.claims)
			_, err := e.Exchange(ctx, "code", "ver", "n1")
			if !errors.Is(err, tc.want) {
				t.Fatalf("want %v, got %v", tc.want, err)
			}
			if errors.Is(tc.want, ErrNoMFA) && !strings.Contains(err.Error(), "methods: pwd") {
				t.Fatalf("the log must name the sign-in methods, got %v", err)
			}
		})
	}

	t.Run("token endpoint refuses", func(t *testing.T) {
		f.tokenFail = true
		defer func() { f.tokenFail = false }()
		if _, err := e.Exchange(ctx, "code", "ver", "n1"); err == nil {
			t.Fatal("want error")
		}
	})
}

// Without a managed identity the app proves itself with a client secret.
func TestEntraClientSecret(t *testing.T) {
	f := newFakeEntra(t)
	e, err := NewEntra(context.Background(), EntraConfig{
		Authority:    f.srv.URL,
		ClientID:     testClient,
		RedirectURL:  "https://portal.example/auth/callback/microsoft",
		ClientSecret: "the-secret",
		Allowed:      func(tid string) bool { return tid == homeTID },
	})
	if err != nil {
		t.Fatal(err)
	}
	f.claims = f.goodClaims(homeTID, "n1")
	if _, err := e.Exchange(context.Background(), "code", "ver", "n1"); err != nil {
		t.Fatal(err)
	}
	if f.gotForm.Get("client_secret") != "the-secret" || f.gotForm.Get("client_assertion") != "" ||
		f.gotForm.Get("client_assertion_type") != "" || f.gotForm.Get("code_verifier") != "ver" {
		t.Fatalf("token request must use the client secret and PKCE verifier only, got %v", f.gotForm)
	}
	if u := e.AuthURL("st", "no", "v"); strings.Contains(u, "the-secret") {
		t.Fatal("the secret must never be in the sign-in link")
	}

	for name, cfg := range map[string]EntraConfig{
		"both proofs": {Authority: f.srv.URL, ClientID: testClient, ClientSecret: "x",
			Assertion: func(context.Context) (string, error) { return "t", nil }, Allowed: func(string) bool { return true }},
		"no proof": {Authority: f.srv.URL, ClientID: testClient, Allowed: func(string) bool { return true }},
	} {
		if _, err := NewEntra(context.Background(), cfg); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
}

func TestDevProvider(t *testing.T) {
	d := &Dev{}
	id, err := d.Exchange(context.Background(), DevCode("Dev@Example.com", "Dev", "n"), "", "n")
	if err != nil || id.Email != "dev@example.com" || id.IdP != "dev" || id.TenantName != "example.com" {
		t.Fatalf("got %+v, %v", id, err)
	}
	if _, err := d.Exchange(context.Background(), DevCode("dev@example.com", "Dev", "n"), "", "other"); err == nil {
		t.Fatal("nonce mismatch must fail")
	}
}

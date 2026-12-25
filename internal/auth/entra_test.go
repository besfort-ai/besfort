package auth

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/internal/auth/entratest"
	"github.com/besfort-ai/besfort/internal/store"
)

const (
	testClient = "22222222-2222-2222-2222-222222222222"
	homeTID    = "33333333-3333-3333-3333-333333333333"
)

var pat = entratest.Person{Email: "pat@example.com", Name: "Pat Example", ObjectID: "00000000-0000-0000-0000-00000000000a"}

func goodClaims(f *entratest.Server, tid, nonce string) map[string]any {
	p := pat
	p.TenantID = tid
	return f.ClaimsOf(p, testClient, nonce)
}

func newTestEntra(t *testing.T, f *entratest.Server) *Entra {
	t.Helper()
	e, err := NewEntra(context.Background(), EntraConfig{
		Authority:   f.URL,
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
	f := entratest.New(t)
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
	f := entratest.New(t)
	e := newTestEntra(t, f)
	ctx := context.Background()

	t.Run("good token", func(t *testing.T) {
		f.Claims = goodClaims(f, homeTID, "n1")
		id, err := e.Exchange(ctx, "code", "ver", "n1")
		if err != nil {
			t.Fatal(err)
		}
		if id.IdP != "entra" || id.IdPTenantID != homeTID || id.Subject != "00000000-0000-0000-0000-00000000000a" ||
			id.Email != "pat@example.com" || id.TenantName != "example.com" {
			t.Fatalf("unexpected identity %+v", id)
		}
		if f.GotForm.Get("client_assertion") != "mi-token" || f.GotForm.Get("client_secret") != "" ||
			f.GotForm.Get("code_verifier") != "ver" {
			t.Fatalf("token request must use the client assertion and PKCE verifier, got %v", f.GotForm)
		}
	})

	t.Run("guests", func(t *testing.T) {
		for _, c := range []struct {
			acct any
			want string
		}{{0, store.GuestNo}, {"0", store.GuestNo}, {1, store.GuestYes}, {"1", store.GuestYes}, {2, store.GuestYes}, {"", store.GuestYes}, {nil, store.GuestYes}, {false, store.GuestYes}, {"not sent", ""}} {
			f.Claims = goodClaims(f, homeTID, "n1")
			if f.Claims["acct"] = c.acct; c.acct == "not sent" {
				delete(f.Claims, "acct")
			}
			if id, err := e.Exchange(ctx, "code", "ver", "n1"); err != nil || id.Guest != c.want {
				t.Errorf("acct %#v: guest %q, want %q: %v", c.acct, id.Guest, c.want, err)
			}
		}
	})

	bad := []struct {
		name string
		edit func(c map[string]any)
		want error
	}{
		{"other directory", func(c map[string]any) {
			c["tid"] = "aaaaaaaa-0000-0000-0000-000000000000"
			c["iss"] = f.URL + "/aaaaaaaa-0000-0000-0000-000000000000/v2.0"
		}, ErrTenantNotAllowed},
		{"issuer does not match tid", func(c map[string]any) { c["iss"] = f.URL + "/aaaaaaaa-0000-0000-0000-000000000000/v2.0" }, ErrBadToken},
		{"wrong audience", func(c map[string]any) { c["aud"] = "someone-else" }, ErrBadToken},
		{"expired", func(c map[string]any) { c["exp"] = time.Now().Add(-time.Hour).Unix() }, ErrBadToken},
		{"wrong nonce", func(c map[string]any) { c["nonce"] = "other" }, ErrBadToken},
		{"no MFA in amr", func(c map[string]any) { c["amr"] = []string{"pwd"} }, ErrNoMFA},
		{"no amr at all", func(c map[string]any) { delete(c, "amr") }, ErrMFAUnknown},
		{"empty amr", func(c map[string]any) { c["amr"] = []string{} }, ErrMFAUnknown},
		{"personal account", func(c map[string]any) {
			c["tid"] = "9188040d-6c67-4c5b-b112-36a304b66dad"
			c["iss"] = f.URL + "/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0"
		}, ErrTenantNotAllowed},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			f.Claims = goodClaims(f, homeTID, "n1")
			tc.edit(f.Claims)
			_, err := e.Exchange(ctx, "code", "ver", "n1")
			if !errors.Is(err, tc.want) {
				t.Fatalf("want %v, got %v", tc.want, err)
			}
			if errors.Is(tc.want, ErrNoMFA) && !strings.Contains(err.Error(), "methods: pwd") {
				t.Fatalf("the log must name the sign-in methods, got %v", err)
			}
		})
	}

	// The guide tells people to look for these words in the log when the clock of the server may be wrong.
	t.Run("a wrong clock", func(t *testing.T) {
		for want, wait := range map[string]time.Duration{"token is expired": -2 * time.Hour, "before the nbf": time.Hour} {
			f.Claims = goodClaims(f, homeTID, "n1")
			from := time.Now().Add(wait)
			f.Claims["iat"], f.Claims["nbf"], f.Claims["exp"] = from.Unix(), from.Unix(), from.Add(time.Hour).Unix()
			if _, err := e.Exchange(ctx, "code", "ver", "n1"); !errors.Is(err, ErrBadToken) || !strings.Contains(err.Error(), want) {
				t.Errorf("want %q, got %v", want, err)
			}
		}
	})

	t.Run("token endpoint refuses", func(t *testing.T) {
		f.TokenFail = true
		defer func() { f.TokenFail = false }()
		if _, err := e.Exchange(ctx, "code", "ver", "n1"); err == nil {
			t.Fatal("want error")
		}
	})
}

// Without a managed identity the app proves itself with a client secret.
func TestEntraClientSecret(t *testing.T) {
	f := entratest.New(t)
	e, err := NewEntra(context.Background(), EntraConfig{
		Authority:    f.URL,
		ClientID:     testClient,
		RedirectURL:  "https://portal.example/auth/callback/microsoft",
		ClientSecret: "the-secret",
		Allowed:      func(tid string) bool { return tid == homeTID },
	})
	if err != nil {
		t.Fatal(err)
	}
	f.Claims = goodClaims(f, homeTID, "n1")
	if _, err := e.Exchange(context.Background(), "code", "ver", "n1"); err != nil {
		t.Fatal(err)
	}
	if f.GotForm.Get("client_secret") != "the-secret" || f.GotForm.Get("client_assertion") != "" ||
		f.GotForm.Get("client_assertion_type") != "" || f.GotForm.Get("code_verifier") != "ver" {
		t.Fatalf("token request must use the client secret and PKCE verifier only, got %v", f.GotForm)
	}
	if u := e.AuthURL("st", "no", "v"); strings.Contains(u, "the-secret") {
		t.Fatal("the secret must never be in the sign-in link")
	}

	for name, cfg := range map[string]EntraConfig{
		"both proofs": {Authority: f.URL, ClientID: testClient, ClientSecret: "x",
			Assertion: func(context.Context) (string, error) { return "t", nil }, Allowed: func(string) bool { return true }},
		"no proof": {Authority: f.URL, ClientID: testClient, Allowed: func(string) bool { return true }},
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

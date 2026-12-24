package auth

import (
	"errors"
	"net/url"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/internal/auth/entratest"
	"github.com/besfort-ai/besfort/internal/store"
)

func TestGoogle(t *testing.T) {
	f := entratest.New(t)
	g, err := NewGoogle(t.Context(), GoogleConfig{Issuer: f.URL, ClientID: testClient, ClientSecret: "the-secret", Domain: "example.com",
		RedirectURL: "https://portal.example/auth/callback/google", Allowed: func(d string) bool { return d == "example.com" || d == "gmail.com" || d == "googlemail.com" }})
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(g.AuthURL("st", "no", "verifier"))
	if q := u.Query(); q.Get("claims") != `{"id_token":{"amr":{"essential":true}}}` || q.Get("hd") != "example.com" || q.Get("state") != "st" ||
		q.Get("nonce") != "no" || q.Get("code_challenge_method") != "S256" || q.Get("client_secret") != "" {
		t.Errorf("sign-in link %s", u)
	}

	for name, c := range map[string]struct {
		edit func(c map[string]any)
		want error
	}{
		"good":                      {func(map[string]any) {}, nil},
		"verified, said as text":    {func(c map[string]any) { c["email_verified"] = "true" }, nil},
		"not verified, as text":     {func(c map[string]any) { c["email_verified"] = "false" }, ErrBadToken},
		"nothing about the address": {func(c map[string]any) { delete(c, "email_verified") }, ErrBadToken},
		"private, with a domain":    {func(c map[string]any) { c["hd"] = "Gmail.com" }, ErrPrivateAccount},
		"private, older domain":     {func(c map[string]any) { c["hd"] = "googlemail.com" }, ErrPrivateAccount},
		"other organization":        {func(c map[string]any) { c["hd"] = "other.example" }, ErrTenantNotAllowed},
		"private account":           {func(c map[string]any) { delete(c, "hd") }, ErrPrivateAccount},
		"no MFA":                    {func(c map[string]any) { c["amr"] = []string{"pwd"} }, ErrNoMFA},
		"passkey alone":             {func(c map[string]any) { c["amr"] = []string{"swk"} }, ErrNoMFA},
		"nothing about MFA":         {func(c map[string]any) { delete(c, "amr") }, ErrMFAUnknown},
		"no subject":                {func(c map[string]any) { delete(c, "sub") }, ErrBadToken},
		"mail address not verified": {func(c map[string]any) { c["email_verified"] = false }, ErrBadToken},
		"another issuer":            {func(c map[string]any) { c["iss"] = "https://evil.example" }, ErrBadToken},
		"for another app":           {func(c map[string]any) { c["aud"] = "someone-else" }, ErrBadToken},
		"expired":                   {func(c map[string]any) { c["exp"] = time.Now().Add(-time.Hour).Unix() }, ErrBadToken},
		"from another sign-in":      {func(c map[string]any) { c["nonce"] = "other" }, ErrBadToken},
		"signed by somebody else":   {func(map[string]any) { f.WrongKey = true }, ErrBadToken},
	} {
		t.Run(name, func(t *testing.T) {
			f.Claims = map[string]any{"iss": f.URL, "aud": testClient, "sub": "1234", "hd": "Example.com", "name": "Pat Example", "email": "pat@mail.example.com",
				"email_verified": true, "amr": []string{"pwd", "mfa"}, "nonce": "n1", "exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix()}
			defer func() { f.WrongKey = false }()
			c.edit(f.Claims)
			id, err := g.Exchange(t.Context(), "code", "ver", "n1")
			if !errors.Is(err, c.want) {
				t.Fatalf("want %v, got %v", c.want, err)
			}
			if err != nil {
				return
			}
			if id.IdP != "google" || id.IdPTenantID != "example.com" || id.TenantName != "example.com" || id.Subject != "1234" || id.Email != "pat@mail.example.com" || id.Guest != store.GuestNo {
				t.Errorf("identity %+v", id)
			}
			if f.GotForm.Get("client_secret") != "the-secret" || f.GotForm.Get("code_verifier") != "ver" {
				t.Errorf("token request %v", f.GotForm)
			}
		})
	}
}

package auth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"strings"

	"github.com/besfort-ai/besfort/internal/store"
)

// Dev is a fake identity provider for local runs only. config refuses it on any other
// stage. It lets a developer type any name and email, so it must never face the internet.
type Dev struct {
	// CallbackURL is the portal's callback for this provider.
	CallbackURL string
}

// ID implements Provider.
func (d *Dev) ID() string { return "dev" }

// Label implements Provider.
func (d *Dev) Label() string { return "Dev sign-in (local only)" }

// AuthURL implements Provider. It points at the portal's own /dev/signin form.
func (d *Dev) AuthURL(state, nonce, _ string) string {
	return "/dev/signin?" + url.Values{"state": {state}, "nonce": {nonce}}.Encode()
}

type devCode struct {
	Email string `json:"email"`
	Name  string `json:"name"`
	Nonce string `json:"nonce"`
}

// DevCode builds the code the dev form hands to the callback.
func DevCode(email, name, nonce string) string {
	b, _ := json.Marshal(devCode{Email: email, Name: name, Nonce: nonce})
	return base64.RawURLEncoding.EncodeToString(b)
}

// Exchange implements Provider.
func (d *Dev) Exchange(_ context.Context, code, _, nonce string) (store.Identity, error) {
	b, err := base64.RawURLEncoding.DecodeString(code)
	if err != nil {
		return store.Identity{}, ErrBadToken
	}
	var c devCode
	if err := json.Unmarshal(b, &c); err != nil || c.Nonce != nonce {
		return store.Identity{}, ErrBadToken
	}
	c.Email = strings.TrimSpace(strings.ToLower(c.Email))
	if !strings.Contains(c.Email, "@") {
		return store.Identity{}, errors.New("auth: dev sign-in needs an email")
	}
	if c.Name == "" {
		c.Name = c.Email
	}
	return store.Identity{
		IdP:         "dev",
		IdPTenantID: domainOf(c.Email),
		Subject:     c.Email,
		Email:       c.Email,
		Name:        c.Name,
		TenantName:  domainOf(c.Email),
	}, nil
}

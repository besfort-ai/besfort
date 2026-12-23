package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/besfort-ai/besfort/internal/store"
)

// EntraAuthority is the public Microsoft sign-in host.
const EntraAuthority = "https://login.microsoftonline.com"

// AssertionSource returns a signed token that proves this app to Entra (client assertion).
// In Azure it is a managed identity token for api://AzureADTokenExchange, trusted by the
// app registration's federated credential. No client secret exists then.
type AssertionSource func(ctx context.Context) (string, error)

// EntraConfig sets up "Sign in with Microsoft" for work accounts from any directory,
// limited by Allowed.
type EntraConfig struct {
	Authority   string // EntraAuthority, or a test server
	ClientID    string
	RedirectURL string
	// Exactly one of Assertion (managed identity, no secret) and ClientSecret.
	Assertion    AssertionSource
	ClientSecret string
	Allowed      func(tid string) bool
}

// Validate finds settings that can never work. It needs no network.
func (c EntraConfig) Validate() error {
	if (c.Assertion == nil) == (c.ClientSecret == "") || c.Allowed == nil {
		return errors.New("auth: entra needs exactly one of an assertion source and a client secret, and a tenant check")
	}
	return nil
}

// Entra is the Microsoft sign-in provider (multi-tenant, work and school accounts only).
type Entra struct {
	cfg      EntraConfig
	oauth    oauth2.Config
	verifier *oidc.IDTokenVerifier
}

// NewEntra reads Microsoft's discovery document once.
func NewEntra(ctx context.Context, cfg EntraConfig) (*Entra, error) {
	if cfg.Authority == "" {
		cfg.Authority = EntraAuthority
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	// The multi-tenant endpoint's discovery document names the issuer as a template
	// ({tenantid}), so go-oidc's issuer check is replaced by our own check in Exchange.
	ctx = oidc.InsecureIssuerURLContext(ctx, cfg.Authority+"/{tenantid}/v2.0")
	p, err := oidc.NewProvider(ctx, cfg.Authority+"/organizations/v2.0")
	if err != nil {
		return nil, fmt.Errorf("auth: entra discovery: %w", err)
	}
	return &Entra{
		cfg: cfg,
		oauth: oauth2.Config{
			ClientID:     cfg.ClientID,
			ClientSecret: cfg.ClientSecret, // empty with an assertion; sent in the body otherwise
			Endpoint:     oauth2.Endpoint{AuthURL: p.Endpoint().AuthURL, TokenURL: p.Endpoint().TokenURL, AuthStyle: oauth2.AuthStyleInParams},
			RedirectURL:  cfg.RedirectURL,
			Scopes:       []string{oidc.ScopeOpenID, "profile", "email"},
		},
		verifier: p.Verifier(&oidc.Config{ClientID: cfg.ClientID, SkipIssuerCheck: true}),
	}, nil
}

// ID implements Provider.
func (e *Entra) ID() string { return "microsoft" }

// Label implements Provider.
func (e *Entra) Label() string { return "Sign in with Microsoft" }

// AuthURL implements Provider. The claims parameter asks Entra for MFA, also when the browser
// already has a session without it. Exchange still checks the token.
func (e *Entra) AuthURL(state, nonce, verifier string) string {
	return e.oauth.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier),
		oauth2.SetAuthURLParam("response_mode", "query"),
		oauth2.SetAuthURLParam("prompt", "select_account"),
		oauth2.SetAuthURLParam("claims", `{"id_token":{"amr":{"essential":true,"values":["mfa"]}}}`))
}

type entraClaims struct {
	Issuer            string          `json:"iss"`
	TenantID          string          `json:"tid"`
	ObjectID          string          `json:"oid"`
	Name              string          `json:"name"`
	Email             string          `json:"email"`
	PreferredUsername string          `json:"preferred_username"`
	AMR               []string        `json:"amr"`
	Account           json.RawMessage `json:"acct"`
}

// Exchange implements Provider.
func (e *Entra) Exchange(ctx context.Context, code, verifier, nonce string) (store.Identity, error) {
	opts := []oauth2.AuthCodeOption{oauth2.VerifierOption(verifier)}
	if e.cfg.Assertion != nil {
		assertion, err := e.cfg.Assertion(ctx)
		if err != nil {
			return store.Identity{}, fmt.Errorf("auth: client assertion: %w", err)
		}
		opts = append(opts,
			oauth2.SetAuthURLParam("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"),
			oauth2.SetAuthURLParam("client_assertion", assertion))
	}
	tok, err := e.oauth.Exchange(ctx, code, opts...)
	if err != nil {
		return store.Identity{}, fmt.Errorf("auth: code exchange: %w", err)
	}
	raw, ok := tok.Extra("id_token").(string)
	if !ok || raw == "" {
		return store.Identity{}, fmt.Errorf("%w: no id_token", ErrBadToken)
	}
	idt, err := e.verifier.Verify(ctx, raw)
	if err != nil {
		return store.Identity{}, fmt.Errorf("%w: %w", ErrBadToken, err)
	}
	if idt.Nonce != nonce {
		return store.Identity{}, fmt.Errorf("%w: nonce mismatch", ErrBadToken)
	}
	var c entraClaims
	if err := idt.Claims(&c); err != nil {
		return store.Identity{}, fmt.Errorf("%w: %w", ErrBadToken, err)
	}
	// Our own issuer check: it must be the directory the token says it is from.
	if c.TenantID == "" || c.ObjectID == "" || c.Issuer != e.cfg.Authority+"/"+c.TenantID+"/v2.0" {
		return store.Identity{}, fmt.Errorf("%w: issuer %q does not match tenant %q", ErrBadToken, c.Issuer, c.TenantID)
	}
	// Personal Microsoft accounts all share one directory id. The organizations endpoint
	// should never send them, but refuse them anyway.
	if strings.EqualFold(c.TenantID, "9188040d-6c67-4c5b-b112-36a304b66dad") {
		return store.Identity{}, ErrTenantNotAllowed
	}
	if !e.cfg.Allowed(c.TenantID) {
		return store.Identity{}, fmt.Errorf("%w: %s", ErrTenantNotAllowed, c.TenantID)
	}
	// Entra sends amr only when the app registration asks for it (optional claim "amr" on
	// the ID token). A token without it proves nothing about MFA, so it is refused too.
	if len(c.AMR) == 0 {
		return store.Identity{}, ErrMFAUnknown
	}
	if !slices.Contains(c.AMR, "mfa") {
		return store.Identity{}, fmt.Errorf("%w (methods: %s)", ErrNoMFA, strings.Join(c.AMR, ", "))
	}
	email := c.Email
	if email == "" {
		email = c.PreferredUsername
	}
	name := c.Name
	if name == "" {
		name = email
	}
	return store.Identity{
		IdP:         "entra",
		IdPTenantID: strings.ToLower(c.TenantID),
		Subject:     c.ObjectID,
		Email:       email,
		Name:        name,
		TenantName:  domainOf(email),
		Guest:       guest(c.Account),
	}, nil
}

// guest reads the claim "acct": 0 for a member of the directory and 1 for a guest. Entra sends it
// only when the app registration asks for it. What nobody knows counts as a guest.
func guest(acct json.RawMessage) string {
	switch string(acct) {
	case "":
		return ""
	case "0", `"0"`:
		return store.GuestNo
	default:
		return store.GuestYes
	}
}

func domainOf(email string) string {
	if i := strings.LastIndexByte(email, '@'); i >= 0 && i < len(email)-1 {
		return strings.ToLower(email[i+1:])
	}
	return store.NoName
}

package auth

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/besfort-ai/besfort/internal/store"
)

// GoogleIssuer is Google's sign-in service.
const GoogleIssuer = "https://accounts.google.com"

// GoogleConfig sets up "Sign in with Google" for the accounts of organizations, limited by
// Allowed.
type GoogleConfig struct {
	Issuer       string // GoogleIssuer, or a test server
	ClientID     string
	ClientSecret string
	RedirectURL  string
	Allowed      func(domain string) bool
	// Domain is set when only one organization may sign in. Then Google offers the right accounts.
	// Who gets in is up to Allowed.
	Domain string
}

// Google is the Google sign-in provider (accounts of a Google Workspace or Cloud organization).
type Google struct {
	cfg      GoogleConfig
	oauth    oauth2.Config
	verifier *oidc.IDTokenVerifier
}

// NewGoogle reads Google's discovery document once.
func NewGoogle(ctx context.Context, cfg GoogleConfig) (*Google, error) {
	if cfg.Issuer == "" {
		cfg.Issuer = GoogleIssuer
	}
	if cfg.ClientID == "" || cfg.ClientSecret == "" || cfg.Allowed == nil {
		return nil, errors.New("auth: google needs a client id, a client secret and a check of the domain")
	}
	p, err := oidc.NewProvider(ctx, cfg.Issuer)
	if err != nil {
		return nil, fmt.Errorf("auth: google discovery: %w", err)
	}
	return &Google{
		cfg: cfg,
		oauth: oauth2.Config{
			ClientID:     cfg.ClientID,
			ClientSecret: cfg.ClientSecret,
			Endpoint:     oauth2.Endpoint{AuthURL: p.Endpoint().AuthURL, TokenURL: p.Endpoint().TokenURL, AuthStyle: oauth2.AuthStyleInParams},
			RedirectURL:  cfg.RedirectURL,
			Scopes:       []string{oidc.ScopeOpenID, "profile", "email"},
		},
		verifier: p.Verifier(&oidc.Config{ClientID: cfg.ClientID}),
	}, nil
}

// ID implements Provider.
func (g *Google) ID() string { return "google" }

// Label implements Provider.
func (g *Google) Label() string { return "Sign in with Google" }

// AuthURL implements Provider. The claims parameter asks how the person signed in to Google.
func (g *Google) AuthURL(state, nonce, verifier string) string {
	// Google names the organization of an account only when the link has the parameter hd, so it is
	// always there. "*" is any organization. Without it nobody gets in.
	domain := g.cfg.Domain
	if domain == "" {
		domain = "*"
	}
	return g.oauth.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier),
		oauth2.SetAuthURLParam("prompt", "select_account"),
		oauth2.SetAuthURLParam("hd", domain),
		oauth2.SetAuthURLParam("claims", `{"id_token":{"amr":{"essential":true}}}`))
}

// yes is true for true and for "true". Google's documentation shows both.
type yes bool

func (y *yes) UnmarshalJSON(b []byte) error {
	*y = string(b) == "true" || string(b) == `"true"`
	return nil
}

// Exchange implements Provider.
func (g *Google) Exchange(ctx context.Context, code, verifier, nonce string) (store.Identity, error) {
	var c struct {
		Subject       string   `json:"sub"`
		Domain        string   `json:"hd"`
		Name          string   `json:"name"`
		Email         string   `json:"email"`
		EmailVerified yes      `json:"email_verified"`
		AMR           []string `json:"amr"`
	}
	if err := exchange(ctx, g.oauth, g.verifier, code, verifier, nonce, &c); err != nil {
		return store.Identity{}, err
	}
	// Only Google's own claim says which organization an account belongs to. The end of the mail
	// address does not: anybody can make a private Google account with an address of a company.
	domain := strings.ToLower(c.Domain)
	if domain == "" || domain == "gmail.com" || domain == "googlemail.com" {
		return store.Identity{}, ErrPrivateAccount
	}
	if !g.cfg.Allowed(domain) {
		return store.Identity{}, fmt.Errorf("%w: %s", ErrTenantNotAllowed, domain)
	}
	if c.Subject == "" || c.Email == "" || !c.EmailVerified {
		return store.Identity{}, fmt.Errorf("%w: no subject or no verified mail address", ErrBadToken)
	}
	if err := checkMFA(c.AMR); err != nil {
		return store.Identity{}, err
	}
	name := c.Name
	if name == "" {
		name = c.Email
	}
	// Google names the domain only for accounts that belong to the organization, so nobody is a guest.
	return store.Identity{IdP: "google", IdPTenantID: domain, Subject: c.Subject, Email: c.Email, Name: name, TenantName: domain, Guest: store.GuestNo}, nil
}

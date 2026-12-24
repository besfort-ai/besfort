// Package oauth lets people connect AI clients to this server.
//
// It is an OAuth 2.1 authorization server for exactly one address, the MCP address of this
// server, as the MCP specification of 2026-07-28 describes it:
//
//   - The only way in is an authorization code with PKCE. Refresh tokens change at every use.
//   - A client is described by a document at its own web address (Client ID Metadata Document).
//     There is no registration and no client secret.
//   - Every time a person lets a client in, that is a connection of its own. Deleting it ends
//     its access at once, because every request looks it up.
//
// The protocol itself comes from Authelia's OAuth library. This package adds the settings, the
// storage, and who may do what.
package oauth

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/compose"
	"authelia.com/provider/oauth2/handler/cimd"
	"authelia.com/provider/oauth2/handler/rfc7591"
	memory "authelia.com/provider/oauth2/storage"
	"github.com/hashicorp/go-retryablehttp"
	"github.com/jackc/pgx/v5"
)

// Paths of this server.
const (
	AuthorizePath        = "/oauth/authorize"
	TokenPath            = "/oauth/token" //nolint:gosec // an address, not a token
	RevokePath           = "/oauth/revoke"
	MCPPath              = "/mcp"
	ServerMetadataPath   = "/.well-known/oauth-authorization-server"
	ResourceMetadataPath = "/.well-known/oauth-protected-resource" + MCPPath
)

// scope is all there is to ask for so far: reading.
const scope = "read"

// How long things last. A person signs in again after refreshLife at the latest: the library's
// OAuth 2.1 profile counts it from the first sign-in, however often a client refreshes.
const (
	codeLife    = time.Minute
	accessLife  = 15 * time.Minute
	refreshLife = 30 * 24 * time.Hour
	checkLimit  = 10 * time.Second // for the database, when an access token is checked
)

// Database runs fn in a transaction that sees one organization. *store.Store is one.
type Database interface {
	InTenant(ctx context.Context, tenantID string, fn func(tx pgx.Tx) error) error
}

// Allowed reports whether an organization may still connect. It is asked at every request.
type Allowed func(idp, idpTenantID string) bool

// Server is the authorization server.
type Server struct {
	db       Database
	log      *slog.Logger
	allowed  Allowed
	now      func() time.Time
	limit    time.Duration
	onEnd    func(tenantID, connectionID string)
	issuer   string
	resource string // the MCP address, the only one tokens are for
	config   *oauth2.Config
	provider oauth2.Provider
}

// New returns the server for the address people and clients reach it at.
//
// documents reads the descriptions of AI clients. The program passes nil. Tests pass one that
// reaches their own website.
func New(ctx context.Context, public *url.URL, db Database, log *slog.Logger, allowed Allowed, documents *retryablehttp.Client) (*Server, error) {
	if documents == nil {
		// It refuses every address that isn't public, after the name was looked up and for each
		// connection. It follows no redirect.
		documents = oauth2.NewSpecialUseAddressGuardedHTTPClient()
		if t, ok := documents.HTTPClient.Transport.(*http.Transport); ok && t.TLSClientConfig == nil {
			t.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		}
		documents.HTTPClient.Transport = newThroughProxy(documents.HTTPClient.Transport)
	}
	documents.Logger = nil // it would log addresses

	issuer := strings.TrimSuffix(public.String(), "/")
	s := &Server{db: db, log: log, allowed: allowed, now: time.Now, limit: checkLimit, issuer: issuer, resource: issuer + MCPPath}
	s.config = &oauth2.Config{
		Issuer:                issuer,
		AuthorizeCodeLifespan: codeLife,
		AccessTokenLifespan:   accessLife,
		RefreshTokenLifespan:  refreshLife,
		Clock:                 clock{s},   // the library and the storage must agree on the time
		RefreshTokenScopes:    []string{}, // every connection gets one, without asking for a scope
		ScopeStrategy:         oauth2.ExactScopeStrategy,

		TokenEndpointAuthMethods:      []string{"none"},
		RevocationEndpointAuthMethods: []string{"none"},

		// The library only sends an answer back to the client after a person has decided. A broken
		// request is shown to the person instead, see Read.
		AuthorizeErrorRedirectPolicy: afterThePersonDecided{},

		ClientIDMetadataDocumentReservedIdentifiers: []string{s.resource},
	}
	compose.ApplyOAuth21Profile(s.config)

	documentsOf, err := cimd.NewResolver(cimd.Config{
		Storage:                  memory.NewMemoryStore(), // only remembers public descriptions of clients
		HTTPClient:               documents,
		ValidatorConfig:          s.config,
		Validators:               []oauth2.ClientRegistrationValidator{localhostIsLocal{rfc7591.NewLocalMetadataDocumentValidator(s.config)}},
		Filter:                   grants{resource: s.resource},
		Scopes:                   []string{scope},
		TokenEndpointAuthMethods: []string{"none"},
		FetchTimeout:             5 * time.Second,
		MaxBodyBytes:             5 << 10,
	})
	if err != nil {
		return nil, err
	}
	s.config.ClientIDMetadataDocumentResolver = documentsOf

	s.provider = compose.Compose(s.config, storage{clock{s}.Now}, tokens{clock{s}.Now},
		compose.OAuth2AuthorizeExplicitFactory,
		compose.OAuth2RefreshTokenGrantFactory,
		compose.OAuth2TokenRevocationFactory,
		compose.OAuth2PKCEFactory,
	)
	if err := compose.ValidateOAuth21Profile(ctx, s.config); err != nil {
		return nil, fmt.Errorf("oauth: %w", err)
	}
	return s, nil
}

type afterThePersonDecided struct{}

func (afterThePersonDecided) TrustAuthorizeErrorRedirectURI(context.Context, oauth2.AuthorizeRequester, error) bool {
	return true
}

// grants gives a client what this server decides, whatever its document says.
type grants struct{ resource string }

func (g grants) FilterClientRegistrationMetadata(_ context.Context, _ oauth2.Client, m *oauth2.ClientRegistrationMetadata) error {
	m.Scope = scope
	m.Resource = []string{g.resource}
	// A program on the person's own computer returns to http on that computer. Its document may
	// leave out that it is such a program; the example in the MCP specification does.
	if m.ApplicationType == "" && slices.ContainsFunc(m.RedirectURIs, isLocalHTTP) {
		m.ApplicationType = "native"
	}
	return nil
}

func isLocalHTTP(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "http" && oauth2.IsLocalhost(u)
}

// localhostIsLocal lets a client return to http://localhost, like http://127.0.0.1. The library
// accepts only the numbers in a document, but Claude Code and the MCP specification use the name.
type localhostIsLocal struct {
	oauth2.ClientRegistrationValidator
}

func (v localhostIsLocal) ValidateClientRegistrationMetadata(ctx context.Context, c oauth2.Client, m *oauth2.ClientRegistrationMetadata) error {
	numbers := *m
	numbers.RedirectURIs = slices.Clone(m.RedirectURIs)
	for i, raw := range numbers.RedirectURIs {
		if u, err := url.Parse(raw); err == nil && u.Scheme == "http" && u.Hostname() == "localhost" {
			u.Host = strings.Replace(u.Host, "localhost", "127.0.0.1", 1)
			numbers.RedirectURIs[i] = u.String()
		}
	}
	return v.ClientRegistrationValidator.ValidateClientRegistrationMetadata(ctx, c, &numbers)
}

// errorName is what may be logged of an error of the library. The rest can hold parts of a request.
func errorName(err error) string {
	if e, ok := oauth2.AsRFC6749Error(err); ok {
		return e.ErrorField
	}
	return "server_error"
}

// clock is the time of a server.
type clock struct{ s *Server }

func (c clock) Now() time.Time { return c.s.now() }

func (c clock) NowUTC() time.Time { return c.s.now().UTC() }

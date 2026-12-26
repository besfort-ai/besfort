package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"authelia.com/provider/oauth2"
	"github.com/jackc/pgx/v5"

	"github.com/besfort-ai/besfort/internal/store"
)

// ServerMetadata tells clients where to go (RFC 8414).
func (s *Server) ServerMetadata(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, map[string]any{
		"issuer":                                         s.issuer,
		"authorization_endpoint":                         s.issuer + AuthorizePath,
		"token_endpoint":                                 s.issuer + TokenPath,
		"revocation_endpoint":                            s.issuer + RevokePath,
		"response_types_supported":                       []string{"code"},
		"response_modes_supported":                       []string{"query"},
		"grant_types_supported":                          []string{"authorization_code", "refresh_token"},
		"code_challenge_methods_supported":               []string{"S256"},
		"token_endpoint_auth_methods_supported":          []string{"none"},
		"revocation_endpoint_auth_methods_supported":     []string{"none"},
		"scopes_supported":                               []string{scope},
		"client_id_metadata_document_supported":          true,
		"authorization_response_iss_parameter_supported": true,
	})
}

// ResourceMetadata tells clients who gives out tokens for the MCP address (RFC 9728).
func (s *Server) ResourceMetadata(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, map[string]any{
		"resource":                 s.resource,
		"resource_name":            "Besfort",
		"authorization_servers":    []string{s.issuer},
		"scopes_supported":         []string{scope},
		"bearer_methods_supported": []string{"header"},
	})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=300")
	_ = json.NewEncoder(w).Encode(v)
}

// databaseError tells a client to try again. It must not think that its access has ended.
type databaseError struct{ cause error }

func (e databaseError) Error() string {
	return "oauth: the database did not answer: " + e.cause.Error()
}
func (e databaseError) Unwrap() []error { return []error{oauth2.ErrTemporarilyUnavailable, e.cause} }

// Token exchanges a code or a refresh token for new tokens.
func (s *Server) Token(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var kind, token string
	switch form, err := readForm(w, r); {
	case err != nil:
		s.provider.WriteAccessError(ctx, w, nil, oauth2.ErrInvalidRequest)
		return
	case form.Get("grant_type") == "authorization_code":
		kind, token = kindCode, form.Get("code")
	case form.Get("grant_type") == "refresh_token":
		kind, token = kindRefresh, form.Get("refresh_token")
	default:
		s.provider.WriteAccessError(ctx, w, nil, oauth2.ErrUnsupportedGrantType)
		return
	}
	var request oauth2.AccessRequester
	var answer oauth2.AccessResponder
	err := s.withToken(ctx, r, kind, token, false, func(ctx context.Context) (err error) {
		if request, err = s.provider.NewAccessRequest(ctx, r, &oauth2.DefaultSession{}); err == nil {
			answer, err = s.provider.NewAccessResponse(ctx, request)
		}
		return err
	})
	if err != nil {
		s.logRefusal(ctx, "token refused", err)
		s.provider.WriteAccessError(ctx, w, request, err)
		return
	}
	s.provider.WriteAccessResponse(ctx, w, request, answer)
}

// Revoke ends the connection a token belongs to, when the client signs out (RFC 7009).
func (s *Server) Revoke(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	form, err := readForm(w, r)
	if err != nil {
		s.provider.WriteRevocationResponse(ctx, w, oauth2.ErrInvalidRequest)
		return
	}
	kind, token := kindRefresh, form.Get("token")
	if tenantOf(kindAccess, token) != "" {
		kind = kindAccess
	}
	err = s.withToken(ctx, r, kind, token, true, func(ctx context.Context) error {
		return s.provider.NewRevocationRequest(ctx, r)
	})
	if err != nil {
		s.logRefusal(ctx, "revocation refused", err)
	}
	s.provider.WriteRevocationResponse(ctx, w, err)
}

func readForm(w http.ResponseWriter, r *http.Request) (url.Values, error) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	err := r.ParseForm()
	return r.PostForm, err
}

func (s *Server) logRefusal(ctx context.Context, what string, err error) {
	if errors.As(err, new(databaseError)) {
		s.log.ErrorContext(ctx, what, "err", err)
		return
	}
	s.log.WarnContext(ctx, what, "reason", errorName(err))
}

// withToken runs fn in a transaction of the organization a token belongs to, with the client the
// token was given to. For a token nobody knows it does nothing, so a stranger can't make this
// server read a website.
//
// Signing out always works: also while the client's website is away, and for an organization that
// may no longer sign in. A token nobody knows is as good as signed out.
//
// The transaction is kept when fn returns an error: the library may just have ended a connection
// because a token was used twice. What must not be kept it has taken back itself.
func (s *Server) withToken(ctx context.Context, r *http.Request, kind, token string, signOut bool, fn func(context.Context) error) error {
	unknown := error(oauth2.ErrInvalidGrant)
	if signOut {
		unknown = nil
	}
	tenantID := tenantOf(kind, token)
	if tenantID == "" {
		return unknown
	}
	var connectionID, clientID, idp, idpTenant string
	err := s.db.InTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT c.id, c.client_id, o.idp, o.idp_tenant_id
			  FROM ai_tokens t JOIN ai_connections c ON c.id = t.connection_id JOIN tenants o ON o.id = c.tenant_id
			  JOIN users u ON u.id = c.user_id AND u.removed_at IS NULL
			 WHERE t.token_hash = $1 AND t.kind = $2`, []byte(signature(kind, token)), kind).Scan(&connectionID, &clientID, &idp, &idpTenant)
	})
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return unknown
	case err != nil:
		return databaseError{err}
	case !signOut && !s.allowed(idp, idpTenant):
		return unknown
	case r.PostForm.Get("client_id") != clientID:
		return oauth2.ErrInvalidClient
	}
	var client oauth2.Client = &oauth2.DefaultClient{ID: clientID, Public: true}
	if !signOut {
		if client, err = oauth2.GetClient(ctx, s.config, storage{}, clientID); err != nil {
			return err
		}
	}
	var result error
	err = s.db.InTenant(ctx, tenantID, func(tx pgx.Tx) error {
		// First the connection, then its tokens, in the same order as when a person removes it.
		// Otherwise the two could wait for each other. If it is gone by now, fn finds no token.
		if _, err := tx.Exec(ctx, `SELECT 1 FROM ai_connections WHERE id = $1 FOR UPDATE`, connectionID); err != nil {
			return err
		}
		result = fn(withCall(ctx, call{tx: tx, tenantID: tenantID, client: client}))
		return nil
	})
	if err != nil {
		return databaseError{err}
	}
	// What was done stands, so the client gets its answer even when this look fails. A client that
	// hangs up now does not keep its calls.
	look, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.limit)
	defer cancel()
	if _, there, err := s.Connected(look, tenantID, connectionID); err != nil {
		s.log.ErrorContext(ctx, "looking for a connection failed", "err", err)
	} else if !there && s.onEnd != nil {
		s.onEnd(tenantID, connectionID)
	}
	return result
}

// Access is what one connection may do. Devices are the only ones it may read, or nil for every device.
type Access struct {
	Limits
	Devices []string
}

// Connection is a client that a person has let in.
type Connection struct {
	ID         string
	Name       string // the person chose it
	ClientName string // as the client calls itself
	User       store.User
}

// ErrNoAccess means that a token gives no access: it is unknown, expired, for another server, its
// connection was removed, or its organization may no longer sign in.
var ErrNoAccess = errors.New("oauth: no access")

// Check returns the connection an access token belongs to. It asks the database every time, so a
// removed connection is out at once.
func (s *Server) Check(ctx context.Context, token string) (Connection, error) {
	tenantID := tenantOf(kindAccess, token)
	if tenantID == "" {
		return Connection{}, ErrNoAccess
	}
	ctx, cancel := context.WithTimeout(ctx, s.limit)
	defer cancel()
	var c Connection
	var idp, idpTenant string
	u := &c.User
	now := s.now()
	err := s.db.InTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var lastUsed *time.Time
		err := tx.QueryRow(ctx, `
			SELECT c.id, c.name, c.client_name, c.last_used_at, u.id, u.tenant_id, o.name, u.email, u.display_name, u.role, o.idp, o.idp_tenant_id
			  FROM ai_tokens t
			  JOIN ai_connections c ON c.id = t.connection_id
			  JOIN users u ON u.id = c.user_id AND u.removed_at IS NULL
			  JOIN tenants o ON o.id = c.tenant_id
			 WHERE t.token_hash = $1 AND t.kind = 'access' AND t.expires_at > $2 AND c.resource = $3`,
			[]byte(signature(kindAccess, token)), now, s.resource).
			Scan(&c.ID, &c.Name, &c.ClientName, &lastUsed, &u.ID, &u.TenantID, &u.TenantName, &u.Email, &u.DisplayName, &u.Role, &idp, &idpTenant)
		if err != nil || lastUsed != nil && now.Sub(*lastUsed) < time.Minute {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE ai_connections SET last_used_at = $2 WHERE id = $1`, c.ID, now)
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !s.allowed(idp, idpTenant) {
		return Connection{}, ErrNoAccess
	}
	return c, err
}

// Connected reports whether a connection is still there, and its limits right now.
func (s *Server) Connected(ctx context.Context, tenantID, id string) (a Access, there bool, err error) {
	err = s.db.InTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT coalesce(calls_per_minute, 0), coalesce(calls_at_once, 0), devices FROM ai_connections WHERE id = $1`, id).
			Scan(&a.PerMinute, &a.AtOnce, &a.Devices)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return Access{}, false, nil
	}
	return a, err == nil, err
}

// OnEnd sets what is told when a connection has ended: a person removed it, the client signed out,
// or a code or token was used twice.
func (s *Server) OnEnd(told func(tenantID, connectionID string)) { s.onEnd = told }

type connectionKey struct{}

// ConnectionFrom returns the connection that Protect has let through.
func ConnectionFrom(ctx context.Context) (Connection, bool) {
	c, ok := ctx.Value(connectionKey{}).(Connection)
	return c, ok
}

// Protect lets only requests with a valid access token through to next. The others learn where a
// client signs in.
func (s *Server) Protect(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		challenge := `Bearer resource_metadata="` + s.issuer + ResourceMetadataPath + `", scope="` + scope + `"`
		scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
		if token == "" || !strings.EqualFold(scheme, "Bearer") {
			w.Header().Set("WWW-Authenticate", challenge)
			http.Error(w, "Sign in first.", http.StatusUnauthorized)
			return
		}
		c, err := s.Check(r.Context(), token)
		switch {
		case errors.Is(err, ErrNoAccess):
			w.Header().Set("WWW-Authenticate", challenge+`, error="invalid_token"`)
			http.Error(w, "This access has ended. Sign in again. If that does not work, open Besfort in the browser: the page \"AI clients\" shows the right address.", http.StatusUnauthorized)
		case err != nil:
			s.log.ErrorContext(r.Context(), "access token check failed", "err", err)
			http.Error(w, "Besfort cannot check your access at the moment. Try again in a minute. If it stays like this, tell whoever runs this server.", http.StatusServiceUnavailable)
		default:
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), connectionKey{}, c)))
		}
	})
}

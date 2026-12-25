package oauth

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/handler/cimd"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/besfort-ai/besfort/internal/store"
)

// NameLimit is the most characters the name of a connection has.
const NameLimit = 60

// Request is a client that asks to be let in. It was checked, so the answer may go to its
// return address once the person has decided.
type Request struct {
	ClientName string   // as the client calls itself
	ClientHost string   // the website that describes the client
	ReturnTo   *url.URL // where the answer goes
	OnlyLocal  bool     // the client is a program on a computer, so any program there could claim to be it

	library oauth2.AuthorizeRequester
}

// Refused is a request that cannot be shown to a person as a choice.
type Refused struct {
	Reason string // for the person
	Name   string // for the log
}

func (r *Refused) Error() string { return "oauth: request refused: " + r.Name }

// Read checks what a client asks for. Call it only for a person who is signed in, because it
// reads the client's description from the client's website.
func (s *Server) Read(ctx context.Context, query string) (*Request, error) {
	q, err := url.ParseQuery(query)
	if err != nil {
		return nil, &Refused{"The link of the AI client is broken. Start the connection in your AI client again.", "invalid_request"}
	}
	if !slices.Equal(q["resource"], []string{s.resource}) {
		return nil, &Refused{"The AI client did not ask for this address: " + s.resource + ". Check the address of Besfort in the AI client, then connect it again.", "invalid_target"}
	}
	if q.Has("response_mode") && !slices.Equal(q["response_mode"], []string{"query"}) {
		// Another answer would be a page with a script, which this site does not run.
		return nil, &Refused{"The AI client wants its answer in a way that Besfort does not offer. Update the AI client, or use another one.", "unsupported_response_mode"}
	}
	if q.Has("request") || q.Has("request_uri") {
		// What stands in there would go before everything that was checked here.
		return nil, &Refused{"The AI client signed its request, which Besfort does not offer. Update the AI client, or use another one.", "request_not_supported"}
	}
	q.Set("scope", scope) // there is only one, so what else a client asks for is left out
	hr, err := http.NewRequestWithContext(ctx, http.MethodGet, s.issuer+AuthorizePath+"?"+q.Encode(), nil)
	if err != nil {
		return nil, &Refused{"The link of the AI client is broken. Start the connection in your AI client again.", "invalid_request"}
	}
	r, err := s.provider.NewAuthorizeRequest(ctx, hr)
	if err != nil {
		reason := "The AI client sent a request that Besfort does not accept. Update the AI client, or use another one."
		switch {
		case errors.Is(err, oauth2.ErrTemporarilyUnavailable):
			reason = "Besfort cannot read the description of this AI client. Try again in a minute. If it happens again, tell whoever runs the server."
		case errors.Is(err, oauth2.ErrInvalidClient):
			reason = "Besfort cannot use the description of this AI client. Update the AI client, or use another one."
		}
		return nil, &Refused{reason, errorName(err)}
	}
	id, err := url.Parse(r.GetClient().GetID())
	if err != nil {
		return nil, err
	}
	// These two names are how a person tells a real client from a false one.
	if !readable(id.Hostname()) || !readable(r.GetRedirectURI().Hostname()) {
		return nil, &Refused{"The address of the AI client has characters that are easy to mix up with others, so Besfort does not let it in. Use another AI client.", "invalid_host"}
	}
	req := &Request{ClientHost: id.Host, ReturnTo: r.GetRedirectURI(), library: r}
	req.OnlyLocal = !oauth2.IsPublicClientIdentityAssured(ctx, r)
	if c, ok := r.GetClient().(*cimd.Client); ok {
		req.ClientName = plain(c.ClientName)
	}
	if req.ClientName == "" {
		req.ClientName = id.Host
	}
	return req, nil
}

// readable reports whether a host is written the way browsers show it: in small letters, digits,
// dots and dashes. A capital I looks like a small l. A name in another alphabet reaches its
// website this way too, as in xn--bcher-kva.example.
func readable(host string) bool {
	return strings.Trim(host, "abcdefghijklmnopqrstuvwxyz0123456789.-") == ""
}

// plain makes one short line of a text that a stranger wrote.
func plain(s string) string {
	s = strings.Join(strings.Fields(strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return ' '
		}
		if !unicode.IsPrint(r) || r == utf8.RuneError {
			return -1
		}
		return r
	}, s)), " ")
	if r := []rune(s); len(r) > NameLimit {
		s = strings.TrimSpace(string(r[:NameLimit]))
	}
	return s
}

// Allow makes a connection for the person and sends the client its code. devices are the only ones the
// client may read, or nil for every device. The connection starts with the limits that an admin set
// last for this person and client.
func (s *Server) Allow(ctx context.Context, w http.ResponseWriter, u store.User, req *Request, name string, devices []string) error {
	if !fits(devices) {
		return ErrDevices
	}
	r := req.library
	if name = plain(name); name == "" {
		name = req.ClientName
	}
	r.SetID(uuid.NewString())
	r.GrantScope(scope)
	r.GrantResource(s.resource)
	var answer oauth2.AuthorizeResponder
	err := s.db.InTenant(ctx, u.TenantID, func(tx pgx.Tx) error {
		if err := s.cleanUp(ctx, tx); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `
			INSERT INTO ai_connections (id, tenant_id, user_id, name, client_id, client_name, resource, created_at, devices, calls_per_minute, calls_at_once)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9,
			        (SELECT calls_per_minute FROM ai_client_limits WHERE user_id = $3 AND client_id = $5),
			        (SELECT calls_at_once FROM ai_client_limits WHERE user_id = $3 AND client_id = $5))`,
			r.GetID(), u.TenantID, u.ID, name, r.GetClient().GetID(), req.ClientName, s.resource, s.now(), devices)
		if err != nil {
			return err
		}
		if err := rememberDevices(ctx, tx, r.GetID()); err != nil {
			return err
		}
		ctx := withCall(ctx, call{tx: tx, tenantID: u.TenantID, client: r.GetClient()})
		answer, err = s.provider.NewAuthorizeResponse(ctx, r, &oauth2.DefaultSession{Subject: u.ID})
		if e, ok := oauth2.AsRFC6749Error(err); ok && e.CodeField < http.StatusInternalServerError {
			// Most likely somebody went back and answered a second time.
			return &Refused{"This request was already answered. Start the connection in your AI client again.", errorName(err)}
		}
		return err
	})
	if err != nil {
		return err
	}
	s.provider.WriteAuthorizeResponse(ctx, w, r, answer)
	return nil
}

// cleanUp removes what has expired, and connections that have no token left.
func (s *Server) cleanUp(ctx context.Context, tx pgx.Tx) error {
	for _, table := range []string{"ai_tokens", "ai_challenges"} {
		if _, err := tx.Exec(ctx, `DELETE FROM `+table+` WHERE expires_at <= $1`, s.now()); err != nil {
			return err
		}
	}
	_, err := tx.Exec(ctx, `DELETE FROM ai_connections c WHERE NOT EXISTS (SELECT 1 FROM ai_tokens t WHERE t.connection_id = c.id)`)
	return err
}

// Refuse tells the client that the person said no.
func (s *Server) Refuse(ctx context.Context, w http.ResponseWriter, req *Request) {
	s.provider.WriteAuthorizeError(ctx, w, req.library, oauth2.ErrAccessDenied)
}

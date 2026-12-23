package oauth

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"authelia.com/provider/oauth2"
	hoauth2 "authelia.com/provider/oauth2/handler/oauth2"
	"authelia.com/provider/oauth2/handler/pkce"
	transactions "authelia.com/provider/oauth2/storage"
	"github.com/jackc/pgx/v5"
)

// call is one request to this server: the transaction it runs in, the organization that
// transaction can see, and the client that asks. The library hands the context to every
// method of storage, so nothing here can reach another organization.
type call struct {
	tx       pgx.Tx
	tenantID string
	client   oauth2.Client
}

type callKey struct{}

func withCall(ctx context.Context, c call) context.Context {
	return context.WithValue(ctx, callKey{}, &c)
}

func callFrom(ctx context.Context) *call {
	c, _ := ctx.Value(callKey{}).(*call)
	return c
}

var (
	_ oauth2.Storage                 = storage{}
	_ hoauth2.CoreStorage            = storage{}
	_ hoauth2.TokenRevocationStorage = storage{}
	_ pkce.Storage                   = storage{}
	_ transactions.Transactional     = storage{}
)

// storage keeps connections and tokens for the OAuth library.
type storage struct{ now func() time.Time }

// GetClient knows only the client of this call. It was looked up before the transaction began,
// so that a slow website of a client never keeps a database connection busy.
func (storage) GetClient(ctx context.Context, id string) (oauth2.Client, error) {
	if c := callFrom(ctx); c != nil && c.client != nil && c.client.GetID() == id {
		return c.client, nil
	}
	return nil, oauth2.ErrNotFound
}

// The library also asks for clients that sign in with a key, and for clients that register. This
// server has neither.

var errNotHere = errors.New("oauth: clients have no keys here and cannot register")

func (storage) ClientAssertionJWTValid(context.Context, string, string) error { return errNotHere }

func (storage) SetClientAssertionJWT(context.Context, string, string, time.Time) error {
	return errNotHere
}

func (storage) CreateClient(context.Context, oauth2.Client) error { return errNotHere }

func (storage) UpdateClient(context.Context, string, oauth2.Client) error { return errNotHere }

func (storage) DeleteClient(context.Context, string) error { return errNotHere }

// BeginTX starts a part of the call that can be taken back alone. The library takes back a half
// done exchange of a used token, and then still ends the connection.
func (storage) BeginTX(ctx context.Context) (context.Context, error) {
	c := *callFrom(ctx)
	part, err := c.tx.Begin(ctx)
	if err != nil {
		return nil, err
	}
	c.tx = part
	return withCall(ctx, c), nil
}

func (storage) Commit(ctx context.Context) error { return callFrom(ctx).tx.Commit(ctx) }

func (storage) Rollback(ctx context.Context) error { return callFrom(ctx).tx.Rollback(ctx) }

func (storage) save(ctx context.Context, kind, sig string, r oauth2.Requester, expires time.Time) error {
	var request *oauth2.Request
	switch r := r.(type) {
	case *oauth2.Request:
		request = r
	case *oauth2.AccessRequest:
		request = &r.Request
	default:
		return fmt.Errorf("oauth: cannot store a %T", r)
	}
	b, err := json.Marshal(request)
	if err != nil {
		return err
	}
	c := callFrom(ctx)
	_, err = c.tx.Exec(ctx, `
		INSERT INTO ai_tokens (token_hash, tenant_id, connection_id, kind, request, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6)`, []byte(sig), c.tenantID, r.GetID(), kind, b, expires)
	return err
}

func (storage) load(ctx context.Context, kind, sig string, session oauth2.Session) (r oauth2.Requester, used bool, err error) {
	c := callFrom(ctx)
	var b []byte
	var clientID string
	err = c.tx.QueryRow(ctx, `
		SELECT t.request, t.used, c.client_id
		  FROM ai_tokens t JOIN ai_connections c ON c.id = t.connection_id
		 WHERE t.token_hash = $1 AND t.kind = $2`, []byte(sig), kind).Scan(&b, &used, &clientID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, false, oauth2.ErrNotFound
	}
	if err != nil {
		return nil, false, err
	}
	if session == nil {
		session = &oauth2.DefaultSession{}
	}
	request := &oauth2.Request{Session: session}
	if err := json.Unmarshal(b, request); err != nil {
		return nil, false, err
	}
	// A token of another client keeps that client's id, and the library refuses it.
	request.Client = &oauth2.DefaultClient{ID: clientID, Public: true}
	if c.client != nil && c.client.GetID() == clientID {
		request.Client = c.client
	}
	return request, used, nil
}

// use marks a code or refresh token as used. It is false if that happened before. Two requests at
// the same time already wait for each other at the connection, see withToken. NOT used makes sure
// of it here too.
func (storage) use(ctx context.Context, kind, sig string) (bool, error) {
	tag, err := callFrom(ctx).tx.Exec(ctx,
		`UPDATE ai_tokens SET used = true WHERE token_hash = $1 AND kind = $2 AND NOT used`, []byte(sig), kind)
	return tag.RowsAffected() == 1, err
}

func (s storage) CreateAuthorizeCodeSession(ctx context.Context, sig string, r oauth2.Requester) error {
	return s.save(ctx, kindCode, sig, r, r.GetSession().GetExpiresAt(oauth2.AuthorizeCode))
}

func (s storage) GetAuthorizeCodeSession(ctx context.Context, sig string, session oauth2.Session) (oauth2.Requester, error) {
	r, used, err := s.load(ctx, kindCode, sig, session)
	if err == nil && used {
		return r, oauth2.ErrInvalidatedAuthorizeCode
	}
	return r, err
}

func (s storage) InvalidateAuthorizeCodeSession(ctx context.Context, sig string) error {
	first, err := s.use(ctx, kindCode, sig)
	if err != nil {
		return err
	}
	if !first {
		return oauth2.ErrInvalidatedAuthorizeCode
	}
	_, err = callFrom(ctx).tx.Exec(ctx, `
		UPDATE ai_connections SET connected_at = $2
		 WHERE id = (SELECT connection_id FROM ai_tokens WHERE token_hash = $1)`, []byte(sig), s.now())
	return err
}

func (s storage) CreateAccessTokenSession(ctx context.Context, sig string, r oauth2.Requester) error {
	return s.save(ctx, kindAccess, sig, r, r.GetSession().GetExpiresAt(oauth2.AccessToken))
}

func (s storage) GetAccessTokenSession(ctx context.Context, sig string, session oauth2.Session) (oauth2.Requester, error) {
	r, _, err := s.load(ctx, kindAccess, sig, session)
	return r, err
}

func (storage) DeleteAccessTokenSession(ctx context.Context, sig string) error {
	_, err := callFrom(ctx).tx.Exec(ctx, `DELETE FROM ai_tokens WHERE token_hash = $1 AND kind = 'access'`, []byte(sig))
	return err
}

func (s storage) CreateRefreshTokenSession(ctx context.Context, sig, _ string, r oauth2.Requester) error {
	return s.save(ctx, kindRefresh, sig, r, r.GetSession().GetExpiresAt(oauth2.RefreshToken))
}

func (s storage) GetRefreshTokenSession(ctx context.Context, sig string, session oauth2.Session) (oauth2.Requester, error) {
	r, used, err := s.load(ctx, kindRefresh, sig, session)
	if err == nil && used {
		return r, oauth2.ErrInactiveToken
	}
	return r, err
}

func (storage) DeleteRefreshTokenSession(ctx context.Context, sig string) error {
	_, err := callFrom(ctx).tx.Exec(ctx, `DELETE FROM ai_tokens WHERE token_hash = $1 AND kind = 'refresh'`, []byte(sig))
	return err
}

// UpdateRefreshTokenSession is for servers that let a refresh token be used more than once.
func (storage) UpdateRefreshTokenSession(context.Context, string, oauth2.Requester) error {
	return errors.New("oauth: a refresh token changes at every use")
}

func (s storage) RotateRefreshToken(ctx context.Context, connectionID, sig string) error {
	first, err := s.use(ctx, kindRefresh, sig)
	if err != nil {
		return err
	}
	if !first {
		if _, _, err := s.load(ctx, kindRefresh, sig, nil); err != nil {
			return err
		}
		return oauth2.ErrInactiveToken
	}
	return s.RevokeAccessToken(ctx, connectionID)
}

// RevokeRefreshToken ends the connection. Without a refresh token nothing of it is left.
func (storage) RevokeRefreshToken(ctx context.Context, connectionID string) error {
	_, err := callFrom(ctx).tx.Exec(ctx, `DELETE FROM ai_connections WHERE id = $1`, connectionID)
	return err
}

func (storage) RevokeAccessToken(ctx context.Context, connectionID string) error {
	_, err := callFrom(ctx).tx.Exec(ctx, `DELETE FROM ai_tokens WHERE connection_id = $1 AND kind = 'access'`, connectionID)
	return err
}

// The PKCE challenge is part of the request stored with the code, so it needs no place of its own.

func (storage) CreatePKCERequestSession(context.Context, string, oauth2.Requester) error { return nil }

func (storage) DeletePKCERequestSession(context.Context, string) error { return nil }

func (s storage) GetPKCERequestSession(ctx context.Context, sig string, session oauth2.Session) (oauth2.Requester, error) {
	r, _, err := s.load(ctx, kindCode, sig, session)
	return r, err
}

func (s storage) SetPKCEChallengeUsed(ctx context.Context, clientID, challenge string, expires time.Time) error {
	c := callFrom(ctx)
	sum := sha256.Sum256([]byte(clientID + " " + challenge))
	tag, err := c.tx.Exec(ctx, `
		INSERT INTO ai_challenges AS old (tenant_id, challenge_hash, expires_at) VALUES ($1, $2, $3)
		ON CONFLICT (tenant_id, challenge_hash) DO UPDATE SET expires_at = EXCLUDED.expires_at
		 WHERE old.expires_at <= $4`, c.tenantID, sum[:], expires, s.now())
	if err == nil && tag.RowsAffected() == 0 {
		return oauth2.ErrPKCEChallengeReused
	}
	return err
}

package oauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"strings"
	"time"

	"authelia.com/provider/oauth2"
	"github.com/google/uuid"
)

// What a token is for. The first part of a token says it, so that a person or a scanner for
// leaked secrets recognizes one. The database checks it again.
const (
	kindCode    = "code"
	kindAccess  = "access"
	kindRefresh = "refresh"
)

// A token is besfort_<kind>_<organization id>_<260 random bits>. The organization in it only
// says where to look: the hash covers the whole token, so a changed one is found nowhere.
func newToken(kind, tenantID string) string {
	return "besfort_" + kind + "_" + tenantID + "_" + rand.Text() + rand.Text()
}

// tenantOf returns the organization a token names, or "" if it is no token of this kind.
func tenantOf(kind, token string) string {
	rest, ok := strings.CutPrefix(token, "besfort_"+kind+"_")
	if !ok || len(rest) != 36+1+52 || rest[36] != '_' {
		return ""
	}
	id, err := uuid.Parse(rest[:36])
	if err != nil || id.String() != rest[:36] {
		return ""
	}
	return rest[:36]
}

// signature is what the store knows of a token: its hash.
func signature(kind, token string) string {
	if tenantOf(kind, token) == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(token))
	return string(sum[:])
}

// tokens makes and checks codes, access tokens and refresh tokens for the OAuth library.
// Finding the hash of a token in the database is what proves it, so only its time is left to
// check here.
type tokens struct{ now func() time.Time }

func (t tokens) check(kind, token string, r oauth2.Requester, typ oauth2.TokenType) error {
	if tenantOf(kind, token) == "" {
		return oauth2.ErrInvalidTokenFormat
	}
	if s := r.GetSession(); s != nil && !s.GetExpiresAt(typ).After(t.now()) {
		return oauth2.ErrTokenExpired
	}
	return nil
}

func generate(ctx context.Context, kind string) (token, sig string, err error) {
	c := callFrom(ctx)
	if c == nil {
		return "", "", errors.New("oauth: a token can only be made for an organization")
	}
	token = newToken(kind, c.tenantID)
	return token, signature(kind, token), nil
}

func (tokens) IsOpaqueAccessToken(_ context.Context, token string) bool {
	return tenantOf(kindAccess, token) != ""
}

func (tokens) AccessTokenSignature(_ context.Context, token string) string {
	return signature(kindAccess, token)
}

func (tokens) GenerateAccessToken(ctx context.Context, _ oauth2.Requester) (string, string, error) {
	return generate(ctx, kindAccess)
}

func (t tokens) ValidateAccessToken(_ context.Context, r oauth2.Requester, token string) error {
	return t.check(kindAccess, token, r, oauth2.AccessToken)
}

func (tokens) IsOpaqueRefreshToken(_ context.Context, token string) bool {
	return tenantOf(kindRefresh, token) != ""
}

func (tokens) RefreshTokenSignature(_ context.Context, token string) string {
	return signature(kindRefresh, token)
}

func (tokens) GenerateRefreshToken(ctx context.Context, _ oauth2.Requester) (string, string, error) {
	return generate(ctx, kindRefresh)
}

func (t tokens) ValidateRefreshToken(_ context.Context, r oauth2.Requester, token string) error {
	return t.check(kindRefresh, token, r, oauth2.RefreshToken)
}

func (tokens) IsOpaqueAuthorizeCode(_ context.Context, token string) bool {
	return tenantOf(kindCode, token) != ""
}

func (tokens) AuthorizeCodeSignature(_ context.Context, token string) string {
	return signature(kindCode, token)
}

func (tokens) GenerateAuthorizeCode(ctx context.Context, _ oauth2.Requester) (string, string, error) {
	return generate(ctx, kindCode)
}

func (t tokens) ValidateAuthorizeCode(_ context.Context, r oauth2.Requester, token string) error {
	return t.check(kindCode, token, r, oauth2.AuthorizeCode)
}

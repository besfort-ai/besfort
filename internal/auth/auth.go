// Package auth signs people in to the portal through their own identity provider.
// Besfort keeps no passwords. MFA comes from the organization's identity provider.
//
// This is the sign-in for people, not for AI clients.
package auth

import (
	"context"
	"errors"

	"github.com/besfort-ai/besfort/internal/store"
)

// Provider is one way to sign in.
type Provider interface {
	// ID is the path segment and the store's idp value, for example "microsoft".
	ID() string
	// Label is the button text.
	Label() string
	// AuthURL is where the browser goes to sign in. verifier is the PKCE verifier; the
	// provider sends only its S256 challenge.
	AuthURL(state, nonce, verifier string) string
	// Exchange turns the code from the callback into a checked identity.
	Exchange(ctx context.Context, code, verifier, nonce string) (store.Identity, error)
}

// Errors a provider returns for a sign-in that must be refused. The portal shows a plain
// message for these and logs the detail.
var (
	ErrTenantNotAllowed = errors.New("auth: this directory may not sign in here")
	ErrNoMFA            = errors.New("auth: the identity provider says no MFA was used")
	ErrMFAUnknown       = errors.New("auth: the identity token has no amr claim, so MFA is not proven (add the optional claim amr to the app registration's ID token)")
	ErrBadToken         = errors.New("auth: identity token failed checks")
)

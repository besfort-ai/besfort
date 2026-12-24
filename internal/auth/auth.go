// Package auth signs people in to the portal through their own identity provider.
// Besfort keeps no passwords. MFA comes from the organization's identity provider.
//
// This is the sign-in for people, not for AI clients.
package auth

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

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
	ErrPrivateAccount   = errors.New("auth: a private account, which belongs to no organization")
	ErrNoMFA            = errors.New("auth: the identity provider says no MFA was used")
	ErrMFAUnknown       = errors.New("auth: the identity token has no amr claim, so MFA is not proven (the setup guide says how to switch the claim on)")
	ErrBadToken         = errors.New("auth: identity token failed checks")
)

// exchange turns the code from the callback into the checked claims of an ID token.
func exchange(ctx context.Context, o oauth2.Config, v *oidc.IDTokenVerifier, code, verifier, nonce string, claims any, opts ...oauth2.AuthCodeOption) error {
	tok, err := o.Exchange(ctx, code, append(opts, oauth2.VerifierOption(verifier))...)
	if err != nil {
		return fmt.Errorf("auth: code exchange: %w", err)
	}
	raw, ok := tok.Extra("id_token").(string)
	if !ok || raw == "" {
		return fmt.Errorf("%w: no id_token", ErrBadToken)
	}
	idt, err := v.Verify(ctx, raw)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrBadToken, err)
	}
	if idt.Nonce != nonce {
		return fmt.Errorf("%w: nonce mismatch", ErrBadToken)
	}
	if err := idt.Claims(claims); err != nil {
		return fmt.Errorf("%w: %w", ErrBadToken, err)
	}
	return nil
}

// checkMFA refuses a sign-in unless the token's amr claim says that MFA was used.
func checkMFA(amr []string) error {
	if len(amr) == 0 {
		return ErrMFAUnknown
	}
	if !slices.Contains(amr, "mfa") {
		return fmt.Errorf("%w (methods: %s)", ErrNoMFA, strings.Join(amr, ", "))
	}
	return nil
}

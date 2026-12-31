// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package browser is a simulated browser with a passkey, for tests.
package browser

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"net/url"

	"github.com/besfort-ai/besfort/internal/change/passkey"
)

// Browser signs on a page. What is empty has the value of a normal one.
type Browser struct {
	Key    crypto.Signer
	Origin string
	Site   string // the host of Origin
	Type   string // webauthn.get
	Flags  byte   // a person was there and showed who they are
	More   string // more in the client data
}

func text(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// Public is the public half, as getPublicKey() gives it.
func (b *Browser) Public() string {
	der, err := x509.MarshalPKIXPublicKey(b.Key.Public())
	if err != nil {
		panic(err)
	}
	return text(der)
}

// ID is the one of the credential.
func (b *Browser) ID() string { s := sha256.Sum256([]byte(b.Public())); return text(s[:]) }

// Sign is what navigator.credentials.get gives back.
func (b *Browser) Sign(challenge []byte) passkey.Signed {
	kind, site, flags, more := b.Type, b.Site, b.Flags, b.More
	if kind == "" {
		kind = "webauthn.get"
	}
	if site == "" {
		u, err := url.Parse(b.Origin)
		if err != nil {
			panic(err)
		}
		site = u.Hostname()
	}
	if flags == 0 {
		flags = 0x05
	}
	if more == "" {
		more = `,"crossOrigin":false`
	}
	client := fmt.Appendf(nil, `{"type":%q,"challenge":%q,"origin":%q%s}`, kind, text(challenge), b.Origin, more)
	host, sum := sha256.Sum256([]byte(site)), sha256.Sum256(client)
	auth := append(append(host[:], flags), 0, 0, 0, 0)
	signed := append(append([]byte(nil), auth...), sum[:]...)
	how := crypto.SignerOpts(crypto.SHA256)
	if _, ok := b.Key.Public().(ed25519.PublicKey); ok {
		how = crypto.Hash(0)
	} else {
		s := sha256.Sum256(signed)
		signed = s[:]
	}
	signature, err := b.Key.Sign(rand.Reader, signed, how)
	if err != nil {
		panic(err)
	}
	return passkey.Signed{ID: b.ID(), ClientData: text(client), Authenticator: text(auth), Signature: text(signature)}
}

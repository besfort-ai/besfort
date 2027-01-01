// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package passkey checks that a person signed something with their passkey, as in Web Authentication, section 7.2.
package passkey

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// Key is the public half of a passkey.
type Key struct {
	ID     string // of the credential, in base64url
	Page   string // the only address where it counts. Empty is the address of the app
	public crypto.PublicKey
}

// Parse takes the public half as the browser gives it with getPublicKey(), in base64url.
func Parse(id, public string) (Key, error) {
	if b, err := decode(id); err != nil || len(b) < 16 || len(b) > 1023 {
		return Key{}, errors.New("this is no ID of a passkey")
	}
	der, err := decode(public)
	if err != nil {
		return Key{}, errors.New("this is no public key of a passkey")
	}
	key, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return Key{}, errors.New("this is no public key of a passkey")
	}
	switch k := key.(type) {
	case *ecdsa.PublicKey:
		if k.Curve == elliptic.P256() {
			return Key{ID: id, public: k}, nil
		}
	case *rsa.PublicKey:
		if k.N.BitLen() >= 2048 && k.N.BitLen() <= 4096 && k.E >= 65537 {
			return Key{ID: id, public: k}, nil
		}
	case ed25519.PublicKey:
		return Key{ID: id, public: k}, nil
	}
	return Key{}, errors.New("the relay doesn't know this kind of passkey")
}

// Same says whether this is the same public key, whatever its ID and its page are and however it was written.
func (k Key) Same(other Key) bool {
	public, ok := k.public.(interface{ Equal(crypto.PublicKey) bool })
	return ok && public.Equal(other.public)
}

// Signed is what the browser gives back, each part in base64url.
type Signed struct {
	ID            string `json:"id"`
	ClientData    string `json:"client_data"`
	Authenticator string `json:"authenticator_data"`
	Signature     string `json:"signature"`
}

// CheckOrigin says whether this can be the address of the app: https, a name, and nothing behind it.
func CheckOrigin(origin string) error {
	u, err := url.Parse(origin)
	if err != nil || u.Hostname() == "" || u.String() != "https://"+u.Host {
		return errors.New("the address of the app has to look like https://besfort.example.com")
	}
	return nil
}

// Page takes the address of a page where a person approves, by the rules of CheckOrigin. It gives it back as a browser writes
// it: in small letters, and without the port that https has anyway.
func Page(address string) (string, error) {
	page := strings.TrimSuffix(strings.ToLower(address), ":443")
	if CheckOrigin(address) != nil || CheckOrigin(page) != nil || strings.HasSuffix(page, ":") {
		return "", errors.New("the address of the page has to look like https://approve.example.com")
	}
	return page, nil
}

const (
	present  = 1 << 0
	verified = 1 << 2 // with a fingerprint, a face or a PIN
	attested = 1 << 6 // only when a passkey is made
)

// Verify says whether this key signed these bytes on a page with this address.
//
// It doesn't look at the counter: a passkey that a person has on several devices can send 0 each time. So whoever calls this
// has to take care that the same bytes are never asked for twice.
func (k Key) Verify(origin string, challenge []byte, s Signed) error {
	client, e1 := decode(s.ClientData)
	auth, e2 := decode(s.Authenticator)
	signature, e3 := decode(s.Signature)
	if e1 != nil || e2 != nil || e3 != nil {
		return errors.New("the answer of the browser can't be read")
	}
	if len(challenge) < 16 || k.public == nil || s.ID != k.ID {
		return errors.New("this is another passkey")
	}
	var c struct {
		Type        string  `json:"type"`
		Challenge   string  `json:"challenge"`
		Origin      string  `json:"origin"`
		CrossOrigin bool    `json:"crossOrigin"`
		TopOrigin   *string `json:"topOrigin"`
	}
	if err := json.Unmarshal(client, &c); err != nil {
		return errors.New("the answer of the browser can't be read")
	}
	got, err := decode(c.Challenge)
	u, e4 := url.Parse(origin)
	switch {
	case c.Type != "webauthn.get":
		return fmt.Errorf("this is no signature of a passkey, but %q", c.Type)
	case err != nil || !bytes.Equal(got, challenge):
		return errors.New("the passkey signed something else")
	case e4 != nil || c.Origin != origin:
		return errors.New("the passkey was used on a page with another address")
	case c.CrossOrigin || c.TopOrigin != nil:
		return errors.New("the passkey was used inside a page of somebody else")
	case len(auth) < 37:
		return errors.New("the answer of the browser can't be read")
	}
	site, flags := sha256.Sum256([]byte(u.Hostname())), auth[32]
	switch {
	case !bytes.Equal(auth[:32], site[:]):
		return errors.New("the passkey belongs to another address")
	case flags&present == 0 || flags&verified == 0:
		return errors.New("the passkey was used without a fingerprint, a face or a PIN")
	case flags&attested != 0:
		return errors.New("the answer of the browser can't be read")
	}
	sum := sha256.Sum256(client)
	signed := append(bytes.Clone(auth), sum[:]...)
	hash, ok := sha256.Sum256(signed), false
	switch p := k.public.(type) {
	case *ecdsa.PublicKey:
		ok = ecdsa.VerifyASN1(p, hash[:], signature)
	case *rsa.PublicKey:
		ok = rsa.VerifyPKCS1v15(p, crypto.SHA256, hash[:], signature) == nil
	case ed25519.PublicKey:
		ok = ed25519.Verify(p, signed, signature)
	}
	if !ok {
		return errors.New("the signature is wrong")
	}
	return nil
}

func decode(s string) ([]byte, error) {
	if len(s) > 1<<16 {
		return nil, errors.New("too long")
	}
	return base64.RawURLEncoding.Strict().DecodeString(s)
}

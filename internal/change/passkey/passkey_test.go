// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package passkey_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/internal/change/passkey"
	"github.com/besfort-ai/besfort/internal/change/passkey/browser"
)

const app = "https://besfort.example.com"

var challenge = []byte("0123456789abcdef0123456789abcdef")

func TestVerify(t *testing.T) {
	ec, e1 := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rs, e2 := rsa.GenerateKey(rand.Reader, 2048)
	_, ed, e3 := ed25519.GenerateKey(rand.Reader)
	if e1 != nil || e2 != nil || e3 != nil {
		t.Fatal(e1, e2, e3)
	}
	for name, private := range map[string]crypto.Signer{"P-256": ec, "RSA": rs, "Ed25519": ed} {
		b := &browser.Browser{Key: private, Origin: app}
		k, err := passkey.Parse(b.ID(), b.Public())
		if err != nil {
			t.Fatal(name, err)
		}
		if err := k.Verify(app, challenge, b.Sign(challenge)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if err := k.Verify("https://besfort.example.com:8443", challenge, (&browser.Browser{Key: private, Origin: "https://besfort.example.com:8443"}).Sign(challenge)); err != nil {
			t.Errorf("%s, with a port: %v", name, err)
		}
		other := *b
		if other.Key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
			t.Fatal(err)
		}
		forged := other.Sign(challenge)
		forged.ID = b.ID()
		if err := k.Verify(app, challenge, forged); err == nil || !strings.Contains(err.Error(), "signature is wrong") {
			t.Errorf("%s, signed by another key: %v", name, err)
		}
	}
	b := &browser.Browser{Key: ec, Origin: app}
	k, err := passkey.Parse(b.ID(), b.Public())
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		do   func(*browser.Browser)
		want string
	}{
		"another page":                {func(b *browser.Browser) { b.Origin = "https://besfort.example.org" }, "another address"},
		"a page below":                {func(b *browser.Browser) { b.Origin = "https://x.besfort.example.com" }, "another address"},
		"the parent domain":           {func(b *browser.Browser) { b.Origin = "https://example.com" }, "another address"},
		"http":                        {func(b *browser.Browser) { b.Origin = "http://besfort.example.com" }, "another address"},
		"another port":                {func(b *browser.Browser) { b.Origin = app + ":444" }, "another address"},
		"in a frame":                  {func(b *browser.Browser) { b.More = `,"crossOrigin":true` }, "somebody else"},
		"in a frame of the same":      {func(b *browser.Browser) { b.More = `,"crossOrigin":false,"topOrigin":"https://evil.example"` }, "somebody else"},
		"when it was made":            {func(b *browser.Browser) { b.Type = "webauthn.create" }, "no signature"},
		"another site":                {func(b *browser.Browser) { b.Site = "example.com" }, "belongs to another address"},
		"nobody there":                {func(b *browser.Browser) { b.Flags = 0x04 }, "without a fingerprint"},
		"no PIN":                      {func(b *browser.Browser) { b.Flags = 0x01 }, "without a fingerprint"},
		"with a new key in it":        {func(b *browser.Browser) { b.Flags = 0x45 }, "can't be read"},
		"synced":                      {func(b *browser.Browser) { b.Flags = 0x1d }, ""},
		"with what the relay ignores": {func(b *browser.Browser) { b.More = `,"crossOrigin":false,"other_keys_can_be_added_here":"x"` }, ""},
	} {
		with := *b
		c.do(&with)
		if err := k.Verify(app, challenge, with.Sign(challenge)); (err == nil) != (c.want == "") || err != nil && !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	good := b.Sign(challenge)
	if err := k.Verify(app, []byte("another challenge of the relay.."), good); err == nil || !strings.Contains(err.Error(), "signed something else") {
		t.Error(err)
	}
	if err := k.Verify(app, nil, b.Sign(nil)); err == nil {
		t.Error("nothing to sign is enough")
	}
	if err := (passkey.Key{}).Verify(app, challenge, passkey.Signed{}); err == nil {
		t.Error("a key that is none")
	}
	// Each bit of what was signed, and of the signature, counts. And so does each part.
	for name, part := range map[string]func(*passkey.Signed) *string{
		"client": func(s *passkey.Signed) *string { return &s.ClientData }, "authenticator": func(s *passkey.Signed) *string { return &s.Authenticator },
		"signature": func(s *passkey.Signed) *string { return &s.Signature }, "ID": func(s *passkey.Signed) *string { return &s.ID },
	} {
		s := good
		raw, err := base64.RawURLEncoding.DecodeString(*part(&s))
		if err != nil {
			t.Fatal(err)
		}
		for i := range len(raw) * 8 {
			raw[i/8] ^= 1 << (i % 8)
			*part(&s) = base64.RawURLEncoding.EncodeToString(raw)
			if k.Verify(app, challenge, s) == nil {
				t.Errorf("%s: bit %d doesn't count", name, i)
			}
			raw[i/8] ^= 1 << (i % 8)
		}
		for _, bad := range []string{"", "*", "AAAA", strings.Repeat("A", 1<<17)} {
			*part(&s) = bad
			if k.Verify(app, challenge, s) == nil {
				t.Errorf("%s: %.10q is fine", name, bad)
			}
		}
	}
}

func TestParse(t *testing.T) {
	id := strings.Repeat("A", 22)
	spki := func(k any, err error) string {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		der, err := x509.MarshalPKIXPublicKey(k.(crypto.Signer).Public())
		if err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(der)
	}
	p256 := func() string { k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader); return spki(k, err) }()
	p384 := func() string { k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader); return spki(k, err) }()
	big := func() string { k, err := rsa.GenerateKey(rand.Reader, 4104); return spki(k, err) }()
	for name, c := range map[string]struct {
		id, key string
		ok      bool
	}{"fine": {id, p256, true}, "a short ID": {"AAAA", p256, false}, "no ID": {"", p256, false}, "no key": {id, "", false}, "no base64": {id, "*", false}, "another curve": {id, p384, false}, "a very long key": {id, big, false}, "something behind it": {id, p256 + "AAAA", false}} {
		if _, err := passkey.Parse(c.id, c.key); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
	for origin, ok := range map[string]bool{app: true, app + ":8443": true, "http://besfort.example.com": false, app + "/": false, app + "/x": false, app + "?x": false, "https://me@besfort.example.com": false, "https://": false, "": false, "besfort.example.com": false, "https://:8443": false} {
		if err := passkey.CheckOrigin(origin); (err == nil) != ok {
			t.Errorf("%q: %v", origin, err)
		}
	}
}

// A key is the same one under another ID, on another page and in another form. Another key is not, also under the same ID.
func TestSame(t *testing.T) {
	var all []passkey.Key
	for range 2 {
		ec, e1 := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		rs, e2 := rsa.GenerateKey(rand.Reader, 2048)
		_, ed, e3 := ed25519.GenerateKey(rand.Reader)
		if e1 != nil || e2 != nil || e3 != nil {
			t.Fatal(e1, e2, e3)
		}
		for _, private := range []crypto.Signer{ec, rs, ed} {
			public := (&browser.Browser{Key: private}).Public()
			k, err := passkey.Parse(strings.Repeat("A", 22), public)
			if err != nil {
				t.Fatal(err)
			}
			for _, form := range []string{public, public[:9] + "\n" + public[9:], browser.Rewritten(public)} {
				other, err := passkey.Parse(strings.Repeat("B", 21)+"A", form)
				if err != nil {
					t.Fatalf("%T: %q: %v", private, form, err)
				}
				other.Page = "https://approve.example.com"
				if !k.Same(other) || !other.Same(k) {
					t.Errorf("%T: %q is another key", private, form)
				}
			}
			for _, other := range all {
				if k.Same(other) || other.Same(k) {
					t.Errorf("%T: another key is the same", private)
				}
			}
			all = append(all, k)
		}
	}
	if none := (passkey.Key{}); none.Same(none) || none.Same(all[0]) || all[0].Same(none) {
		t.Error("no key is the same as another one")
	}
}

// An address is taken as a browser writes it: in small letters, and without the port that https has anyway.
func TestPage(t *testing.T) {
	const page = "https://approve.example.com"
	for address, want := range map[string]string{
		page: page, "https://Approve.Example.COM": page, page + ":443": page, page + ":8443": page + ":8443", "https://approve.example.com:4430": page + ":4430",
		"http://approve.example.com": "", page + "/": "", page + "/changes": "", page + "?x": "", "https://me@approve.example.com": "", "https://": "", "": "", "approve.example.com": "", "https://:443": "",
		page + ":": "", page + ":443:": "", page + "::443": "",
	} {
		if got, err := passkey.Page(address); got != want || (err == nil) != (want != "") || err != nil && !strings.Contains(err.Error(), "the address of the page has to look like https") {
			t.Errorf("%q: %q %v", address, got, err)
		}
	}
}

// What a real browser gave back, with virtual passkeys and a page on this computer. Phones and Macs make P-256, Windows can
// make RSA. A passkey that a person has on several devices says so. One that asks for no finger, face or PIN isn't enough.
func TestRealBrowser(t *testing.T) {
	for path, want := range map[string]int{"testdata/chromium.json": 3, "testdata/kinds.json": 12} {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var file struct {
			Origin   string `json:"origin"`
			Passkeys map[string]struct {
				PublicKey string         `json:"public_key"`
				Challenge string         `json:"challenge"`
				Signed    passkey.Signed `json:"signed"`
			} `json:"passkeys"`
		}
		if err := json.Unmarshal(b, &file); err != nil || len(file.Passkeys) != want {
			t.Fatal(path, len(file.Passkeys), err)
		}
		for name, p := range file.Passkeys {
			k, err := passkey.Parse(p.Signed.ID, p.PublicKey)
			if err != nil {
				t.Fatal(name, err)
			}
			asked, err := base64.RawURLEncoding.DecodeString(p.Challenge)
			if err != nil {
				t.Fatal(name, err)
			}
			err = k.Verify(file.Origin, asked, p.Signed)
			if strings.HasSuffix(name, ", without a PIN") {
				if err == nil || !strings.Contains(err.Error(), "without a fingerprint, a face or a PIN") {
					t.Errorf("%s: %v", name, err)
				}
			} else if err != nil {
				t.Errorf("%s: %v", name, err)
			}
			auth, err := base64.RawURLEncoding.DecodeString(p.Signed.Authenticator)
			if err != nil {
				t.Fatal(name, err)
			}
			if synced := auth[32]&0x18 == 0x18; synced != strings.Contains(name, "synced") {
				t.Errorf("%s: the test data says synced: %v", name, synced)
			}
		}
	}
}

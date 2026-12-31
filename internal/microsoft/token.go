// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package microsoft

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/besfort-ai/besfort/internal/devicejson"
)

// signedFor is how long somebody can sign in with a signed text.
const signedFor = 5 * time.Minute

// assertion is the text that proves to Microsoft that the relay has the key. Each one is good for one sign-in. There is
// none with a certificate that Microsoft can't take.
func (c *Client[R]) assertion(now time.Time) (string, error) {
	const minutes = "2006-01-02 15:04 UTC"
	from, to, clock := c.certificate.NotBefore, c.certificate.NotAfter, "the clock of the relay's computer shows "+now.UTC().Format(minutes)
	if now.Before(from) {
		return "", fmt.Errorf("the certificate of the relay is not valid before %s, and %s. If the clock is wrong, set it", from.UTC().Format(minutes), clock)
	}
	if now.After(to) {
		return "", fmt.Errorf("the certificate of the relay expired on %s, and %s. If the clock is wrong, set it. If not, the relay needs a new certificate, and the app in Microsoft's portal too", to.UTC().Format(minutes), clock)
	}
	var id [16]byte
	_, _ = rand.Read(id[:]) // it never fails
	id[6], id[8] = id[6]&0x0f|0x40, id[8]&0x3f|0x80
	mark := sha256.Sum256(c.certificate.Raw)                                                                                              // by this, Microsoft finds the certificate among those of the app
	header, _ := json.Marshal(map[string]string{"alg": "PS256", "typ": "JWT", "x5t#S256": base64.RawURLEncoding.EncodeToString(mark[:])}) // texts and numbers always work
	claims, _ := json.Marshal(map[string]any{
		"aud": "https://" + signInHost + c.signInPath(), "iss": c.app, "sub": c.app,
		"jti": fmt.Sprintf("%x-%x-%x-%x-%x", id[:4], id[4:6], id[6:8], id[8:10], id[10:]),
		"nbf": now.Unix(), "iat": now.Unix(), "exp": now.Add(signedFor).Unix(),
	})
	text := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(claims)
	sum := sha256.Sum256([]byte(text))
	signature, err := c.key.Sign(rand.Reader, sum[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256})
	if err != nil {
		return "", errors.New("the relay can't sign with its key") // the error can say something about the key
	}
	return text + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}

// Claims returns all values at the top of a token by their names in small letters, or nil when nobody can read it. odd: a
// name is there twice, in whatever case, or one of the names about rights in another case. Then nobody knows which one
// Microsoft goes by.
func Claims(ctx context.Context, token string, rights ...string) (claims map[string][]json.RawMessage, odd bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, false
	}
	middle, err := base64.RawURLEncoding.DecodeString(parts[1])
	var whole map[string]json.RawMessage // of a name that is there twice, it has only the last one
	if err != nil || devicejson.Read(ctx, middle, &whole) != nil || whole == nil {
		return nil, false
	}
	claims = map[string][]json.RawMessage{}
	d := json.NewDecoder(bytes.NewReader(middle))
	_, _ = d.Token() // the first bracket
	for d.More() {
		at, _ := d.Token()
		var value json.RawMessage
		if d.Decode(&value) != nil {
			return nil, false
		}
		name, _ := at.(string)
		key := strings.ToLower(name)
		odd = odd || claims[key] != nil || key != name && slices.Contains(rights, key)
		claims[key] = append(claims[key], value)
	}
	return claims, odd
}

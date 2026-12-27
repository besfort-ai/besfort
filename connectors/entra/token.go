// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package entra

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
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/besfort-ai/relay/internal/devicejson"
	"github.com/besfort-ai/relay/internal/guard"
)

// signedFor is how long somebody can sign in with a signed text.
const signedFor = 5 * time.Minute

// assertion is the text that proves to Microsoft that the relay has the key. Each one is good for one sign-in. There is
// none with a certificate that Microsoft can't take.
func (c *Client) assertion(now time.Time) (string, error) {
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

// needed are all permissions that the relay has a use for. All of them only read. With any other one, or with an admin
// role, the relay doesn't use the directory.
var needed = []string{"GroupMember.Read.All", "RoleManagement.Read.Directory", "ServiceHealth.Read.All", "User.Read.All"}

// noAdminRole stands in the token of an app that has no admin role in the directory. The page of Microsoft's
// guide about the fields describes this one only for people, so an app may have a role that isn't there.
const noAdminRole = "0997a1d0-0d1d-4acb-b408-d5ca73121e90"

// rights is what the relay's app may do, as far as the token says it.
type rights struct {
	has    []string // the permissions
	unread bool     // nobody knows what it may do
	none   bool     // the token names no permission
	admins string   // what the token says about admin roles, in words
}

const (
	noteUnread   = "The relay couldn't see which rights its app has in this directory, because it can't read Microsoft's token. So it doesn't know whether the app may do more than read."
	noteNone     = "Microsoft's token names no permission for the app of the relay in this directory. The app can have one all the same, and then the relay doesn't see it."
	noteNoAdmins = "Microsoft's token doesn't say whether the app of the relay has an admin role in this directory, so the relay doesn't know it."

	adminsUnread  = "Not known, because the relay can't read Microsoft's token."
	adminsMissing = "Not known, because Microsoft's token says nothing about admin roles."
	adminsNone    = "Microsoft's token names none. That doesn't prove that there is none."
)

// note stands in every answer about the directory.
func (r *rights) note() string {
	var all []string
	switch {
	case r == nil:
	case r.unread:
		all = append(all, noteUnread)
	default:
		if r.none {
			all = append(all, noteNone)
		}
		if r.admins == adminsMissing {
			all = append(all, noteNoAdmins)
		}
	}
	if len(all) == 0 {
		return ""
	}
	return strings.Join(append(all, "The relay itself only reads."), " ")
}

// claimsOf returns all values at the top of a token by their names, or nil when nobody can read it. odd: a name is there
// twice, in whatever case, or one of the three about rights in another case. Then nobody knows which one Microsoft goes by.
func claimsOf(ctx context.Context, token string) (claims map[string][]json.RawMessage, odd bool) {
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
		odd = odd || claims[key] != nil || key != name && slices.Contains([]string{"roles", "scp", "wids"}, key)
		claims[key] = append(claims[key], value)
	}
	return claims, odd
}

// readRights looks into the middle part of a token. Microsoft says that only Graph should read it, so this can stop
// working on any day, and the relay goes on without it. Nobody checks the signature, so nothing else is taken from there.
// The error says which rights are too many. What could be read counts for it, also in a token that is odd.
func readRights(ctx context.Context, token string) (*rights, error) {
	claims, odd := claimsOf(ctx, token)
	if claims == nil {
		return &rights{unread: true, admins: adminsUnread}, nil
	}
	list := func(name string) (all []string, there, read bool) {
		read = true
		for _, text := range claims[name] {
			if string(text) == "null" {
				continue
			}
			var some []string
			var words string
			switch there = true; {
			case name == "scp" && json.Unmarshal(text, &words) == nil:
				some = strings.Fields(words)
			case json.Unmarshal(text, &some) != nil || name == "scp":
				read = false
				some = slices.DeleteFunc(some, func(one string) bool { return one == "" })
			}
			all = append(all, some...)
		}
		return all, there, read
	}
	roles, _, read := list("roles")
	scopes, _, readScopes := list("scp") // for what an app may do in the name of a person. This one has none, but a right is a right
	admins, there, readAdmins := list("wids")
	roles = append(roles, scopes...)
	read = read && readScopes
	r := &rights{has: roles, unread: !read || !readAdmins, none: read && len(roles) == 0, admins: adminsNone}
	switch {
	case odd:
		r = &rights{unread: true, admins: adminsUnread}
	case !readAdmins:
		r.admins = adminsUnread
	case !there:
		r.admins = adminsMissing
	}
	var take []string
	if tooMany := slices.DeleteFunc(slices.Clone(roles), func(role string) bool { return slices.Contains(needed, role) }); len(tooMany) > 0 {
		take = append(take, "the permissions "+shown(tooMany))
	}
	if tooHigh := slices.DeleteFunc(admins, func(role string) bool { return strings.EqualFold(role, noAdminRole) }); len(tooHigh) > 0 {
		take = append(take, "the admin roles with the IDs "+shown(tooHigh))
	}
	if len(take) > 0 {
		return nil, fmt.Errorf("the app of the relay has more rights than the relay needs, so the relay doesn't use this directory. In Microsoft's portal, take away from the app %s. It needs only %s. The relay looks again when somebody asks, but not before 5 minutes are over, or when it starts again",
			strings.Join(take, " and "), strings.Join(needed, ", "))
	}
	return r, nil
}

// mostNames is how many names stand in an error, and nameRE is the form of one that may.
const mostNames = 5

var nameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$`)

// shown lists names from a token. They come from outside, so only what looks like a name is there.
func shown(names []string) string {
	var out []string
	left := 0
	for _, name := range names {
		if len(out) == mostNames || !nameRE.MatchString(name) { // first, because the guard needs long for a long text
			left++
			continue
		}
		if clean, _ := guard.Line(name); clean != name { // it has another text for a secret and for an order to an AI
			left++
			continue
		}
		out = append(out, name)
	}
	text := strings.Join(out, ", ")
	switch {
	case left > 0 && text != "":
		text += fmt.Sprintf(" (and %d more)", left)
	case left > 0:
		text = fmt.Sprintf("(%d, with names that the relay doesn't show)", left)
	}
	return text
}

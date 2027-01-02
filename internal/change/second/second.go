// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package second lets a change start only after two people signed it: the one who asked, and another one.
//
// The relay checks both signatures itself, with the passkeys in its own changes.json. So a Besfort server can't get around the
// second person. It counts only when an administrator writes "signatures": 2 into that file. This package asks nobody to sign: it
// only says whether the signatures that came are enough.
package second

import (
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/besfort-ai/besfort/internal/change"
	"github.com/besfort-ai/besfort/internal/change/passkey"
)

// Setting is the name in changes.json.
const Setting = "signatures"

// Valid is how long a change waits for both.
const Valid = 10 * 24 * time.Hour

// Signature is what stays with the change until the second one comes. It is checked again then.
type Signature struct {
	Person string         `json:"person"`
	At     time.Time      `json:"at"`
	Signed passkey.Signed `json:"signed"`
}

// Page is what the page of the Besfort server gets to know: who asked, who signed and when, and how many have to. It is only for
// people to read. While the change waits, somebody whose passkey was taken away since doesn't stand there. Once it is over, it names
// those who signed it then.
type Page struct {
	Asked  string   `json:"asked"`
	Signed []Signer `json:"signed"`
	Needs  int      `json:"needs"`
}

// Signer is one of those who signed.
type Signer struct {
	Person string    `json:"person"`
	At     time.Time `json:"at"`
}

// Addition is this check for change.Extra.
func Addition() *change.Addition { return &change.Addition{Setting: Setting, New: read} }

func read(settings json.RawMessage) (*change.Added, error) {
	var n int
	if err := json.Unmarshal(settings, &n); err != nil || n != 1 && n != 2 {
		return nil, errors.New("it has to be 1 or 2")
	}
	if n == 1 {
		return nil, nil
	}
	return &change.Added{
		Valid: Valid,
		Rules: func(change.Preview) []string {
			return []string{"Two people have to sign this: the one who asked, and another one. An administrator at the relay's own computer can approve it alone"}
		},
		Shows:   func(change.Preview, string) bool { return true }, // the relay asks only for people with a passkey
		Check:   check,
		Missing: missing,
		Here:    func(change.State) error { return nil }, // when the other person is ill. The record names who did it
		Page:    page,
	}, nil
}

func check(s change.State, person string, signed passkey.Signed, known func(string, passkey.Signed) error) (json.RawMessage, bool, error) {
	all, err := kept(s)
	if err != nil {
		return nil, false, err
	}
	// Somebody whose passkey was taken away since doesn't count any more.
	all = slices.DeleteFunc(all, func(x Signature) bool { return known(x.Person, x.Signed) != nil })
	// With two that count, the change could not start when the second one came: another change of the device had no end yet, or the
	// relay stopped. A new signature then takes the place of the old one of this person, and starts it. It has to be a new one: the text
	// says which attempt it is for, and the relay takes only a signature of the text as it is now.
	both := len(all) >= 2
	for _, x := range all {
		if x.Person == person {
			if both {
				continue
			}
			return nil, false, errors.New("this person signed already. Now another one has to")
		}
		// The ID is only a name that nobody signs, so the same key can stand there twice under two of them.
		same := signed
		same.ID = x.Signed.ID
		if x.Signed.ID == signed.ID || known(x.Person, same) == nil {
			return nil, false, errors.New("the other person signed with this very passkey. Two people need two")
		}
	}
	all = slices.DeleteFunc(all, func(x Signature) bool { return x.Person == person })
	all = append(all, Signature{Person: person, At: time.Now().UTC().Truncate(time.Second), Signed: signed})
	asked := slices.ContainsFunc(all, func(x Signature) bool { return x.Person == s.For.ID })
	if len(all) > 1 && !asked {
		return nil, false, errors.New("another person signed already. Now the one who asked has to")
	}
	text, err := json.Marshal(all)
	return text, err == nil && asked && len(all) >= 2, err
}

// missing says whose signature is not there yet. As in check, one whose passkey was taken away since doesn't count.
func missing(s change.State, known func(string, passkey.Signed) error) (asker, another bool, err error) {
	all, err := kept(s)
	if err != nil {
		return false, false, err
	}
	asker, another = true, true
	for _, x := range all {
		switch {
		case known(x.Person, x.Signed) != nil:
		case x.Person == s.For.ID:
			asker = false
		default:
			another = false
		}
	}
	return asker, another, nil
}

func kept(s change.State) (all []Signature, err error) {
	if s.Kept != nil && json.Unmarshal(s.Kept, &all) != nil {
		return nil, errors.New("the relay can't read who signed this change. Prepare it again")
	}
	return all, nil
}

func page(s change.State, known func(string, passkey.Signed) error) any {
	p := Page{Asked: s.For.ID, Signed: []Signer{}, Needs: 2}
	all, _ := kept(s) // the next signature says that it can't be read
	for _, x := range all {
		if s.Where == change.Prepared && known(x.Person, x.Signed) != nil {
			continue
		}
		p.Signed = append(p.Signed, Signer{x.Person, x.At})
	}
	return p
}

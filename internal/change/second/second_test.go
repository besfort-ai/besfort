// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package second

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/change"
	"github.com/besfort-ai/besfort/internal/change/passkey"
)

func oncePerPerson(all []Signature) bool {
	seen := map[string]bool{}
	for _, x := range all {
		if seen[x.Person] || x.At.IsZero() {
			return false
		}
		seen[x.Person] = true
	}
	return len(all) > 0
}

func TestSettings(t *testing.T) {
	if a, err := read(json.RawMessage(`1`)); a != nil || err != nil {
		t.Errorf("one person: %v %v", a, err)
	}
	if a, err := read(json.RawMessage(`2`)); err != nil || a == nil || a.Valid != Valid || a.Check == nil {
		t.Errorf("two people: %v %v", a, err)
	}
	for _, text := range []string{`0`, `3`, `-2`, `"2"`, `null`, `true`, `2.5`, `[2]`, `{}`, ``} {
		if a, err := read(json.RawMessage(text)); err == nil || a != nil {
			t.Errorf("%s was taken", text)
		}
	}
}

// Each try is a row of signatures, "person/passkey". The first letter of a passkey is its key, so a and a2 are one key with two IDs.
// The change starts with the last one, or it doesn't start at all.
func TestWhoHasToSign(t *testing.T) {
	for name, c := range map[string]struct {
		gone, row string
		starts    bool
		no        string
	}{
		"the one who asked, then another":     {"", "ann/a bob/b", true, ""},
		"another, then the one who asked":     {"", "bob/b ann/a", true, ""},
		"only the one who asked":              {"", "ann/a", false, ""},
		"only another":                        {"", "bob/b", false, ""},
		"the same person twice":               {"", "ann/a ann/a", false, "signed already"},
		"the same person, two passkeys":       {"", "ann/a ann/c", false, "signed already"},
		"two people, one passkey":             {"", "ann/a bob/a", false, "very passkey"},
		"two people, one key with two IDs":    {"", "ann/a bob/a2", false, "very passkey"},
		"one key with two IDs, another first": {"", "bob/a2 ann/a", false, "very passkey"},
		"two others":                          {"", "bob/b eve/e", false, "the one who asked has to"},
		// The first passkey is gone by the last signature of the row.
		"the first passkey was taken away":     {"ann/a", "ann/a bob/b", false, ""},
		"taken away, then signed with another": {"ann/a", "ann/a bob/b ann/c", true, ""},
		// Both signed and it didn't start, for example because another change of the device had no end yet.
		"both, then the first one again":        {"", "ann/a bob/b ann/a", true, ""},
		"both, then the second one again":       {"", "ann/a bob/b bob/b", true, ""},
		"both, then one with another passkey":   {"", "ann/a bob/b ann/c", true, ""},
		"both, then one with the other's key":   {"", "ann/a bob/b ann/b2", false, "very passkey"},
		"both, one was taken away, the other":   {"ann/a", "ann/a bob/b bob/b", false, "signed already"},
		"both, one was taken away, that person": {"bob/b", "ann/a bob/b bob/d", true, ""},
	} {
		s := change.State{Preview: change.Preview{For: audit.Party{ID: "ann"}}}
		row := strings.Fields(c.row)
		for i, one := range row {
			person, key, _ := strings.Cut(one, "/")
			known := func(p string, x passkey.Signed) error {
				if i == len(row)-1 && p+"/"+x.ID == c.gone {
					return errors.New("unknown")
				}
				if x.ID[:1] != x.Signature {
					return errors.New("signed with another key")
				}
				return nil
			}
			text, start, err := check(s, person, passkey.Signed{ID: key, Signature: key[:1]}, known)
			if i < len(row)-1 {
				if err != nil || start != (i == 1) {
					t.Fatalf("%s: %q: %v %v", name, one, start, err)
				}
				s.Kept = text
				continue
			}
			var all []Signature
			if err == nil && (json.Unmarshal(text, &all) != nil || !oncePerPerson(all)) {
				t.Errorf("%s: it keeps %s", name, text)
			}
			if start != c.starts || (err == nil) != (c.no == "") || err != nil && !strings.Contains(err.Error(), c.no) {
				t.Errorf("%s: starts %v, %v", name, start, err)
			}
		}
	}
	for _, text := range []string{`{}`, `"x"`, `[1]`} {
		if _, start, err := check(change.State{Kept: json.RawMessage(text)}, "ann", passkey.Signed{ID: "a"}, func(string, passkey.Signed) error { return nil }); err == nil || start {
			t.Errorf("%s was read", text)
		}
	}
}

// Whose signature is missing. Only one that counts now is there.
func TestWhoIsMissing(t *testing.T) {
	for row, want := range map[string][2]bool{"": {true, true}, "ann": {false, true}, "bob": {true, false}, "ann bob": {false, false}, "ann gone": {false, true}, "gone": {true, true}} {
		s := change.State{Preview: change.Preview{For: audit.Party{ID: "ann"}}}
		var all []Signature
		for _, person := range strings.Fields(row) {
			all = append(all, Signature{Person: person})
		}
		if all != nil {
			s.Kept, _ = json.Marshal(all)
		}
		asker, another, err := missing(s, func(person string, _ passkey.Signed) error {
			if person == "gone" {
				return errors.New("unknown")
			}
			return nil
		})
		if err != nil || asker != want[0] || another != want[1] {
			t.Errorf("%q: %v %v %v", row, asker, another, err)
		}
	}
	if _, _, err := missing(change.State{Kept: json.RawMessage(`{}`)}, nil); err == nil {
		t.Error("something that can't be read was read")
	}
}

// The page gets who asked, who signed and when, and no signature.
func TestPage(t *testing.T) {
	s := change.State{Preview: change.Preview{For: audit.Party{ID: "ann", Name: "Ann"}}}
	gone := ""
	known := func(person string, _ passkey.Signed) error {
		if person == gone {
			return errors.New("unknown")
		}
		return nil
	}
	look := func(want string) {
		t.Helper()
		if b, err := json.Marshal(page(s, known)); err != nil || string(b) != want {
			t.Errorf("%s, not %s: %v", b, want, err)
		}
	}
	look(`{"asked":"ann","signed":[],"needs":2}`)
	s.Kept = json.RawMessage(`[{"person":"ann","at":"2027-01-02T03:04:05Z","signed":{"id":"a","signature":"x"}}]`)
	look(`{"asked":"ann","signed":[{"person":"ann","at":"2027-01-02T03:04:05Z"}],"needs":2}`)
	s.Kept = json.RawMessage(`{}`)
	look(`{"asked":"ann","signed":[],"needs":2}`)
}

// Somebody whose passkey was taken away since is no signer of a change that waits. What is over keeps the names of those who signed it.
func TestPageWithoutThoseWhoDoNotCount(t *testing.T) {
	for where, want := range map[string]string{change.Prepared: "bob", change.Started: "ann bob", change.Done: "ann bob", change.NotDone: "ann bob"} {
		s := change.State{Preview: change.Preview{For: audit.Party{ID: "ann"}}, Where: where}
		s.Kept, _ = json.Marshal([]Signature{{Person: "ann"}, {Person: "bob"}})
		p, _ := page(s, func(person string, _ passkey.Signed) error {
			if person == "ann" {
				return errors.New("unknown")
			}
			return nil
		}).(Page)
		var names []string
		for _, x := range p.Signed {
			names = append(names, x.Person)
		}
		if got := strings.Join(names, " "); got != want || p.Asked != "ann" {
			t.Errorf("%s: %s, not %s", where, got, want)
		}
	}
}

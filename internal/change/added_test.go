// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package change

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/internal/change/passkey"
	"github.com/besfort-ai/besfort/internal/change/passkey/browser"
)

func signer(t *testing.T, r *Relay, person string) func(Preview) passkey.Signed {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b := &browser.Browser{Key: key, Origin: "https://besfort.example.com"}
	k, err := passkey.Parse(b.ID(), b.Public())
	if err != nil {
		t.Fatal(err)
	}
	if r.Passkeys == nil {
		r.App, r.Passkeys = b.Origin, map[string][]passkey.Key{}
	}
	r.Passkeys[person] = append(r.Passkeys[person], k)
	return func(p Preview) passkey.Signed {
		sum, err := hex.DecodeString(p.Hash())
		if err != nil {
			t.Fatal(err)
		}
		return b.Sign(sum)
	}
}

func prepared(t *testing.T, r *Relay) Preview {
	t.Helper()
	p, err := r.Prepare(t.Context(), Wish{Device: "fw", Steps: []Step{newRule("new", "")}, For: bea})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestWithoutAnAddedCheck(t *testing.T) {
	if Extra != nil {
		t.Fatal("this package adds a check by itself")
	}
	r, d, _ := relay(t)
	signs := signer(t, r, bea.ID)
	p := prepared(t, r)
	if p.Rules != nil || p.Until.Sub(p.Made) != 24*time.Hour {
		t.Errorf("%+v", p)
	}
	if r.Shows(p, "u9") || r.Shows(p, "") || !r.Shows(p, bea.ID) {
		t.Error("the page opens for the wrong ID, or not for the right one")
	}
	if s, err := r.Sign(t.Context(), p.ID, bea.ID, signs(p)); err != nil || s.Where != Done || s.Kept != nil || s.Approver != "passkey:"+bea.ID || len(d.rules) != 4 {
		t.Errorf("%v %+v", err, s)
	}
}

// An added check can say no or not yet. What the relay itself refuses stays refused.
func TestAnAddedCheck(t *testing.T) {
	r, d, now := relay(t)
	signs, wrong := signer(t, r, bea.ID), signer(t, r, "u9")
	rule, calls := "a line", 0
	var answer error
	start := false
	r.Added = &Added{
		Valid: 100 * time.Hour,
		Rules: func(Preview) []string { return []string{rule} },
		Check: func(s State, person string, signed passkey.Signed, known func(string, passkey.Signed) error) (json.RawMessage, bool, error) {
			calls++
			if err := known(person, signed); err != nil {
				t.Errorf("the relay doesn't know what it just checked: %v", err)
			}
			if err := known("u9", signed); err == nil {
				t.Error("a passkey counts under the wrong ID")
			}
			return json.RawMessage(`{"calls":1}`), start, answer
		},
	}
	p := prepared(t, r)
	if asker, another, err := r.Missing(State{Preview: p}); !asker || another || err != nil {
		t.Errorf("without a word of the check, the one who asked approves: %v %v %v", asker, another, err)
	}
	if got := p.Until.Sub(p.Made); got != 100*time.Hour || !strings.Contains(p.Text(), "Know:     "+rule+"\n") {
		t.Errorf("%v\n%s", got, p.Text())
	}
	// Whoever signs isn't always the one who asked, so the error names nobody.
	const unknown = "the relay doesn't know this passkey for this person"
	if _, err := r.Sign(t.Context(), p.ID, "u9", wrong(p)); err == nil || err.Error() != unknown || calls != 0 {
		t.Errorf("the page doesn't open under this ID: %v", err)
	}
	if _, err := r.Sign(t.Context(), p.ID, bea.ID, wrong(p)); err == nil || err.Error() != unknown || calls != 0 {
		t.Errorf("another passkey: %v", err)
	}
	answer = errors.New("not like this")
	if s, err := r.Sign(t.Context(), p.ID, bea.ID, signs(p)); !errors.Is(err, answer) || s.Where != Prepared || s.Kept != nil {
		t.Errorf("%v %+v", err, s)
	}
	answer = nil
	s, err := r.Sign(t.Context(), p.ID, bea.ID, signs(p))
	if err != nil || s.Where != Prepared || s.Approver != "" || string(s.Kept) != `{"calls":1}` || len(d.rules) != 3 {
		t.Fatalf("%v %+v", err, s)
	}
	if s, err = r.State(p.ID); err != nil || s.Where != Prepared || s.Kept == nil {
		t.Fatalf("%v %+v", err, s)
	}
	record, err := os.ReadFile(filepath.Join(filepath.Dir(r.Dir), "audit.jsonl"))
	if err != nil || !strings.Contains(string(record), `"state":"signed"`) || !strings.Contains(string(record), `"approver":"passkey:`+bea.ID+`"`) || !strings.Contains(string(record), `"kept":{"calls":1}`) {
		t.Errorf("the record doesn't have what the check kept: %v %s", err, record)
	}
	start = true
	rule = "another line"
	if _, err := r.Sign(t.Context(), p.ID, bea.ID, signs(p)); err == nil || !strings.Contains(err.Error(), "settings of the relay changed") {
		t.Errorf("other settings: %v", err)
	}
	with := r.Added
	r.Added = nil
	if _, err := r.Sign(t.Context(), p.ID, bea.ID, signs(p)); err == nil || !strings.Contains(err.Error(), "settings of the relay changed") {
		t.Errorf("without the added check: %v", err)
	}
	r.Added, rule = with, "a line"
	*now = now.Add(100*time.Hour - time.Minute)
	if s, err := r.Sign(t.Context(), p.ID, bea.ID, signs(p)); err != nil || s.Where != Done || len(d.rules) != 4 {
		t.Errorf("%v %+v", err, s)
	}
	r.Added.Shows = func(Preview, string) bool { return true }
	if !r.Shows(p, "u9") || r.Shows(p, "u7") || r.Shows(p, "") {
		t.Error("the page opens without a known passkey, or not with one")
	}
	here := prepared(t, r)
	approve := func() (State, error) { return r.Approve(t.Context(), here.ID, here.Hash(), "local:root") }
	if _, err := approve(); err == nil || !strings.Contains(err.Error(), "only on the page") || len(d.rules) != 4 {
		t.Errorf("at the relay's own computer: %v", err)
	}
	r.Added.Here = func(s State) error {
		if s.ID != here.ID {
			t.Error("another change")
		}
		return answer
	}
	answer = errors.New("not here")
	if _, err := approve(); !errors.Is(err, answer) || len(d.rules) != 4 {
		t.Errorf("the added check says no: %v", err)
	}
	answer, rule = nil, "another line"
	if _, err := approve(); err == nil || !strings.Contains(err.Error(), "settings of the relay changed") || len(d.rules) != 4 {
		t.Errorf("other settings at the relay's own computer: %v", err)
	}
	r.Added = nil
	if _, err := approve(); err == nil || !strings.Contains(err.Error(), "settings of the relay changed") || len(d.rules) != 4 {
		t.Errorf("without the added check: %v", err)
	}
	r.Added, rule = with, "a line"
	if s, err := approve(); err != nil || s.Where != Done || len(d.rules) != 5 {
		t.Errorf("the added check says yes: %v %+v", err, s)
	}
	last := prepared(t, r)
	*now = now.Add(100*time.Hour + time.Minute)
	before := calls
	if _, err := r.Sign(t.Context(), last.ID, bea.ID, signs(last)); err == nil || calls != before || len(d.rules) != 5 {
		t.Errorf("too late: %v", err)
	}
}

// The passkey signed one text. When the file says something else by the time of the added check, nothing starts.
func TestAnotherTextAfterTheCheckOfThePasskey(t *testing.T) {
	r, d, _ := relay(t)
	signs := signer(t, r, bea.ID)
	calls, replace := 0, func() {}
	r.Added = &Added{
		Rules: func(Preview) []string { // the relay asks for them right after it checked the passkey
			replace()
			return nil
		},
		Check: func(State, string, passkey.Signed, func(string, passkey.Signed) error) (json.RawMessage, bool, error) {
			calls++
			return nil, true, nil
		},
	}
	p := prepared(t, r)
	signed := signs(p)
	replace = func() {
		replace = func() {}
		s, err := r.load(p.ID)
		if err != nil {
			t.Fatal(err)
		}
		s.Steps[0].Values[1].After = []string{"9443"}
		if s.Hash() == p.Hash() {
			t.Fatal("still the same text")
		}
		if err := r.save(s); err != nil {
			t.Fatal(err)
		}
	}
	if s, err := r.Sign(t.Context(), p.ID, bea.ID, signed); err == nil || !strings.Contains(err.Error(), "not what the relay prepared") || s.Where != Prepared {
		t.Errorf("%v %+v", err, s)
	}
	if calls != 0 || len(d.rules) != 3 {
		t.Errorf("%d calls of the added check, %d rules on the device", calls, len(d.rules))
	}
}

// Enough people signed, and the change did not start, because another one of the device had no end yet. Whoever kept these signatures
// can't start it with them later: the text says by then that this is another attempt, and somebody has to sign that.
func TestASignatureStartsOnlyOneAttempt(t *testing.T) {
	r, d, now := relay(t)
	signs := signer(t, r, bea.ID)
	var counts []bool
	var kept passkey.Signed
	r.Added = &Added{
		Valid: 100 * time.Hour,
		Check: func(_ State, person string, signed passkey.Signed, known func(string, passkey.Signed) error) (json.RawMessage, bool, error) {
			if kept.ID != "" {
				counts = append(counts, known(person, kept) == nil)
			}
			return json.RawMessage(`[]`), true, nil
		},
	}
	p := prepared(t, r)
	busy := State{Preview: p, Where: Started, At: *now, Sent: *now}
	busy.ID = strings.Repeat("Z", 26)
	if err := r.save(busy); err != nil {
		t.Fatal(err)
	}
	first := signs(p)
	if _, err := r.Sign(t.Context(), p.ID, bea.ID, first); err == nil || !strings.Contains(err.Error(), "nobody knows yet how change "+busy.ID) {
		t.Fatal(err)
	}
	if err := os.Remove(r.path(busy.ID, ".json")); err != nil {
		t.Fatal(err)
	}
	if s, err := r.Sign(t.Context(), p.ID, bea.ID, first); err == nil || !strings.Contains(err.Error(), "signed something else") || s.Where != Prepared || len(d.rules) != 3 {
		t.Errorf("the old signature started it: %v %s", err, s.Where)
	}
	s, err := r.State(p.ID)
	if err != nil || s.Where != Prepared || s.Hash() == p.Hash() || !strings.Contains(s.Text(), "Attempt:  2") || strings.Contains(p.Text(), "Attempt:") {
		t.Fatalf("%v\n%s", err, s.Text())
	}
	// It is still the same change for whoever asks for it again.
	if again := prepared(t, r); again.ID != p.ID || again.Hash() != s.Hash() {
		t.Errorf("another change: %s", again.Text())
	}
	kept = first
	if s, err = r.Sign(t.Context(), p.ID, bea.ID, signs(s.Preview)); err != nil || s.Where != Done || len(d.rules) != 4 {
		t.Errorf("%v %+v", err, s)
	}
	if !slices.Equal(counts, []bool{true}) {
		t.Errorf("a signature of the attempt before doesn't count beside the new one: %v", counts)
	}
	// The record has the text that was signed last.
	if s, err = r.State(p.ID); err != nil || !strings.Contains(s.Text(), "Attempt:  2") {
		t.Errorf("%v\n%s", err, s.Text())
	}
	record, err := os.ReadFile(filepath.Join(filepath.Dir(r.Dir), "audit.jsonl"))
	if err != nil || strings.Count(string(record), `"approved":"`+p.Hash()+`"`) != 1 || strings.Count(string(record), `"approved":"`+s.Hash()+`"`) != 3 {
		t.Errorf("%v %s", err, record)
	}
}

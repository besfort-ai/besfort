// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package change

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/hex"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/change/passkey"
	"github.com/besfort-ai/besfort/internal/change/passkey/browser"
)

const (
	theApp  = "https://besfort.example.com"
	thePage = "https://approve.besfort.example.com"
)

// addKey makes a passkey of this person with this address. An empty one is a key without an address of its own.
func addKey(t *testing.T, r *Relay, person, page string) *browser.Browser {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b := &browser.Browser{Key: key, Origin: theApp}
	k, err := passkey.Parse(b.ID(), b.Public())
	if err != nil {
		t.Fatal(err)
	}
	k.Page = page
	if r.Passkeys == nil {
		r.App, r.Passkeys = theApp, map[string][]passkey.Key{}
	}
	r.Passkeys[person] = append(r.Passkeys[person], k)
	return b
}

func signedOn(t *testing.T, b *browser.Browser, origin, site string, p Preview) passkey.Signed {
	t.Helper()
	sum, err := hex.DecodeString(p.Hash())
	if err != nil {
		t.Fatal(err)
	}
	with := *b
	with.Origin, with.Site = origin, site
	return with.Sign(sum)
}

// Old and new keys of one person together: each one counts only for its own address.
func TestEachPasskeyHasItsAddress(t *testing.T) {
	r, d, _ := relay(t)
	keys := map[string]*browser.Browser{theApp: addKey(t, r, bea.ID, ""), thePage: addKey(t, r, bea.ID, thePage), thePage + ":8443": addKey(t, r, bea.ID, thePage+":8443")}
	p := prepared(t, r)
	for own, b := range keys {
		for _, origin := range []string{theApp, thePage, thePage + ":8443", "https://example.com", "https://x.approve.besfort.example.com", "https://Approve.besfort.example.com", "http://approve.besfort.example.com"} {
			if origin == own {
				continue
			}
			if _, err := r.Sign(t.Context(), p.ID, bea.ID, signedOn(t, b, origin, "", p)); err == nil || !strings.Contains(err.Error(), "another address") {
				t.Errorf("the key of %s on %s: %v", own, origin, err)
			}
		}
		site := map[bool]string{true: "approve.besfort.example.com", false: "besfort.example.com"}[own == theApp]
		if _, err := r.Sign(t.Context(), p.ID, bea.ID, signedOn(t, b, own, site, p)); err == nil || !strings.Contains(err.Error(), "belongs to another address") {
			t.Errorf("the key of %s, made for %s: %v", own, site, err)
		}
	}
	if len(d.rules) != 3 {
		t.Fatal("something was changed")
	}
	if got := r.Pages(bea.ID); !slices.Equal(got, []string{theApp, thePage, thePage + ":8443"}) || r.Pages("u9") != nil {
		t.Error(got)
	}
	for own, b := range keys {
		p := prepared(t, r)
		if s, err := r.Sign(t.Context(), p.ID, bea.ID, signedOn(t, b, own, "", p)); err != nil || s.Where != Done {
			t.Errorf("%s: %v %+v", own, err, s)
		}
	}
}

// The last day ends the keys without an address of their own, also while the relay runs. The others go on.
func TestLastDayOfPasskeys(t *testing.T) {
	r, d, now := relay(t)
	old, own, same := addKey(t, r, bea.ID, ""), addKey(t, r, bea.ID, thePage), addKey(t, r, "u9", theApp)
	addKey(t, r, "u8", "")
	r.Added = &Added{Shows: func(Preview, string) bool { return true }}
	r.AppEnds = now.Add(time.Hour)
	first := prepared(t, r)
	*now = now.Add(time.Hour - time.Second)
	if s, err := r.Sign(t.Context(), first.ID, bea.ID, signedOn(t, old, theApp, "", first)); err != nil || s.Where != Done {
		t.Fatalf("before the end: %v %+v", err, s)
	}
	second := prepared(t, r)
	if len(r.Pages(bea.ID)) != 2 || len(r.Pages("u8")) != 1 || !r.Shows(second, "u8") {
		t.Error("before the end, a key is missing")
	}
	*now = now.Add(time.Second)
	if _, err := r.Sign(t.Context(), second.ID, bea.ID, signedOn(t, old, theApp, "", second)); err == nil || !strings.Contains(err.Error(), "last day of this passkey is over") || len(d.rules) != 4 {
		t.Errorf("after the end: %v", err)
	}
	if !slices.Equal(r.Pages(bea.ID), []string{thePage}) || r.Pages("u8") != nil || r.Shows(second, "u8") {
		t.Error("after the end, a key is still there")
	}
	if s, err := r.Sign(t.Context(), second.ID, bea.ID, signedOn(t, own, thePage, "", second)); err != nil || s.Where != Done {
		t.Errorf("a key with an address of its own: %v %+v", err, s)
	}
	third := prepared(t, r)
	if s, err := r.Sign(t.Context(), third.ID, "u9", signedOn(t, same, theApp, "", third)); err != nil || s.Where != Done {
		t.Errorf("a key that names the app: %v %+v", err, s)
	}
}

// A passkey waits only when it was made on the app, on a page of a known key, or on the one that an administrator just named.
func TestOffersFromAPage(t *testing.T) {
	r, _, _ := relay(t)
	b := addKey(t, r, "u9", thePage)
	named := ""
	r.Expected = func() string { return named }
	give := func(address string) error {
		_, err := r.Offer(Offer{App: address, ID: b.ID(), Public: b.Public(), For: audit.Party{ID: "u5", Name: "Eve"}})
		return err
	}
	const other = "https://other.example.com"
	for _, address := range []string{theApp, thePage} {
		if err := give(address); err != nil {
			t.Errorf("%s: %v", address, err)
		}
	}
	for _, address := range []string{other, "https://example.com", thePage + ":8443", theApp + ":8443"} {
		if give(address) == nil {
			t.Errorf("%s: taken", address)
		}
	}
	named = other
	if err := give(other); err != nil {
		t.Error(err)
	}
	if give("https://example.com") == nil {
		t.Error("the parent domain of the named page: taken")
	}
}

// What the relay says about new passkeys is what it takes: after the last day no longer from the app, and without an app from everywhere.
func TestTakesWhatItSays(t *testing.T) {
	r, _, now := relay(t)
	b := addKey(t, r, "u9", "")
	give := func(address string) error {
		_, err := r.Offer(Offer{App: address, ID: b.ID(), Public: b.Public(), For: audit.Party{ID: "u5", Name: "Eve"}})
		return err
	}
	r.AppEnds = now.Add(time.Second)
	if got := r.Takes(); !slices.Equal(got.Pages, []string{theApp}) || got.Any || got.Why != "" || give(theApp) != nil {
		t.Errorf("before the end: %+v", got)
	}
	*now = now.Add(time.Second)
	got := r.Takes()
	if got.Pages == nil || len(got.Pages) != 0 || got.Any || got.Why == "" {
		t.Errorf("after the end: %+v", got)
	}
	if err := give(theApp); err == nil || err.Error() != got.Why {
		t.Errorf("after the end: %v", err)
	}
	// A key that names the app as its page keeps it open.
	addKey(t, r, "u8", theApp)
	if got := r.Takes(); !slices.Equal(got.Pages, []string{theApp}) || give(theApp) != nil {
		t.Errorf("with a key that names the app: %+v", got)
	}
	r.App, r.Passkeys = "", nil
	if got := r.Takes(); got.Pages == nil || len(got.Pages) != 0 || !got.Any || got.Why == "" || give(theApp) != nil || give(thePage) != nil {
		t.Errorf("without an app: %+v", got)
	}
	r.Expected = func() string { return thePage }
	if got := r.Takes(); !slices.Equal(got.Pages, []string{thePage}) || !got.Any || got.Why != "" {
		t.Errorf("without an app, with a named page: %+v", got)
	}
}

// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package change

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/change/passkey"
)

// Offer is a passkey that a person made on the page of the Besfort server. App is the address of that page. It counts for nothing until an administrator adds
// it at the relay's own computer.
type Offer struct {
	App    string      `json:"app"`
	ID     string      `json:"id"`
	Public string      `json:"public"`
	For    audit.Party `json:"for"`
	Until  time.Time   `json:"until"`
}

const (
	offered    = time.Hour
	mostOffers = 20
	maxOffer   = 8 << 10
)

// Check refuses what can't be a passkey of a person.
func (o Offer) Check() error {
	if err := passkey.CheckOrigin(o.App); err != nil {
		return err
	}
	if _, err := passkey.Parse(o.ID, o.Public); err != nil {
		return err
	}
	if o.For.ID == "" || len(o.For.ID) > 200 || len(o.For.Name) > 500 || strings.ContainsFunc(o.For.ID, func(c rune) bool { return !unicode.IsPrint(c) || c == ' ' }) {
		return errors.New("this is no ID of a person")
	}
	return nil
}

// Offer keeps a passkey for an hour. A newer one of the same person takes its place.
func (r *Relay) Offer(o Offer) (Offer, error) {
	o.Until = r.Now().UTC().Truncate(time.Second).Add(offered)
	if err := o.Check(); err != nil {
		return o, err
	}
	if t := r.Takes(); !t.Any && !slices.Contains(t.Pages, o.App) {
		if o.App == r.Who().App {
			return o, errors.New(whyOver)
		}
		return o, errors.New("this relay takes the passkeys of another app")
	}
	b, err := json.Marshal(o)
	if err != nil {
		return o, err
	}
	return o, r.alone(func() error {
		all, err := r.Offers()
		if err != nil {
			return err
		}
		others := 0
		for _, a := range all {
			if a.For.ID != o.For.ID {
				others++
			}
		}
		if others >= mostOffers {
			return errors.New("too many passkeys wait at the relay. In an hour there is room again")
		}
		dir := filepath.Join(r.Dir, "offers")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		return write(dir, filepath.Join(dir, hash([]byte(o.For.ID))+".json"), b)
	})
}

// Takes says from where a new passkey can wait here now.
type Takes struct {
	// Pages are the addresses, each one once: first the page that an administrator named, then those of the passkeys that the
	// relay knows, then the app.
	Pages []string `json:"pages"`
	// Any says that every address is fine. The relay knows no app yet, and the first passkey that is added says which it is.
	Any bool `json:"any_page,omitempty"`
	// Why there is no address.
	Why string `json:"why,omitempty"`
}

const (
	whyOver = "the last day of the passkeys without a page of their own is over, so an administrator has to name the page for a new one at the relay's own computer"
	whyAny  = "this relay knows no address yet, so it takes the first passkey from the page of the Besfort server"
)

// Takes is the only place that decides this. A new passkey for the app would have no page of its own, so the app is none of
// the addresses after the last day of such passkeys, unless somebody named it.
func (r *Relay) Takes() Takes {
	who := r.Who()
	t := Takes{Pages: []string{}, Any: who.App == ""}
	add := func(address string) {
		if address != "" && !slices.Contains(t.Pages, address) {
			t.Pages = append(t.Pages, address)
		}
	}
	if r.Expected != nil {
		add(r.Expected())
	}
	var known []string
	for _, keys := range who.Passkeys {
		for _, k := range keys {
			known = append(known, k.Page)
		}
	}
	slices.Sort(known) // the same order each time, and it says nothing about the people
	for _, address := range known {
		add(address)
	}
	if !r.over(who) {
		add(who.App)
	}
	switch {
	case len(t.Pages) != 0:
	case t.Any:
		t.Why = whyAny
	default:
		t.Why = whyOver
	}
	return t
}

// Offers are the passkeys that wait now. It deletes nothing, because an administrator asks for them, too.
func (r *Relay) Offers() (all []Offer, err error) {
	files, err := filepath.Glob(filepath.Join(r.Dir, "offers", "*.json"))
	if err != nil {
		return nil, err
	}
	for _, f := range files {
		b, err := small(f, maxOffer)
		if err != nil {
			continue // not a file of ours
		}
		var o Offer
		if now := r.Now(); json.Unmarshal(b, &o) != nil || o.Check() != nil || now.After(o.Until) || o.Until.After(now.Add(offered+time.Minute)) {
			continue
		}
		all = append(all, o)
	}
	return all, nil
}

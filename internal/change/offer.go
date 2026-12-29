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

	"github.com/besfort-ai/relay/internal/audit"
	"github.com/besfort-ai/relay/internal/change/passkey"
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
	if r.App != "" && !r.takes(o.App) {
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

// takes says whether passkeys from this address can wait here: from the app, from the page of a passkey that the relay knows,
// and from the page that an administrator named.
func (r *Relay) takes(address string) bool {
	if address == r.App || r.Expected != nil && address == r.Expected() {
		return true
	}
	for _, keys := range r.Passkeys {
		if slices.ContainsFunc(keys, func(k passkey.Key) bool { return k.Page == address }) {
			return true
		}
	}
	return false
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

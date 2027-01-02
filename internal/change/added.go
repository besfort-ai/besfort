// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package change

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/besfort-ai/besfort/internal/change/passkey"
)

// Addition is a check that the program can add after the check of the passkey. The relay has one: see the package second.
type Addition struct {
	// Setting is the name of its part in changes.json. A relay without this check refuses a file that has it.
	Setting string
	// New reads its settings. A nil Added does nothing.
	New func(settings json.RawMessage) (*Added, error)
}

// Added is such a check with its settings. It can say no or not yet, and never starts a change that the relay itself refuses.
// Each function can be nil.
type Added struct {
	Valid time.Duration // how long a preview can be approved. 0 is as long as without this check
	// Rules are lines in the text that is signed. Other ones by the time of the approval end the preview.
	Rules func(Preview) []string
	// Shows says whether the page of this change opens. The relay asks only when it knows a passkey of this person.
	Shows func(p Preview, person string) bool
	// Check runs after the check of the passkey, and before anything starts. An error says no. Without start, the change waits on.
	// known is the relay's own check of a passkey for this text, or for the one of an attempt before it. kept stays with the change.
	// Each start uses up the attempt, so none of these signatures can start the change once more by itself.
	Check func(s State, person string, signed passkey.Signed, known func(string, passkey.Signed) error) (kept json.RawMessage, start bool, err error)
	// Missing says who still has to sign a change that waits: the one who asked, or another person. With neither, enough people signed,
	// and it did not start. known is as for Check. Without this function, it is the one who asked. An error says why nobody can now.
	Missing func(s State, known func(string, passkey.Signed) error) (asker, another bool, err error)
	// Here says whether a command at the relay's own computer can approve this change, without Check. Without this function, none can.
	Here func(State) error
	// Page is what the page of the app gets to know about it. known is as for Check.
	Page func(s State, known func(string, passkey.Signed) error) any
}

// Extra is the check that the program adds, before it reads changes.json. Without one, it is nil.
var Extra *Addition

func (r *Relay) valid() time.Duration {
	if r.Added == nil || r.Added.Valid <= 0 {
		return valid
	}
	return r.Added.Valid
}

func (r *Relay) rules(p Preview) []string {
	if r.Added == nil || r.Added.Rules == nil {
		return nil
	}
	return r.Added.Rules(p)
}

// Shows says whether the page of this change opens for this person.
func (r *Relay) Shows(p Preview, person string) bool {
	return person != "" && (person == p.For.ID || len(r.keys(person)) > 0 && r.Added != nil && r.Added.Shows != nil && r.Added.Shows(p, person))
}

// keys are the passkeys of this person that count now.
func (r *Relay) keys(person string) []passkey.Key {
	who := r.Who()
	if person == "" || who.App == "" {
		return nil
	}
	over := r.over(who)
	return slices.DeleteFunc(slices.Clone(who.Passkeys[person]), func(k passkey.Key) bool { return over && k.Page == "" })
}

// Approvers are the people who can approve on a page, as App, Passkeys and AppEnds of a Relay.
type Approvers struct {
	App      string
	Passkeys map[string][]passkey.Key
	AppEnds  time.Time
}

// Who are the people who can approve on a page now.
func (r *Relay) Who() Approvers {
	if r.Current != nil {
		return r.Current()
	}
	return Approvers{r.App, r.Passkeys, r.AppEnds}
}

// over says whether the last day of the passkeys that name no page is over.
func (r *Relay) over(who Approvers) bool {
	return !who.AppEnds.IsZero() && !r.Now().Before(who.AppEnds)
}

// Counting are the passkeys of this person that count now, each one with the only address where it does.
func (r *Relay) Counting(person string) []passkey.Key {
	keys, app := r.keys(person), r.Who().App
	for i := range keys {
		keys[i].Page = cmp.Or(keys[i].Page, app)
	}
	return keys
}

// Pages are the addresses where this person can approve now, each one once. Without a passkey that counts, there are none.
func (r *Relay) Pages(person string) (all []string) {
	for _, k := range r.Counting(person) {
		if !slices.Contains(all, k.Page) {
			all = append(all, k.Page)
		}
	}
	return all
}

// known checks that this person signed the text of the change with a passkey that the relay knows.
func (r *Relay) known(s State, person string, signed passkey.Signed) error {
	who := r.Who()
	keys, this := r.keys(person), func(k passkey.Key) bool { return k.ID == signed.ID }
	i := slices.IndexFunc(keys, this)
	if i < 0 && person != "" && who.App != "" && slices.ContainsFunc(who.Passkeys[person], this) {
		return errors.New("the last day of this passkey is over")
	}
	if i < 0 {
		return errors.New("the relay doesn't know this passkey for this person")
	}
	sum := sha256.Sum256([]byte(s.Text()))
	return keys[i].Verify(cmp.Or(keys[i].Page, who.App), sum[:], signed)
}

// counts is known for a signature that the relay kept. It can be for an attempt before this one.
func (r *Relay) counts(s State, person string, signed passkey.Signed) error {
	err := r.known(s, person, signed)
	for err != nil && s.Tried > 0 {
		s.Tried--
		err = r.known(s, person, signed)
	}
	return err
}

// Page is what the page gets to know from the added check, or nil.
func (r *Relay) Page(s State) any {
	if r.Added == nil || r.Added.Page == nil {
		return nil
	}
	return r.Added.Page(s, func(person string, signed passkey.Signed) error { return r.counts(s, person, signed) })
}

// Sign starts a change after this person signed the hash of its text with their passkey.
func (r *Relay) Sign(ctx context.Context, id, person string, signed passkey.Signed) (State, error) {
	s, err := r.load(id)
	if err != nil {
		return s, err
	}
	if err := r.on(s.Device); err != nil {
		return s, err
	}
	if r.Here != nil && r.Here(s.Preview) {
		return s, errors.New("this change can only be approved at the relay's own computer")
	}
	if !r.Shows(s.Preview, person) {
		return s, errors.New("the relay doesn't know this passkey for this person")
	}
	if err := r.known(s, person, signed); err != nil {
		return s, err
	}
	hash, tried := s.Hash(), s.Tried // of the text that was signed
	if err := r.sameRules(s); err != nil {
		return s, err
	}
	if r.Added != nil && r.Added.Check != nil {
		start := false
		if err := r.alone(func() error {
			if s, err = r.load(id); err != nil {
				return err
			}
			if s.Hash() != hash {
				return errOther
			}
			if !r.waits(s) {
				return errors.New("this change doesn't wait any more. Nothing was done")
			}
			kept, ok, err := r.Added.Check(s, person, signed, func(person string, signed passkey.Signed) error { return r.counts(s, person, signed) })
			if err != nil {
				return err
			}
			s.Kept, s.Approver = kept, "passkey:"+person
			if err := r.record(s, "signed"); err != nil {
				return err
			}
			if s.Approver, start = "", ok; ok {
				s.Tried++ // before it starts, so that nobody can use these signatures again, whatever happens from here on
			}
			return r.save(s)
		}); err != nil || !start {
			return s, err
		}
	}
	return r.start(ctx, id, hash, "passkey:"+person, tried)
}

// Missing says who still has to sign a change that waits, as in Added. The error says why nobody can approve it now.
func (r *Relay) Missing(s State) (asker, another bool, err error) {
	if err := r.sameRules(s); err != nil {
		return false, false, err
	}
	if r.Added == nil || r.Added.Missing == nil {
		return true, false, nil
	}
	return r.Added.Missing(s, func(person string, signed passkey.Signed) error { return r.counts(s, person, signed) })
}

func (r *Relay) sameRules(s State) error {
	if !slices.Equal(s.Rules, r.rules(s.Preview)) {
		return errors.New("the settings of the relay changed since the preview. Prepare it again. Nothing was done")
	}
	return nil
}

// atRelay says whether the added check lets a command at the relay's own computer approve this change.
func (r *Relay) atRelay(id string) error {
	if r.Added == nil {
		return nil
	}
	if r.Added.Here == nil {
		return errors.New("this change can't be approved at the relay's own computer, only on the page. Nothing was done")
	}
	s, err := r.load(id)
	if err != nil {
		return err
	}
	return r.Added.Here(s)
}

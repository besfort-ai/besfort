// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package change lets a person approve one change of one rule on one device. It is off until an administrator
// makes the file changes.json. An AI client gets a tool that prepares a change, and the approval starts the rest.
package change

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/besfort-ai/relay/internal/audit"
	"github.com/besfort-ai/relay/internal/change/passkey"
	"github.com/besfort-ai/relay/internal/guard"
)

// The kinds of change. There are no others.
const (
	Comment = "comment" // of a rule. It changes no traffic
	Logging = "logging" // switched on for all sessions of a rule
	Status  = "status"  // of a rule, switched off
)

// kind is what a change may write.
type kind struct {
	wish     string   // the only value that somebody can ask for. Empty means a text of their own
	back     []string // what it can be before, and so what can be put back
	effect   string   // for the person who approves
	opposite string   // the effect of putting it back
	whole    bool     // it is put back only when nothing else in the rule changed either
}

var kinds = map[string]kind{
	Comment: {effect: "only the comment. No traffic changes", opposite: "only the comment. No traffic changes"},
	Logging: {wish: "all", back: []string{"utm", "disable"}, effect: "the firewall logs every session of this rule. That needs more space. No traffic changes",
		opposite: "the firewall logs less of this rule, or nothing. No traffic changes"},
	Status: {wish: "disable", back: []string{"enable"}, effect: "THIS CHANGES TRAFFIC. The rule no longer allows or denies anything. The rules below it decide, and connections can break",
		opposite: "THIS CHANGES TRAFFIC. The rule allows or denies again what it says, before the rules below it", whole: true},
}

const (
	valid    = 5 * time.Minute  // how long a preview can be approved
	toWrite  = 30 * time.Second // how long after the start the change may still be sent
	settled  = 2 * time.Minute  // after this, nothing of a started change can still be under way
	longest  = 1023             // bytes of a comment in FortiOS
	maxState = 64 << 10
	maxKept  = 2 << 10 // bytes of one answer in the record
)

// Where a change can be. Only Prepared can be approved.
const (
	Prepared  = "prepared"
	Started   = "started" // approved, and nobody knows the end yet
	Done      = "done"
	NotDone   = "not done"
	Different = "different" // the rule is neither as before nor as approved
)

// Rule is one rule as the device sent it just now.
type Rule struct {
	Name   string
	Values map[string]string // for each kind, what it is now. A kind that the device didn't send is missing
	Names  map[string]string // for each kind, its field in Fields
	Fields map[string]any    // all of it, so that a change of anything is seen
	Waits  bool              // what is saved is not what the device does
	Blind  []string          // the kinds of which the device never shows whether it does what it saved
}

// Exchange is one request of a change and its answer, word for word. The key is not in it.
type Exchange struct {
	Method string `json:"method"`
	Path   string `json:"path"`
	Sent   string `json:"sent"`
	Status int    `json:"status,omitempty"` // 0 without an answer
	Answer string `json:"answer,omitempty"`
}

// Device is one device with a key that may change it.
type Device interface {
	Name() string
	Rule(ctx context.Context, id string) (Rule, error)
	// Check says what a person has to know before this change. An error means that it must not be done. mine are the
	// rules that the relay changed itself so lately that the device can still show their old state.
	Check(ctx context.Context, id, kind, value string, mine []string) (notes []string, err error)
	// Backup is what the device says about its rules now, for the file that the relay keeps.
	Backup(ctx context.Context, id string) ([]byte, error)
	// Set sends one field of one rule, once, and returns everything that went over the line.
	Set(ctx context.Context, id, kind, value string) ([]Exchange, error)
	// Reverts says whether the relay takes a change back by itself, once, when it can't see afterwards how it ended.
	Reverts() bool
	// Slow is how long after a change Waits can still be about the time before it.
	Slow() time.Duration
}

// ErrRefused is an answer of the device that it did not do it. After every other error nobody knows.
var ErrRefused = errors.New("the device refused the change")

// Preview is what a person approves. The relay makes and keeps it.
type Preview struct {
	ID         string      `json:"id"`
	Relay      string      `json:"relay"`
	Device     string      `json:"device"`
	Kind       string      `json:"kind"`
	Rule       string      `json:"rule"` // its number or ID on the device
	RuleName   string      `json:"rule_name"`
	Before     string      `json:"before"`
	After      string      `json:"after"`
	RuleSHA256 string      `json:"rule_sha256"`
	TakesBack  string      `json:"takes_back,omitempty"` // the change that this one undoes
	Finding    string      `json:"finding,omitempty"`    // the check whose finding this change is for
	Notes      []string    `json:"notes,omitempty"`
	For        audit.Party `json:"for"`
	Made       time.Time   `json:"made"`
	Until      time.Time   `json:"until"`
}

// Text is what the person reads, and what the approval is about, word for word.
func (p Preview) Text() string {
	var b strings.Builder
	line := func(name, value string) { fmt.Fprintf(&b, "%-10s%s\n", name+":", value) }
	line("Relay", strconv.Quote(p.Relay))
	line("Device", strconv.Quote(p.Device))
	line("Change", "the "+p.Kind+" of one rule")
	effect := kinds[p.Kind].effect
	if p.TakesBack != "" {
		effect = kinds[p.Kind].opposite
	}
	line("Effect", effect)
	line("Rule", p.Rule+" "+strconv.Quote(p.RuleName))
	line("Before", strconv.Quote(p.Before))
	line("After", strconv.Quote(p.After))
	if p.TakesBack != "" {
		line("Undoes", p.TakesBack)
	}
	if p.Finding != "" {
		line("Finding", p.Finding+". The relay looks afterwards whether it is gone")
	}
	for _, n := range p.Notes {
		line("Know", n)
	}
	stays := "It stays until this change is undone or another one follows on this device"
	if p.TakesBack != "" {
		stays = "It goes when this is done"
	}
	line("Backup", "right before the change, in a file at the relay. Without it, nothing is sent. "+stays)
	line("Asked by", strconv.Quote(p.For.Name)+" "+strconv.Quote(p.For.ID))
	line("Valid to", p.Until.UTC().Format(time.RFC3339))
	line("Rule now", p.RuleSHA256)
	line("Number", p.ID)
	return b.String()
}

// Hash is the SHA-256 of the text.
func (p Preview) Hash() string { return hash([]byte(p.Text())) }

// State is a preview and what became of it.
type State struct {
	Preview
	Where    string    `json:"where"`
	Why      string    `json:"why,omitempty"`
	Approver string    `json:"approver,omitempty"`
	At       time.Time `json:"at,omitzero"`    // when it was approved
	Turn     int       `json:"turn,omitempty"` // it began after all with a smaller one, whatever the clock says
	Opened   bool      `json:"opened,omitempty"`
	Sent     time.Time `json:"sent,omitzero"`    // the last time that something went to the device
	InUse    string    `json:"in_use,omitempty"` // whether the device really does what is saved, once it shows that

	Backup    string     `json:"backup_sha256,omitempty"`
	Removed   time.Time  `json:"backup_removed,omitzero"` // when the backup went
	Exchanges []Exchange `json:"exchanges,omitempty"`
	Gone      string     `json:"finding_gone,omitempty"` // yes, no or not known
}

// Relay keeps the changes of one relay in a folder.
type Relay struct {
	Name    string
	Version string
	Dir     string
	Log     *audit.Log
	Devices map[string]Device
	// Hides says whether a setting keeps the comments of this device in the relay.
	Hides func(device string) bool
	Now   func() time.Time
	// Finds are the IDs of the checks that find something in this rule now.
	Finds func(ctx context.Context, device, rule string) ([]string, error)

	// App is the address of the pages where a person can approve, and Passkeys who can. Both can be empty.
	App      string
	Passkeys map[string][]passkey.Key // by the ID of the person

	mu    sync.Mutex   // the lock of the file is for other programs
	files sync.RWMutex // Windows doesn't replace a file that somebody reads
}

// Wish is what an AI client asks for.
type Wish struct {
	Device string
	Kind   string
	Rule   string
	After  string // the new comment. For the other kinds it stays empty
	// Finding is the ID of a check, when the change is for one of its findings.
	Finding string
	For     audit.Party
}

// Prepare reads the rule and makes a preview. It changes nothing on the device. An open preview for the same person and
// device ends with it.
func (r *Relay) Prepare(ctx context.Context, w Wish) (Preview, error) { return r.prepare(ctx, w, nil) }

// TakeBack makes the preview that puts the old value back, as long as the rule still has the value that we wrote.
func (r *Relay) TakeBack(ctx context.Context, id string, who audit.Party) (Preview, error) {
	s, err := r.load(id)
	if err != nil {
		return Preview{}, err
	}
	if s.Where != Done {
		return Preview{}, fmt.Errorf("change %s is %s, so there is nothing to take back", id, s.Where)
	}
	return r.prepare(ctx, Wish{Device: s.Device, Kind: s.Kind, Rule: s.Rule, After: s.Before, For: who}, &s)
}

func (r *Relay) prepare(ctx context.Context, w Wish, undo *State) (Preview, error) {
	d := r.Devices[w.Device]
	if d == nil {
		return Preview{}, errors.New("no change is allowed on this device")
	}
	if w.For.ID == "" {
		return Preview{}, errors.New("nobody knows which person asks for this change")
	}
	k, ok := kinds[w.Kind]
	switch {
	case !ok:
		return Preview{}, errors.New("the relay knows no such change")
	case k.wish == "": // a text
	case undo == nil && w.After != "":
		return Preview{}, fmt.Errorf("the relay takes no value for the %s", w.Kind)
	case undo == nil:
		w.After = k.wish
	}
	if w.Kind == Comment && r.hides(w.Device) {
		return Preview{}, errors.New("a setting keeps the comments of this device in the relay, so they can't be changed here")
	}
	if err := shown(ctx, w.After); err != nil {
		return Preview{}, fmt.Errorf("the new %s: %w", w.Kind, err)
	}
	rule, err := d.Rule(ctx, w.Rule)
	if err != nil {
		return Preview{}, err
	}
	before, ok := rule.Values[w.Kind]
	if !ok {
		return Preview{}, fmt.Errorf("the device did not say what the %s of this rule is", w.Kind)
	}
	if err := shown(ctx, before); err != nil {
		return Preview{}, fmt.Errorf("the %s as it is now: %w", w.Kind, err)
	}
	switch {
	case undo != nil && before != undo.After:
		return Preview{}, fmt.Errorf("the rule no longer has the %s that this change wrote. Somebody changed it since, so it stays", w.Kind)
	case before == w.After:
		return Preview{}, fmt.Errorf("the %s of this rule is like this already", w.Kind)
	case undo == nil && k.wish != "" && !slices.Contains(k.back, before):
		return Preview{}, fmt.Errorf("the %s of this rule is a word that the relay doesn't know", w.Kind)
	}
	if undo != nil && k.whole {
		// Or a rule that somebody opened wide while it was off would be on again.
		if as, err := with(rule, w.Kind, undo.Before); err != nil || as != undo.RuleSHA256 {
			return Preview{}, errors.New("something else in this rule changed since. So switch it on again on the device itself, after a look at it")
		}
	}
	mine, err := r.mine(d)
	if err != nil {
		return Preview{}, err
	}
	notes, err := d.Check(ctx, w.Rule, w.Kind, w.After, mine)
	if err != nil {
		return Preview{}, err
	}
	if w.Finding != "" {
		if r.Finds == nil {
			return Preview{}, errors.New("the relay has no review for this device")
		}
		found, err := r.Finds(ctx, w.Device, w.Rule)
		if err != nil {
			return Preview{}, fmt.Errorf("the review could not look at this rule: %w", err)
		}
		if !slices.Contains(found, w.Finding) {
			return Preview{}, errors.New("the review has no such finding for this rule now")
		}
	}
	name := rule.Name
	if shown(ctx, name) != nil || r.hides(w.Device) {
		name = "(name not shown)"
	}
	sum, err := sumOf(rule.Fields)
	if err != nil {
		return Preview{}, err
	}
	now := r.Now().UTC().Truncate(time.Second)
	p := Preview{ID: rand.Text(), Relay: r.Name, Device: w.Device, Kind: w.Kind, Rule: w.Rule, RuleName: name, Before: before, After: w.After, RuleSHA256: sum, Finding: w.Finding, Notes: notes, For: w.For, Made: now, Until: now.Add(valid)}
	if undo != nil {
		p.TakesBack = undo.ID
	}
	return p, r.alone(func() error {
		if err := r.endOthers(p); err != nil {
			return err
		}
		return r.save(State{Preview: p, Where: Prepared})
	})
}

// hides is also true when nobody said.
func (r *Relay) hides(device string) bool { return r.Hides == nil || r.Hides(device) }

// unseen says whether nobody sees this character. Some of them are letters for Go, such as U+3164.
func unseen(c rune) bool {
	return !unicode.IsPrint(c) || unicode.Is(unicode.Other_Default_Ignorable_Code_Point, c)
}

// shown refuses a text that is too long, has a line end or a character that isn't printed, or holds something that the
// relay takes out. The error doesn't hold the text.
func shown(ctx context.Context, s string) error {
	switch clean, reason := guard.Text(ctx, s); {
	case len(s) > longest:
		return fmt.Errorf("it is longer than %d bytes", longest)
	case !utf8.ValidString(s) || strings.ContainsFunc(s, unseen):
		return errors.New("it holds a line end or a character that can't be shown")
	case reason != "" || clean != s:
		return errors.New("it holds something that the relay does not show, such as a password")
	}
	return nil
}

// Approve starts a change. hash is of the text that the person approved. The caller made sure who that is.
func (r *Relay) Approve(ctx context.Context, id, hash, approver string) (State, error) {
	s, err := r.approve(ctx, id, hash, approver)
	_ = r.alone(r.tidy) // when it fails, Finish tries again. It says nothing about the change
	return s, err
}

func (r *Relay) approve(ctx context.Context, id, hash, approver string) (State, error) {
	s, err := r.load(id)
	if err != nil {
		return s, err
	}
	now := r.Now()
	switch {
	case s.Where != Prepared:
		return s, fmt.Errorf("this change can't be approved: it is %s", s.Where)
	case hash != s.Hash():
		return s, errors.New("what was approved is not what the relay prepared. Nothing was done")
	case approver == "":
		return s, errors.New("nobody approved this change")
	case now.After(s.Until) || now.Before(s.Made.Add(-time.Second)):
		return s, errors.New("this preview is no longer valid. Nothing was done")
	}
	d := r.Devices[s.Device]
	if d == nil {
		return s, errors.New("no change is allowed on this device any more. Nothing was done")
	}
	if s.Kind == Comment && r.hides(s.Device) {
		return s, errors.New("a setting now keeps the comments of this device in the relay. Nothing was done")
	}
	// Two people can each hold a preview for the same device. The second one waits until the first has an end: it could take
	// back what the first one did.
	if err := r.alone(func() error {
		all, err := r.all()
		if err != nil {
			return err
		}
		if err := oneAtATime(all, s.Preview); err != nil {
			return err
		}
		if err := r.claim(id); err != nil {
			return err
		}
		for _, o := range all {
			s.Turn = max(s.Turn, o.Turn+1)
		}
		s.Where, s.Approver, s.At = Started, approver, now.UTC()
		if err := r.save(s); err != nil { // it is claimed and never starts again
			return fmt.Errorf("the relay could not write down that this change starts, so nothing was done. Prepare it again: %w", err)
		}
		return nil
	}); err != nil {
		return s, err
	}
	// From here on, nobody can stop it halfway.
	ctx, stop := context.WithTimeout(context.WithoutCancel(ctx), settled/2)
	defer stop()

	rule, err := d.Rule(ctx, s.Rule)
	if err != nil {
		return r.end(ctx, s, NotDone, "The rule could not be read again: "+text(err)+".")
	}
	if sum, err := sumOf(rule.Fields); err != nil || sum != s.RuleSHA256 {
		return r.end(ctx, s, NotDone, "This rule was changed since the preview.")
	}
	mine, err := r.mine(d)
	if err != nil {
		return r.end(ctx, s, NotDone, "The earlier changes could not be read.")
	}
	if notes, err := d.Check(ctx, s.Rule, s.Kind, s.After, mine); err != nil {
		return r.end(ctx, s, NotDone, "It can't be done any more: "+text(err)+".")
	} else if !slices.Equal(notes, s.Notes) {
		return r.end(ctx, s, NotDone, "Something else on the device changed since the preview.")
	}
	if s.Backup, err = r.backup(ctx, d, s); err != nil {
		return r.end(ctx, s, NotDone, "There is no backup, so nothing was sent: "+text(err)+".")
	}
	s.Opened = true
	if err := r.save(s); err != nil {
		return s, err
	}
	if err := r.record(s, "opened"); err != nil {
		return r.end(ctx, s, NotDone, "The record could not be written.")
	}
	if gone := r.Now().Sub(s.At); gone < 0 || gone > toWrite {
		return r.end(ctx, s, NotDone, "It took too long before the change could be sent.")
	}
	went, sent := d.Set(ctx, s.Rule, s.Kind, s.After)
	s.Exchanges, s.Sent = clean(ctx, went), r.Now().UTC()
	kept := r.save(s)
	refused := errors.Is(sent, ErrRefused)
	where, err := r.look(ctx, d, s, sent == nil || refused)
	switch {
	case err == nil && where == Done && !refused:
		return r.end(ctx, s, Done, "")
	case err == nil && where == NotDone && refused:
		return r.end(ctx, s, NotDone, "The device refused it.")
	case err == nil && where == Different:
		return r.end(ctx, s, Different, "")
	case !d.Reverts():
		return s, kept // it can still arrive, and Finish looks again
	}
	// Nobody knows how it ended, and perhaps it closed the relay's own way in.
	ctx, stop = context.WithTimeout(context.WithoutCancel(ctx), settled/3)
	defer stop()
	went, sent = d.Set(ctx, s.Rule, s.Kind, s.Before)
	s.Exchanges, s.Sent = append(s.Exchanges, clean(ctx, went)...), r.Now().UTC()
	s.Why = "The relay could not see how the change ended and tried once to take it back."
	kept = r.save(s)
	if where, err := r.look(ctx, d, s, sent == nil); err == nil && where != Done {
		return r.end(ctx, s, where, s.Why)
	}
	return s, kept
}

// mine are the rules that this relay changed so lately that the device can still show their old state.
func (r *Relay) mine(d Device) (rules []string, err error) {
	all, err := r.all()
	for _, s := range all {
		if s.Device == d.Name() && !s.Sent.IsZero() && r.Now().Sub(s.Sent) < d.Slow() {
			rules = append(rules, s.Rule)
		}
	}
	return rules, err
}

// clean leaves out of the answers what the relay never shows, and says so. The answers that a change gets are short.
func clean(ctx context.Context, all []Exchange) []Exchange {
	for i, e := range all {
		if t, reason := guard.Text(ctx, e.Answer); len(e.Answer) > maxKept || !utf8.ValidString(e.Answer) || reason != "" || t != e.Answer {
			all[i].Answer = fmt.Sprintf("(not kept: %d bytes, SHA-256 %s)", len(e.Answer), hash([]byte(e.Answer)))
		}
	}
	return all
}

// backup writes what the device says now into a file of the relay's own user, and returns its SHA-256.
func (r *Relay) backup(ctx context.Context, d Device, s State) (string, error) {
	b, err := d.Backup(ctx, s.Rule)
	if err != nil {
		return "", err
	}
	if len(b) == 0 {
		return "", errors.New("the device sent nothing")
	}
	if err := os.MkdirAll(filepath.Join(r.Dir, "backups"), 0o700); err != nil {
		return "", err
	}
	f, err := os.OpenFile(r.BackupFile(s.ID), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", err
	}
	_, err = f.Write(b)
	return hash(b), errors.Join(err, f.Sync(), f.Close(), syncDir(filepath.Join(r.Dir, "backups")))
}

// BackupFile is where the backup of this change is, as long as it stays.
func (r *Relay) BackupFile(id string) string { return filepath.Join(r.Dir, "backups", id+".json") }

// tidy removes every backup but the one that undoes the last change of a device. While a change of the device has no end,
// all of them stay. The change that began and did nothing leaves none, and the one before it keeps its own. When taking a
// change back ended as different, somebody has to look at the device: then the backup of that change stays as well, until a
// later one is done.
func (r *Relay) tidy() error {
	all, err := r.all()
	if err != nil {
		return err
	}
	open, last, done := map[string]bool{}, map[string]State{}, map[string]int{}
	for _, s := range all {
		switch s.Where {
		case Started:
			open[s.Device] = true
		case Done, Different:
			if s.Turn > last[s.Device].Turn {
				last[s.Device] = s
			}
			if s.Where == Done {
				done[s.Device] = max(done[s.Device], s.Turn)
			}
		}
	}
	half := map[string]bool{}
	for _, s := range all {
		if s.Where == Different && s.TakesBack != "" && s.Turn > done[s.Device] {
			half[s.TakesBack] = true
		}
	}
	var bad []error
	for _, s := range all {
		undoes := s.ID == last[s.Device].ID && (s.TakesBack == "" || s.Where != Done)
		if s.Where == Prepared || open[s.Device] || undoes || half[s.ID] || !s.Removed.IsZero() {
			continue
		}
		// A stop can come between any two of these steps. So a file that is gone already gets its line in the record, too.
		err := os.Remove(r.BackupFile(s.ID))
		if errors.Is(err, os.ErrNotExist) {
			if err = nil; s.Backup == "" {
				continue
			}
		}
		if err == nil {
			err = syncDir(filepath.Join(r.Dir, "backups"))
		}
		if err == nil {
			s.Removed = r.Now().UTC()
			gone := s
			gone.Exchanges, gone.Why = nil, ""
			err = r.record(gone, "backup removed")
		}
		if err == nil {
			err = r.save(s)
		}
		if err != nil {
			bad = append(bad, fmt.Errorf("the backup of change %s: %w", s.ID, err))
		}
	}
	return errors.Join(bad...)
}

// Sign starts a change after the person who asked for it signed the hash of its text with their passkey. A rule
// is only switched off, or on again, at the relay's own computer.
func (r *Relay) Sign(ctx context.Context, id string, signed passkey.Signed) (State, error) {
	s, err := r.load(id)
	if err != nil {
		return s, err
	}
	if s.Kind == Status {
		return s, errors.New("this change can only be approved at the relay's own computer")
	}
	keys := r.Passkeys[s.For.ID]
	i := slices.IndexFunc(keys, func(k passkey.Key) bool { return k.ID == signed.ID })
	if s.For.ID == "" || r.App == "" || i < 0 {
		return s, errors.New("the relay doesn't know this passkey for the person who asked")
	}
	sum := sha256.Sum256([]byte(s.Text()))
	if err := keys[i].Verify(r.App, sum[:], signed); err != nil {
		return s, err
	}
	return r.Approve(ctx, id, hex.EncodeToString(sum[:]), "passkey:"+s.For.ID)
}

// Finish looks at the changes that began and have no end, for example after the computer stopped. It sends nothing.
func (r *Relay) Finish(ctx context.Context) error {
	// Two that look at the same time would both write the end.
	return r.alone(func() error { return errors.Join(r.finish(ctx), r.tidy()) })
}

// alone runs do while no other call and no other relay program does something here.
func (r *Relay) alone(do func() error) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := os.MkdirAll(r.Dir, 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(r.Dir, "lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	return errors.Join(audit.Alone(f, do), f.Close())
}

func (r *Relay) finish(ctx context.Context) error {
	all, err := r.all()
	if err != nil {
		return err
	}
	var bad []error
	for _, s := range all {
		switch _, claimed := os.Stat(r.path(s.ID, used)); {
		case s.Where == Done && s.InUse == "" && r.Devices[s.Device] != nil && r.Devices[s.Device].Slow() > 0 && r.Now().Sub(s.Sent) >= r.Devices[s.Device].Slow():
			if err := r.use(ctx, r.Devices[s.Device], s, all); err != nil {
				bad = append(bad, fmt.Errorf("change %s: %w", s.ID, err))
			}
		case s.Where == Started && r.Now().Sub(s.At) > settled:
			d := r.Devices[s.Device]
			if d == nil {
				bad = append(bad, fmt.Errorf("change %s has no end, and its device is not in the config", s.ID))
				continue
			}
			if r.Now().Sub(s.Sent) < d.Slow() {
				continue
			}
			where, err := r.look(ctx, d, s, false)
			if err != nil {
				bad = append(bad, fmt.Errorf("change %s: %w", s.ID, err))
				continue
			}
			if _, err := r.end(ctx, s, where, strings.TrimSpace(s.Why+" The relay looked at the rule afterwards.")); err != nil {
				bad = append(bad, err)
			}
		case s.Where == Prepared && claimed == nil && r.Now().Sub(s.Made) > valid+settled:
			// It stopped between the approval and the first line about it, so nothing was sent.
			if _, err := r.end(ctx, s, NotDone, "The relay stopped before it began."); err != nil {
				bad = append(bad, err)
			}
		}
	}
	return errors.Join(bad...)
}

// use says once, when the device can show it, whether it does what a finished change saved.
func (r *Relay) use(ctx context.Context, d Device, s State, all []State) error {
	s.InUse = "not known, because this rule was changed again"
	if !slices.ContainsFunc(all, func(o State) bool { return o.Device == s.Device && o.Rule == s.Rule && o.Sent.After(s.Sent) }) {
		rule, err := d.Rule(ctx, s.Rule)
		if err != nil {
			return err
		}
		switch {
		case rule.Values[s.Kind] != s.After: // somebody else changed it
		case slices.Contains(rule.Blind, s.Kind):
			s.InUse = "not known, because the device doesn't show it"
		case rule.Waits:
			s.InUse = "no"
		default:
			s.InUse = "yes"
		}
	}
	if err := r.record(s, "looked again"); err != nil {
		return err
	}
	return r.save(s)
}

// look compares the rule with the preview. sure means that the device answered the change and said that it does it now.
func (r *Relay) look(ctx context.Context, d Device, s State, sure bool) (string, error) {
	if !sure && r.Now().Sub(s.Sent) < d.Slow() {
		return "", errors.New("the device can still show the time before the change")
	}
	rule, err := d.Rule(ctx, s.Rule)
	if err != nil {
		return "", err
	}
	now, err := sumOf(rule.Fields)
	if err != nil {
		return "", err
	}
	if rule.Waits && !sure {
		return "", errors.New("the device saved something else than it does")
	}
	if !sure && slices.Contains(rule.Blind, s.Kind) {
		return Different, nil // what is saved doesn't say what the device does
	}
	if now == s.RuleSHA256 {
		return NotDone, nil
	}
	if rule.Values[s.Kind] != s.After {
		return Different, nil
	}
	// Everything else has to be as before.
	if as, err := with(rule, s.Kind, s.Before); err != nil || as != s.RuleSHA256 {
		return Different, err
	}
	return Done, nil
}

// with is the hash of the rule as if this kind had another value.
func with(rule Rule, kind, value string) (string, error) {
	fields := maps.Clone(rule.Fields)
	fields[rule.Names[kind]] = value
	return sumOf(fields)
}

// end writes the last record and then the state. Without the record, the change keeps its open end, and Finish tries again.
func (r *Relay) end(ctx context.Context, s State, where, why string) (State, error) {
	last := s
	last.Where, last.Why = where, why
	if s.Finding != "" && where == Done {
		last.Gone = "not known"
		if found, err := r.Finds(ctx, s.Device, s.Rule); err == nil {
			last.Gone = "yes"
			if slices.Contains(found, s.Finding) {
				last.Gone = "no"
			}
		}
	}
	if err := r.record(last, where); err != nil {
		return s, fmt.Errorf("the end of change %s could not be recorded: %w", s.ID, err)
	}
	return last, r.save(last)
}

func (r *Relay) record(s State, what string) error {
	args, err := json.Marshal(map[string]any{"change": s.ID, "rule": s.Rule, "kind": s.Kind, "before": s.Before, "after": s.After,
		"rule_sha256": s.RuleSHA256, "approved": s.Hash(), "approver": s.Approver, "state": what, "takes_back": s.TakesBack,
		"finding": s.Finding, "finding_gone": s.Gone, "in_use": s.InUse, "backup_sha256": s.Backup, "exchanges": s.Exchanges})
	if err != nil {
		return err
	}
	outcome := audit.OK
	if what == NotDone || what == Different {
		outcome = audit.Failed
	}
	_, err = r.Log.Append(audit.Event{Time: r.Now(), RelayVersion: r.Version, Client: "approval", Person: &s.For, Tool: "change_rule", Access: "write",
		Args: args, Device: s.Device, Decision: audit.Allowed, Outcome: outcome, Error: s.Why})
	return err
}

func text(err error) string {
	s, _ := guard.Error(err)
	return s
}

// State says what became of a change.
func (r *Relay) State(id string) (State, error) {
	s, err := r.load(id)
	if err == nil && s.Where == Prepared && r.Now().After(s.Until) {
		s.Where, s.Why = NotDone, "Nobody approved it in time."
	}
	return s, err
}

// Open are the previews that can still be approved, the oldest first.
func (r *Relay) Open() (open []State, err error) {
	all, err := r.all()
	for _, s := range all {
		if s.Where == Prepared && !r.Now().After(s.Until) {
			open = append(open, s)
		}
	}
	slices.SortFunc(open, func(a, b State) int { return a.Made.Compare(b.Made) })
	return open, err
}

const used = ".used"

var isID = regexp.MustCompile(`^[A-Z2-7]{26}$`)

func (r *Relay) path(id, end string) string { return filepath.Join(r.Dir, id+end) }

// claim makes sure that a preview is used once, by one program, also after a restart.
func (r *Relay) claim(id string) error {
	f, err := os.OpenFile(r.path(id, used), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if errors.Is(err, os.ErrExist) {
		return errors.New("this approval was used already")
	}
	if err != nil {
		return err
	}
	return errors.Join(f.Sync(), f.Close(), syncDir(r.Dir))
}

func (r *Relay) load(id string) (s State, err error) {
	if !isID.MatchString(id) {
		return s, errors.New("there is no change with this number")
	}
	r.files.RLock()
	b, err := os.ReadFile(r.path(id, ".json"))
	r.files.RUnlock()
	if errors.Is(err, os.ErrNotExist) {
		return s, errors.New("there is no change with this number")
	}
	if err != nil {
		return s, err
	}
	if len(b) > maxState || json.Unmarshal(b, &s) != nil || s.ID != id {
		return s, fmt.Errorf("the file of change %s can't be read", id)
	}
	return s, nil
}

// save replaces the file as a whole, so that a stop never leaves half of it.
func (r *Relay) save(s State) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(r.Dir, 0o700); err != nil {
		return err
	}
	r.files.Lock()
	defer r.files.Unlock()
	return write(r.Dir, r.path(s.ID, ".json"), b)
}

func write(dir, path string, b []byte) error {
	f, err := os.CreateTemp(dir, "new-*")
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err = errors.Join(err, f.Sync(), f.Close()); err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		return errors.Join(err, os.Remove(f.Name()))
	}
	return syncDir(dir)
}

func (r *Relay) all() (all []State, err error) {
	files, err := filepath.Glob(filepath.Join(r.Dir, "*.json"))
	if err != nil {
		return nil, err
	}
	for _, f := range files {
		s, err := r.load(strings.TrimSuffix(filepath.Base(f), ".json"))
		if err != nil {
			return nil, err
		}
		all = append(all, s)
	}
	return all, nil
}

// endOthers ends the open preview of the same person for the same device. While a change of the device has no end,
// there is no new one.
func (r *Relay) endOthers(p Preview) error {
	all, err := r.all()
	if err != nil {
		return err
	}
	if err := oneAtATime(all, p); err != nil {
		return err
	}
	for _, s := range all {
		if s.Device != p.Device {
			continue
		}
		if s.Where == Prepared && s.For.ID == p.For.ID && r.claim(s.ID) == nil {
			s.Where, s.Why = NotDone, "A newer change took its place."
			if err := r.save(s); err != nil {
				return err
			}
		}
	}
	return nil
}

// oneAtATime refuses a second change of a device while the first one has no end.
func oneAtATime(all []State, p Preview) error {
	for _, s := range all {
		if s.Where == Started && s.Device == p.Device {
			return fmt.Errorf("nobody knows yet how change %s of this device ended", s.ID)
		}
	}
	return nil
}

func hash(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// sumOf is the same for the same fields, in whatever order the device sends them.
func sumOf(fields map[string]any) (string, error) {
	b, err := json.Marshal(fields)
	return hash(b), err
}

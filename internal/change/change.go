// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package change lets a person approve one change on one device. It is off until an administrator
// makes the file changes.json. An AI client gets a tool that prepares a change, and the approval starts the rest.
package change

import (
	"bytes"
	"cmp"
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

	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/change/passkey"
	"github.com/besfort-ai/besfort/internal/guard"
)

// The kinds that an AI client can ask for by one word. Each is one field of a rule.
const (
	Comment = "comment" // of a rule. It changes no traffic
	Logging = "logging" // switched on for all sessions of a rule
	Status  = "status"  // of a rule, switched off
)

// RuleObject is a firewall rule.
const RuleObject = "rule"

// kind is what an AI client can ask for by one word.
type kind struct {
	wish string   // the only value. Empty means a text of their own
	back []string // what it can be before
}

var kinds = map[string]kind{
	Comment: {},
	Logging: {wish: "all", back: []string{"utm", "disable"}},
	Status:  {wish: "disable", back: []string{"enable"}},
}

const (
	valid    = 24 * time.Hour   // how long a preview can be approved
	toWrite  = 30 * time.Second // how long after the start the change may still be sent
	settled  = 2 * time.Minute  // after this, nothing of a started change can still be under way
	longest  = 1023             // bytes of a comment in FortiOS
	maxState = 4 << 20          // with the numbers of all rules, and the whole of one that was deleted
	maxKept  = 2 << 10          // bytes of one answer in the record
)

// Where a change can be. Only Prepared can be approved.
const (
	Prepared  = "prepared"
	Started   = "started" // approved, and nobody knows the end yet
	Done      = "done"
	NotDone   = "not done"
	part      = "part"      // some steps are done and others are not. No change ends like this
	Different = "different" // the device is neither as before nor as approved
	// TakenBack is Done, and a later change undid it. Only State says it, no file does.
	TakenBack = "taken back"
)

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
	Table() Table
	// List reads all objects of a kind, in their order.
	List(ctx context.Context, object string) ([]Thing, error)
	// RuleNames are the names of all firewall rules on the device, also of those that List leaves out.
	RuleNames(ctx context.Context) ([]RuleName, error)
	Read(ctx context.Context, object, id string) (Thing, error)
	// Place turns the place that somebody asked for into the ID of the object that comes right after it. An error means
	// that the device can't put it there. all is the list as it is now.
	Place(s Step, all []Thing) (next string, err error)
	// Check says what a person has to know before these steps. An error means that they must not be done. mine are the
	// objects that the relay changed itself so lately that the device can still show their old state.
	Check(ctx context.Context, steps []Step, mine []string) (notes []string, err error)
	// Uses are the objects that the rules of these steps use, and the rules that use an object of these steps, as they are on
	// the device now. What the steps themselves add isn't in it.
	Uses(ctx context.Context, steps []Step) ([]Use, error)
	// Backup is what the device says now about what these steps touch, for the file that the relay keeps.
	Backup(ctx context.Context, steps []Step) ([]byte, error)
	// Do sends one step, once, and returns everything that went over the line. For add, id is the new one, if the device
	// said it.
	Do(ctx context.Context, step Step) (id string, went []Exchange, err error)
	// Load puts what these steps saved into use, once after the last one. A device that does so by itself sends nothing.
	Load(ctx context.Context, steps []Step) ([]Exchange, error)
	// Reverts says whether the relay takes a change back by itself, once, when it can't see afterwards how it ended.
	Reverts() bool
	// Slow is how long after a change Waits can still be about the time before it.
	Slow() time.Duration
}

// RuleName is the name of a firewall rule and the number or ID that it has on the device.
type RuleName struct {
	ID, Name string
	Fixed    bool // the relay can't change this rule
}

// Use is something that a change relies on without touching it.
type Use struct {
	Kind string `json:"kind"` // such as "address"
	Name string `json:"name"`
	// Inside is a hash of all that is in it. It is empty when the relay can't read that.
	Inside string `json:"sha256,omitempty"`
}

func (u Use) String() string { return u.Kind + " " + strconv.Quote(u.Name) }

// ErrRefused is an answer of the device that it did not do it. After every other error nobody knows.
var ErrRefused = errors.New("the device refused the change")

// ErrNotLoaded is an answer of the device that it does not put into use what it saved before.
var ErrNotLoaded = errors.New("the device refused to put the saved change into use")

// RefusedError is an ErrRefused that names the fields, in the words of the relay.
type RefusedError struct{ Fields []string }

func (e *RefusedError) Error() string {
	return "The device refused it. It does not take this: " + strings.Join(e.Fields, ", ") + "."
}

// Is says that this is an ErrRefused.
func (e *RefusedError) Is(other error) bool { return other == ErrRefused }

// KeptError is an ErrRefused to delete an object that has to stay. Either the relay did not ask the device, because something uses the
// object or because nobody can tell, or the device refused because something uses it. This changes no traffic. So when the relay
// takes a change back by itself, the other steps still go out.
type KeptError struct{ Err error }

func (e *KeptError) Error() string { return e.Err.Error() }

func (e *KeptError) Unwrap() error { return e.Err }

// Is says that this is an ErrRefused.
func (e *KeptError) Is(other error) bool { return other == ErrRefused }

// WithdrawnError is an ErrRefused by the relay itself: it looked at what the device made of a step, and took that step back.
type WithdrawnError struct{ Why string }

func (e *WithdrawnError) Error() string { return e.Why }

// Is says that this is an ErrRefused.
func (e *WithdrawnError) Is(other error) bool { return other == ErrRefused }

// InUseError says that an object can't be deleted, and what still uses it.
type InUseError struct {
	Object, ID string
	By         []string // such as "rule 7"
}

func (e *InUseError) Error() string {
	if IsSetting(e.Object) {
		return "this entry of " + e.Object + " is still in use: " + Listed(e.By)
	}
	return "this " + e.Object + " is still in use: " + strings.Join(e.By, ", ")
}

// Preview is what a person approves. The relay makes and keeps it.
type Preview struct {
	ID      string `json:"id"`
	Relay   string `json:"relay"`
	RelayID string `json:"relay_id,omitempty"` // two relays can have the same name
	Device  string `json:"device"`
	Kind    string `json:"kind,omitempty"` // when somebody asked for it by this word
	Steps   []Step `json:"steps"`
	// Order is a hash for each object whose list this change touches: which ones there are, and in which order.
	Order     map[string]string `json:"order,omitempty"`
	TakesBack string            `json:"takes_back,omitempty"` // the change that this one undoes
	Stays     []string          `json:"stays,omitempty"`      // what that change added and something else uses by now
	Finding   string            `json:"finding,omitempty"`    // the check whose finding this change is for
	// Uses is what the change relies on, as it was at the preview.
	Uses  []Use       `json:"uses"`
	Notes []string    `json:"notes,omitempty"`
	Rules []string    `json:"rules,omitempty"` // of a check that this build adds
	For   audit.Party `json:"for"`
	Made  time.Time   `json:"made"`
	Until time.Time   `json:"until"`
	// Tried is how often enough people signed this change and it did not start. It is a part of the text, so a signature is for
	// one attempt only.
	Tried int `json:"tried,omitempty"`
}

// Text is what the person reads, and what the approval is about, word for word.
func (p Preview) Text() string {
	var b strings.Builder
	line := func(name, value string) { fmt.Fprintf(&b, "%-10s%s\n", name+":", value) }
	for _, s := range p.Steps {
		for _, one := range s.First {
			b.WriteString(one + ".\n")
		}
	}
	line("Relay", strings.TrimSpace(strconv.Quote(p.Relay)+" "+p.RelayID))
	line("Device", strconv.Quote(p.Device))
	for i, s := range p.Steps {
		which := ""
		if len(p.Steps) > 1 {
			which = fmt.Sprintf("%d of %d, ", i+1, len(p.Steps))
		}
		what := strings.TrimSpace(s.ID + " " + strconv.Quote(s.Name))
		switch {
		case s.Action == Add:
			what = "new, " + strconv.Quote(s.Name)
		case s.ID == s.Name:
			what = strconv.Quote(s.Name)
		}
		switch {
		case !IsSetting(s.Object):
			line("Change", which+s.Action+" one "+s.Object)
			line(strings.ToUpper(s.Object[:1])+s.Object[1:], what)
		case s.ID == s.Object:
			line("Change", which+s.Action+" a page of settings")
			line("Page", s.Object)
		default:
			line("Change", which+s.Action+" one entry of a table")
			line("Table", s.Object)
			line("Entry", what)
		}
		for _, e := range s.Effects {
			line("Effect", e)
		}
		for _, v := range s.Values {
			switch s.Action {
			case Add:
				line("With", v.Field+": "+quoted(v.After))
				continue
			case Delete:
				line("Has", v.Field+": "+quoted(v.Before))
				continue
			}
			if len(s.Values) > 1 {
				line("Field", v.Field)
			} else {
				line("What", "the "+v.Field)
			}
			line("Before", quoted(v.Before))
			line("After", quoted(v.After))
		}
		if s.Action == Move || s.Action == Delete && s.Placed {
			line("Is", place(s.Was, s.WasName))
		}
		if s.Action == Move || s.Action == Add && s.Placed {
			line("Comes", place(s.Next, s.NextName))
		}
		if s.Whole != "" {
			line("As of", s.Whole)
		}
	}
	for _, o := range slices.Sorted(maps.Keys(p.Order)) {
		line("List of", o+", "+p.Order[o])
	}
	if p.TakesBack != "" {
		line("Undoes", p.TakesBack)
	}
	for _, one := range p.Stays {
		line("Stays", one)
	}
	if p.Finding != "" {
		line("Finding", p.Finding+". The relay looks afterwards whether it is gone")
	}
	for _, n := range p.Notes {
		line("Know", n)
	}
	for _, one := range p.Rules {
		line("Know", one)
	}
	stays := "It stays until this change is undone or another one follows on this device"
	if p.TakesBack != "" {
		stays = "It goes when this is done"
	}
	line("Backup", "right before the change, in a file at the relay. Without it, nothing is sent. "+stays)
	line("Asked by", strconv.Quote(p.For.Name)+" "+strconv.Quote(p.For.ID))
	line("Valid to", p.Until.UTC().Format(time.RFC3339))
	line("Number", p.ID)
	if p.Tried > 0 {
		line("Attempt", strconv.Itoa(p.Tried+1)+". Enough people signed this before, and it did not start")
	}
	return b.String()
}

func quoted(all []string) string {
	if len(all) == 0 {
		return "nothing"
	}
	q := make([]string, len(all))
	for i, v := range all {
		q[i] = strconv.Quote(v)
	}
	return strings.Join(q, ", ")
}

func place(id, name string) string {
	if id == "" {
		return "at the end of the list"
	}
	return "right before " + id + " " + strconv.Quote(name)
}

// Hash is the SHA-256 of the text.
func (p Preview) Hash() string { return hash([]byte(p.Text())) }

// State is a preview and what became of it.
type State struct {
	Preview
	Where    string    `json:"where"`
	Why      string    `json:"why,omitempty"`
	Advice   string    `json:"advice,omitempty"` // what a person can do after the device refused
	Also     string    `json:"also,omitempty"`   // which fields of a setting are different from what was approved
	Approver string    `json:"approver,omitempty"`
	At       time.Time `json:"at,omitzero"` // when it was approved
	Ended    time.Time `json:"ended,omitzero"`
	Turn     int       `json:"turn,omitempty"` // it began after all with a smaller one, whatever the clock says
	Opened   bool      `json:"opened,omitempty"`
	Sent     time.Time `json:"sent,omitzero"`    // the last time that something went to the device
	InUse    string    `json:"in_use,omitempty"` // whether the device really does what is saved, once it shows that

	Backup    string     `json:"backup_sha256,omitempty"`
	Removed   time.Time  `json:"backup_removed,omitzero"` // when the backup went
	Exchanges []Exchange `json:"exchanges,omitempty"`
	// Had are the IDs of each list that the change touches, in their order, right before it.
	Had map[string][]string `json:"had,omitempty"`
	// Kept is what the added check keeps with the change.
	Kept json.RawMessage `json:"kept,omitempty"`
	// Got is for each step what the device had after it: the ID, also of a new object, and the hash of all its fields.
	Got  []Got  `json:"got,omitempty"`
	Gone string `json:"finding_gone,omitempty"` // yes, no or not known
	// UndoneBy is the later change that undid this one. State fills it, and no file has it.
	UndoneBy string `json:"-"`
}

// Got is an object after a step.
type Got struct {
	ID    string `json:"id,omitempty"`
	Whole string `json:"sha256,omitempty"`
}

// Relay keeps the changes of one relay in a folder.
type Relay struct {
	Name    string
	ID      string // its own, which no other relay has
	Version string
	Dir     string
	Log     *audit.Log
	Devices map[string]Device
	// Hides says whether a setting keeps the comments of this device in the relay.
	Hides func(device string) bool
	Now   func() time.Time
	// Finds are the IDs of the checks that find something in this rule now.
	Finds func(ctx context.Context, device, rule string) ([]string, error)

	// App is the address of the pages where a person reads a change, and Passkeys who can approve. Both can be empty.
	// A passkey counts on the page that it names, and one that names none counts on the app.
	App      string
	Passkeys map[string][]passkey.Key // by the ID of the person
	// AppEnds is when the passkeys that name no page stop to count. Zero is never.
	AppEnds time.Time
	// Expected is one more page whose new passkeys can wait here, as an administrator named it. Empty is none. It can be nil.
	Expected func() string
	// Here says that this change is only approved at the relay's own computer. Without it, a passkey is enough for all.
	Here func(Preview) bool
	// Added is the check that this build adds, if it has one.
	Added *Added
	// On says why no change of this device may begin now, or nothing when one may. The relay asks each time. It can be nil.
	On func(device string) error
	// Current takes the place of App, Passkeys and AppEnds, for settings that somebody can change while the relay runs. It can be nil.
	Current func() Approvers
	// Settings says why no setting besides the objects of the table may be changed on this device now. Without it, none may.
	Settings func(device string) error

	mu    sync.Mutex   // the lock of the file is for other programs
	files sync.RWMutex // Windows doesn't replace a file that somebody reads
}

// Wish is what an AI client asks for: one kind for one rule, or a list of steps.
type Wish struct {
	Device string
	Kind   string
	Rule   string
	After  string // the new comment. For the other kinds it stays empty
	// Steps say for each value only what it is to be. The relay reads the rest from the device.
	Steps []Step
	// Finding is the ID of a check, when the change is for one of its findings.
	Finding string
	// Instead is the number of a waiting change that this one replaces.
	Instead string
	For     audit.Party
}

const (
	mostSteps = 10
	mostWait  = 100 // changes of one person at the same time
)

// Prepare reads what the change is about and makes a preview. It changes nothing on the device. Several can wait, also
// for the same device.
func (r *Relay) Prepare(ctx context.Context, w Wish) (Preview, error) {
	if w.Kind != "" {
		k, ok := kinds[w.Kind]
		switch {
		case !ok || len(w.Steps) != 0:
			return Preview{}, errors.New("the relay knows no such change")
		case k.wish != "" && w.After != "":
			return Preview{}, fmt.Errorf("the relay takes no value for the %s", w.Kind)
		case k.wish != "":
			w.After = k.wish
		}
		w.Steps = []Step{{Action: Edit, Object: RuleObject, ID: w.Rule, Values: []Value{{Field: w.Kind, After: []string{w.After}}}}}
	}
	return r.prepare(ctx, w, nil)
}

// TakeBack makes the preview that undoes a change, as long as the device still has what we wrote.
func (r *Relay) TakeBack(ctx context.Context, id string, who audit.Party) (Preview, error) {
	s, err := r.load(id)
	if err != nil {
		return Preview{}, err
	}
	if err := r.CanTakeBack(s); err != nil {
		return Preview{}, err
	}
	return r.prepare(ctx, Wish{Device: s.Device, Kind: s.Kind, Steps: s.undo(), For: who}, &s)
}

// CanTakeBack says why TakeBack refuses this change, as far as that shows without a question to the device. Whoever offers the way back
// asks this first.
func (r *Relay) CanTakeBack(s State) error {
	d, steps := r.Devices[s.Device], s.undo()
	switch {
	case s.Where != Done:
		return fmt.Errorf("change %s is %s, so there is nothing to take back", s.ID, s.Where)
	case slices.ContainsFunc(s.Steps, func(st Step) bool { return st.Final }):
		return errors.New("this change can't be taken back. Its text says why")
	case d == nil:
		return errors.New("no change is allowed on this device")
	}
	return cmp.Or(r.on(s.Device), r.setting(s.Device, steps), r.keeps(d, steps))
}

// undo are the steps that undo this change, the last one first.
func (s State) undo() (all []Step) {
	for i := range slices.Backward(s.Steps) {
		all = append(all, s.back(i))
	}
	return all
}

// back is what undoes this step of the change.
func (s State) back(i int) Step {
	b := s.Steps[i].back()
	if b.Action != Add && i < len(s.Got) && s.Got[i].ID != "" {
		b.ID = s.Got[i].ID
	}
	return b
}

func (r *Relay) prepare(ctx context.Context, w Wish, undo *State) (Preview, error) {
	d := r.Devices[w.Device]
	switch {
	case d == nil:
		return Preview{}, errors.New("no change is allowed on this device")
	case w.For.ID == "":
		return Preview{}, errors.New("nobody knows which person asks for this change")
	case len(w.Steps) == 0:
		return Preview{}, errors.New("the relay knows no such change")
	case len(w.Steps) > mostSteps:
		return Preview{}, fmt.Errorf("a change has at most %d steps", mostSteps)
	}
	if err := cmp.Or(r.on(w.Device), r.setting(w.Device, w.Steps)); err != nil {
		return Preview{}, err
	}
	if err := r.keeps(d, w.Steps); err != nil {
		return Preview{}, err
	}
	lists := map[string][]Thing{}
	steps := make([]Step, len(w.Steps))
	for i, s := range w.Steps {
		var was *Step
		var got Got
		if undo != nil {
			n := len(undo.Steps) - 1 - i
			was = &undo.Steps[n]
			if n < len(undo.Got) {
				got = undo.Got[n]
			}
		}
		if slices.ContainsFunc(steps[:i], func(o Step) bool { return s.ID != "" && o.Object == s.Object && o.ID == s.ID }) {
			return Preview{}, fmt.Errorf("two steps are about the same %s", s.Object)
		}
		if s.Action == Add && d.Table()[s.Object].Again && slices.ContainsFunc(steps[:i], func(o Step) bool { return o.Object == s.Object && o.Action == Delete }) {
			return Preview{}, fmt.Errorf("this device can give a new %s the number or name of the one that is deleted before it. Add the new one first and delete the old one after it, or make two changes", s.Object)
		}
		var err error
		if steps[i], err = r.fill(ctx, d, s, lists, was, got); err != nil {
			return Preview{}, err
		}
		steps[i].Back = undo != nil
	}
	mine, err := r.mine(d)
	if err != nil {
		return Preview{}, err
	}
	var stays []string
	notes, err := d.Check(ctx, steps, mine)
	for used := (*InUseError)(nil); undo != nil && errors.As(err, &used); notes, err = d.Check(ctx, steps, mine) {
		i := slices.IndexFunc(steps, func(s Step) bool { return s.Action == Delete && s.Object == used.Object && s.ID == used.ID })
		if i < 0 {
			break
		}
		if len(steps) == 1 {
			return Preview{}, fmt.Errorf("nothing of this change can be taken back now: %w", err)
		}
		stays = append(stays, "the "+used.Object+" "+strconv.Quote(steps[i].Name)+", because something else uses it by now: "+strings.Join(used.By, ", "))
		steps = slices.Delete(steps, i, i+1)
	}
	if err != nil {
		return Preview{}, err
	}
	if len(stays) != 0 { // the lists of which nothing goes or comes any more don't count
		maps.DeleteFunc(lists, func(object string, _ []Thing) bool {
			return !slices.ContainsFunc(steps, func(s Step) bool { return s.Object == object && s.Action != Edit })
		})
	}
	if w.Finding != "" {
		if len(steps) != 1 || steps[0].Object != RuleObject || steps[0].ID == "" {
			return Preview{}, errors.New("a change for a finding is one step for one rule")
		}
		if r.Finds == nil {
			return Preview{}, errors.New("the relay has no review for this device")
		}
		found, err := r.Finds(ctx, w.Device, steps[0].ID)
		if err != nil {
			return Preview{}, fmt.Errorf("the review could not look at this rule: %w", err)
		}
		if !slices.Contains(found, w.Finding) {
			return Preview{}, errors.New("the review has no such finding for this rule now")
		}
	}
	uses, unread, err := r.uses(ctx, d, steps)
	if err != nil {
		return Preview{}, err
	}
	notes = append(notes, unread...)
	now := r.Now().UTC().Truncate(time.Second)
	p := Preview{ID: rand.Text(), Relay: r.Name, RelayID: r.ID, Device: w.Device, Kind: w.Kind, Steps: steps, Order: orders(lists), Finding: w.Finding, Notes: notes, Uses: uses, For: w.For, Made: now, Until: now.Add(r.valid())}
	if undo != nil {
		p.TakesBack, p.Stays = undo.ID, stays
	}
	p.Rules = r.rules(p)
	err = r.alone(func() error {
		there, old, err := r.room(p, w.Instead)
		if err != nil {
			return err
		}
		if there != nil {
			p = *there
		} else if err := r.save(State{Preview: p, Where: Prepared}); err != nil {
			return err // the old one still waits
		}
		if old == nil {
			return nil
		}
		return r.drop(*old, "A newer change took its place.")
	})
	return p, err
}

// uses are what the steps rely on, in a fixed order, and a note about those that the relay can't look into.
func (r *Relay) uses(ctx context.Context, d Device, steps []Step) (all []Use, notes []string, err error) {
	if all, err = d.Uses(ctx, steps); err != nil {
		return nil, nil, err
	}
	slices.SortFunc(all, func(a, b Use) int { return cmp.Or(cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Name, b.Name)) })
	all = append([]Use{}, slices.Compact(all)...)
	var unread []string
	for _, u := range all {
		if u.Inside == "" {
			unread = append(unread, r.nameOf(ctx, d, u))
		}
	}
	unread = slices.Compact(unread)
	if n := len(unread); n > mostUnread {
		unread = append(unread[:mostUnread], fmt.Sprintf("and %d more", n-mostUnread))
	}
	if len(unread) != 0 {
		notes = []string{"the relay can't look into these, so it only knows their names: " + strings.Join(unread, ", ")}
	}
	return all, notes, nil
}

const mostUnread = 10 // that a note names

// nameOf is an object as people may see it.
func (r *Relay) nameOf(ctx context.Context, d Device, u Use) string {
	if r.hides(d.Name()) || shown(ctx, u.Name) != nil {
		return u.Kind + " (name not shown)"
	}
	return u.String()
}

// another names the first thing that isn't as it was, and nothing when all are.
func (r *Relay) another(ctx context.Context, d Device, was, is []Use) string {
	for _, two := range [][2][]Use{{was, is}, {is, was}} {
		for _, u := range two[0] {
			if !slices.Contains(two[1], u) {
				return "The " + r.nameOf(ctx, d, u)
			}
		}
	}
	return ""
}

// Possible says whether somebody can ask for this step on this device, as far as that shows without a question to the device.
func (r *Relay) Possible(ctx context.Context, device string, s Step) bool {
	d := r.Devices[device]
	return d != nil && r.on(device) == nil && r.keeps(d, []Step{s}) == nil && d.Table().check(ctx, s) == nil
}

// keeps refuses a step for a text that a setting keeps in the relay.
func (r *Relay) keeps(d Device, steps []Step) error {
	if !r.hides(d.Name()) {
		return nil
	}
	for _, s := range steps {
		for _, v := range s.Values {
			if s.Action != Delete && s.All == nil && d.Table()[s.Object].Fields[v.Field].Is == Words {
				return fmt.Errorf("a setting keeps the %ss of this device in the relay, so they can't be changed here", v.Field)
			}
		}
	}
	return nil
}

// fill reads the object of a step and writes down how it is now. was is the step that this one undoes, and got what the
// device had after it.
func (r *Relay) fill(ctx context.Context, d Device, s Step, lists map[string][]Thing, was *Step, got Got) (Step, error) {
	o, err := objectOf(ctx, d, s.Object)
	if err != nil {
		return s, err
	}
	switch {
	case slices.Contains(o.Actions, s.Action):
	case IsSetting(s.Object) && s.Action == Move && slices.Contains(o.Actions, Add):
		return s, fmt.Errorf("the relay knows of no order that counts in %s, so it moves nothing there", s.Object)
	case IsSetting(s.Object) && (s.Action == Add || s.Action == Delete || s.Action == Move):
		return s, fmt.Errorf("%s is one page of settings without entries, so it takes only the action edit", s.Object)
	default:
		return s, errors.New("the relay knows no such change")
	}
	if IsSetting(s.Object) && s.Action == Add && s.Next != "" && !o.Ordered {
		return s, fmt.Errorf("the relay knows of no order that counts in %s, so leave out right_before", s.Object)
	}
	table := Table{s.Object: o}
	s.Values = slices.Clone(s.Values)
	s.First, s.Final, s.Each = slices.Clone(o.First), false, nil
	s.Effects, s.Placed = nil, o.Ordered && s.Action != Edit
	if s.Action != Edit {
		if _, ok := lists[s.Object]; !ok {
			all, err := d.List(ctx, s.Object)
			if err != nil {
				return s, err
			}
			lists[s.Object] = all
		}
	}
	all, off := lists[s.Object], true
	if s.Action == Add {
		s.Whole, s.Rest, s.Was, s.WasName = "", "", "", ""
		if len(s.Lost) != 0 {
			s.First = append([]string{"The entry doesn't come back complete. The relay couldn't read these fields, so look at them on the device afterwards: " + Listed(s.Lost)}, s.First...)
		}
	} else {
		t, err := d.Read(ctx, s.Object, s.ID)
		if err != nil {
			return s, err
		}
		off = o.off(t.Values[o.Off.Field])
		if s.Name = t.Name; shown(ctx, s.Name) != nil || r.hides(d.Name()) {
			s.Name = "(name not shown)"
		}
		if err := s.now(ctx, o, t, was != nil); err != nil {
			return s, err
		}
		if IsSetting(s.Object) {
			if shown(ctx, s.ID) != nil {
				return s, errors.New("the name of this entry can't be shown, so nobody could read what the change is about. Change it on the device")
			}
			if s.Each, err = eachOf(t.Fields); err != nil {
				return s, err
			}
		}
		if err := unchanged(o, t, was, got); err != nil {
			return s, err
		}
		if s.Action == Delete {
			if t.Never != "" && was == nil {
				return s, fmt.Errorf("the relay doesn't delete this entry, because it couldn't put it back. It has something in the field %s. Delete it on the device", t.Never)
			}
			s.values(ctx, o, t, r.hides(d.Name()))
			if s.Lost = t.Lost; len(s.Lost) != 0 {
				s.First = append([]string{"The deleted entry can't come back complete, because the relay can't read these fields of it: " + Listed(s.Lost)}, s.First...)
			}
		}
	}
	if s.Placed {
		if s.Action != Delete {
			next, err := d.Place(s, all)
			if err != nil {
				return s, err
			}
			s.Next = next
		}
		if err := s.at(all, was); err != nil {
			return s, err
		}
		for _, n := range []struct{ id, name *string }{{&s.Next, &s.NextName}, {&s.Was, &s.WasName}} {
			if i := slices.IndexFunc(all, func(t Thing) bool { return t.ID == *n.id }); i >= 0 {
				if *n.name = all[i].Name; shown(ctx, *n.name) != nil || r.hides(d.Name()) {
					*n.name = "(name not shown)"
				}
			}
		}
	}
	i := slices.IndexFunc(s.Values, func(v Value) bool { return v.Field == o.Off.Field })
	if s.Action == Add {
		off = i >= 0 && o.off(s.Values[i].After)
	} else if s.Action == Edit && i >= 0 {
		off = false
	}
	if off {
		s.Effects = []string{offEffect}
		return s, table.check(ctx, s)
	}
	for _, v := range s.Values {
		if e := o.Fields[v.Field].Effect; e != nil && s.Action == Edit {
			s.Effects = append(s.Effects, e(v.Before, v.After))
		}
	}
	says := s.Action
	if s.Action == Add && s.All != nil {
		says = Return
	}
	if e := o.Effects[says]; e != "" {
		s.Effects = append(s.Effects, e)
	}
	return s, table.check(ctx, s)
}

// now writes down how the object is and refuses what changes nothing or what can't be put back.
func (s *Step) now(ctx context.Context, o Object, t Thing, undo bool) (err error) {
	for i, v := range s.Values {
		if s.Action != Edit {
			break
		}
		f, ok := o.Fields[v.Field]
		if !ok && IsSetting(s.Object) {
			return errNoField
		}
		if !ok {
			return errors.New("the relay knows no such change")
		}
		if err := f.Takes(ctx, v.After); err != nil {
			return fmt.Errorf("the new %s: %w", v.Field, err)
		}
		before, ok := t.Values[v.Field]
		if !ok {
			return fmt.Errorf("the device did not say what the %s of this %s is", v.Field, s.Object)
		}
		if undo && !slices.Equal(before, v.Before) {
			return fmt.Errorf("the %s no longer has the %s that this change wrote. Somebody changed it since, so it stays", s.Object, v.Field)
		}
		if slices.Equal(before, v.After) {
			return fmt.Errorf("the %s of this %s is like this already", v.Field, s.Object)
		}
		if f.Fits != nil && f.Fits(before) != nil && !slices.ContainsFunc(before, func(one string) bool { return IsMark(one) || written(ctx, one) != nil }) {
			s.First, s.Final = append(s.First, "Can't be taken back, because the device has a value in "+v.Field+" now that it doesn't name among those that the field takes"), true
		} else if err := f.Takes(ctx, before); err != nil {
			return fmt.Errorf("the %s as it is now: %w", v.Field, err)
		}
		s.Values[i].Before = before
	}
	if s.Whole, err = sumOf(t.Fields); err != nil {
		return err
	}
	s.Rest, err = o.rest(t, s.Values)
	return err
}

// unchanged refuses to undo a step when somebody changed the object since, as far as that matters for it.
func unchanged(o Object, t Thing, was *Step, got Got) error {
	if was == nil {
		return nil
	}
	switch was.Action {
	case Add:
		if whole, err := sumOf(t.Fields); err != nil || whole != got.Whole {
			return fmt.Errorf("somebody changed this new %s since, so it stays", was.Object)
		}
	case Edit:
		// Or a rule that somebody opened wide while it was off would be on again.
		if !slices.ContainsFunc(was.Values, func(v Value) bool { return o.Fields[v.Field].Whole }) {
			return nil
		}
		same, err := was.restIs(o, t)
		if err != nil {
			return err
		}
		if !same {
			return fmt.Errorf("something else in this %s changed since. So switch it on again on the device itself, after a look at it", was.Object)
		}
	}
	return nil
}

// restIs says whether everything besides the values of this step is as it was.
func (s Step) restIs(o Object, t Thing) (bool, error) {
	if s.Rest != "" {
		rest, err := o.rest(t, s.Values)
		return rest == s.Rest, err
	}
	// A change of an older relay has only the hash of the whole rule, and each value was one text.
	fields := maps.Clone(t.Fields)
	for _, v := range s.Values {
		if len(v.Before) != 1 {
			return false, nil
		}
		fields[o.Fields[v.Field].Name] = v.Before[0]
	}
	whole, err := sumOf(fields)
	return whole == s.Whole, err
}

// values are all fields of an object that goes, for the person who approves, and the whole of it for the way back.
func (s *Step) values(ctx context.Context, o Object, t Thing, hides bool) {
	s.Values, s.All = nil, o.bare(t.Fields)
	for _, name := range o.Private {
		delete(s.All, name)
	}
	all := maps.Clone(t.Values)
	maps.Copy(all, t.Lists)
	for _, name := range slices.Sorted(maps.Keys(all)) {
		v := all[name]
		if hides && o.Fields[name].Is == Words || slices.ContainsFunc(v, func(one string) bool { return shown(ctx, one) != nil }) {
			v = []string{"(not shown)"}
		}
		s.Values = append(s.Values, Value{Field: name, Before: v})
	}
}

// at checks the place of the step in the list.
func (s *Step) at(all []Thing, was *Step) error {
	there := func(id string) bool {
		return id == "" || slices.ContainsFunc(all, func(t Thing) bool { return t.ID == id })
	}
	if s.Action != Delete && (!there(s.Next) || s.Next == s.ID && s.ID != "") {
		return fmt.Errorf("the %s that would come right after it is not there", s.Object)
	}
	if s.Action == Add {
		return nil
	}
	next, ok := nextTo(all, s.ID)
	if !ok {
		return fmt.Errorf("this %s is not in the list", s.Object)
	}
	if was != nil && was.Action == Move && next != was.Next {
		return fmt.Errorf("somebody changed the order since, so this %s stays where it is", s.Object)
	}
	if s.Was = next; s.Action == Move && s.Was == s.Next {
		return fmt.Errorf("this %s is there already", s.Object)
	}
	return nil
}

func ids(all []Thing) []string {
	names := make([]string, len(all))
	for i, t := range all {
		names[i] = t.ID
	}
	return names
}

func orders(lists map[string][]Thing) map[string]string {
	if len(lists) == 0 {
		return nil
	}
	sums := map[string]string{}
	for o, all := range lists {
		sums[o] = hash([]byte(strings.Join(ids(all), "\n")))
	}
	return sums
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
	if err := r.atRelay(id); err != nil {
		return State{}, err
	}
	return r.start(ctx, id, hash, approver, asInFile)
}

var errNoField = errors.New("this table has no such field. read_settings with describe names those that it has")

var errOther = errors.New("what was approved is not what the relay prepared. Nothing was done")

// asInFile is for an approval of the text as the file has it now.
const asInFile = -1

// start begins a change. tried is which attempt the approval is for: by now, the file can be at the next one.
func (r *Relay) start(ctx context.Context, id, hash, approver string, tried int) (State, error) {
	s, err := r.approve(ctx, id, hash, approver, tried)
	_ = r.alone(r.tidy) // when it fails, Finish tries again. It says nothing about the change
	return s, err
}

func (r *Relay) approve(ctx context.Context, id, hash, approver string, tried int) (State, error) {
	s, err := r.load(id)
	if err != nil {
		return s, err
	}
	if tried != asInFile {
		s.Tried = tried
	}
	now := r.Now()
	switch {
	case s.Where != Prepared:
		return s, fmt.Errorf("this change can't be approved: it is %s", s.Where)
	case hash != s.Hash():
		return s, errOther
	case approver == "":
		return s, errors.New("nobody approved this change")
	case s.Uses == nil:
		return s, errors.New("another version of the relay prepared this change, and this one can't check it. Prepare it again. Nothing was done")
	case now.After(s.Until) || now.Before(s.Made.Add(-time.Second)):
		return s, errors.New("this preview is no longer valid. Nothing was done")
	}
	if err := r.sameRules(s); err != nil {
		return s, err
	}
	d := r.Devices[s.Device]
	if d == nil {
		return s, errors.New("no change is allowed on this device any more. Nothing was done")
	}
	if err := r.keeps(d, s.Steps); err != nil {
		return s, fmt.Errorf("%w. Nothing was done", err)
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
		if err := cmp.Or(r.on(s.Device), r.setting(s.Device, s.Steps)); err != nil { // here, because TurnedOff waits until this is done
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

	lists := map[string][]Thing{}
	for _, st := range s.Steps {
		o, err := objectOf(ctx, d, st.Object)
		if err == nil {
			err = Table{st.Object: o}.check(ctx, st)
		}
		if err == nil && slices.ContainsFunc(o.First, func(one string) bool { return !slices.Contains(st.First, one) }) {
			return r.end(ctx, s, NotDone, "What the relay has to say about this change is different since the preview.")
		}
		if err != nil {
			return r.end(ctx, s, NotDone, "It can't be done any more: "+text(err)+".")
		}
		if _, ok := lists[st.Object]; st.Action != Edit && !ok {
			if lists[st.Object], err = d.List(ctx, st.Object); err != nil {
				return r.end(ctx, s, NotDone, "The "+st.Object+"s could not be read again: "+text(err)+".")
			}
		}
		if st.Action == Add {
			continue
		}
		t, err := d.Read(ctx, st.Object, st.ID)
		if err != nil {
			return r.end(ctx, s, NotDone, "The "+st.Object+" could not be read again: "+text(err)+".")
		}
		if sum, err := sumOf(t.Fields); err != nil || sum != st.Whole {
			return r.end(ctx, s, NotDone, "This "+st.Object+" was changed since the preview.")
		}
	}
	if !maps.Equal(orders(lists), s.Order) {
		return r.end(ctx, s, NotDone, "The list on the device changed since the preview.")
	}
	for o, all := range lists {
		if s.Had == nil {
			s.Had = map[string][]string{}
		}
		s.Had[o] = ids(all)
	}
	mine, err := r.mine(d)
	if err != nil {
		return r.end(ctx, s, NotDone, "The earlier changes could not be read.")
	}
	if notes, err := d.Check(ctx, s.Steps, mine); err != nil {
		return r.end(ctx, s, NotDone, "It can't be done any more: "+text(err)+".")
	} else if uses, unread, err := r.uses(ctx, d, s.Steps); err != nil {
		return r.end(ctx, s, NotDone, "What this change relies on could not be read again: "+text(err)+".")
	} else if other := r.another(ctx, d, s.Uses, uses); other != "" {
		return r.end(ctx, s, NotDone, other+" changed since the preview.")
	} else if !slices.Equal(append(notes, unread...), s.Notes) {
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
	tried, sent := r.send(ctx, d, &s, s.Steps, true)
	kept := r.save(s)
	refused := errors.Is(sent, ErrRefused)
	where, each, err := r.look(ctx, d, &s, sent == nil || refused)
	half := refused && err == nil && where == part
	switch {
	case err == nil && where == Done && !refused:
		return r.end(ctx, s, Done, "")
	case err == nil && where == NotDone && refused:
		why := "The device refused it."
		if named := (*RefusedError)(nil); errors.As(sent, &named) && len(named.Fields) != 0 {
			why = named.Error()
		}
		if kept := (*KeptError)(nil); errors.As(sent, &kept) {
			why = "It can't be done now."
		}
		if back := (*WithdrawnError)(nil); errors.As(sent, &back) {
			why = "The relay took it back."
		}
		s.Advice = advise(sent)
		return r.end(ctx, s, NotDone, why)
	case err == nil && where == Different:
		if refused {
			s.Advice = advise(sent)
		}
		return r.end(ctx, s, Different, "")
	case !d.Reverts() && !half:
		return s, kept // it can still arrive, and Finish looks again
	}
	// Nobody knows how it ended, and perhaps it closed the relay's own way in. Or the device refused a later step.
	ctx, stop = context.WithTimeout(context.WithoutCancel(ctx), settled/3)
	defer stop()
	var undo []Step
	for i := tried - 1; i >= 0; i-- {
		if b := s.back(i); (b.Action == Add || b.ID != "") && (each == nil || each[i] != NotDone) {
			undo = append(undo, b)
		}
	}
	s.Why = "The relay could not see how the change ended and tried once to take it back."
	switch {
	case errors.Is(sent, ErrNotLoaded):
		s.Why = "The device saved the change and refused to put it into use, so the relay tried once to take it back."
		s.Advice = advise(sent)
	case half:
		s.Why = "The device refused a step, so the relay tried once to take back the steps before it."
		s.Advice = advise(sent) // of the refusal, before what takes the steps back goes out
	}
	_, sent = r.send(ctx, d, &s, undo, false)
	kept = r.save(s)
	if where, _, err := r.look(ctx, d, &s, sent == nil); err == nil && where != Done {
		return r.end(ctx, s, whole(where), s.Why)
	}
	return s, kept
}

// Reason is why the change ended as it did, and what a person can do about it.
func (s State) Reason() string {
	return strings.TrimSpace(strings.TrimSpace(s.Why+" "+s.Also) + " " + s.Advice)
}

// send does the steps one after the other until one goes wrong, and says how many it tried. Only when all are right, the
// device puts them into use. When the relay takes a change back by itself, first is false. Then an object that has to stay holds
// nothing else back, and the advice says why it stays.
func (r *Relay) send(ctx context.Context, d Device, s *State, steps []Step, first bool) (tried int, err error) {
	defer func() { s.Sent = r.Now().UTC() }()
	if first {
		s.Got = make([]Got, len(steps))
	}
	for i, st := range steps {
		id, went, err := d.Do(ctx, st)
		s.Exchanges = append(s.Exchanges, clean(ctx, went)...)
		if first {
			s.Got[i].ID = cmp.Or(id, st.ID)
		}
		if kept := (*KeptError)(nil); !first && errors.As(err, &kept) {
			s.Advice = strings.TrimSpace(s.Advice + " " + advise(err))
			continue
		}
		if err != nil {
			return i + 1, err
		}
	}
	went, err := d.Load(ctx, steps)
	s.Exchanges = append(s.Exchanges, clean(ctx, went)...)
	return len(steps), err
}

// whole is how a change ends that is only done in part.
func whole(where string) string {
	if where == part {
		return Different
	}
	return where
}

// mine are the objects that this relay changed so lately that the device can still show their old state.
func (r *Relay) mine(d Device) (lately []string, err error) {
	all, err := r.all()
	for _, s := range all {
		if s.Device == d.Name() && !s.Sent.IsZero() && r.Now().Sub(s.Sent) < d.Slow() {
			lately = append(lately, s.touched()...)
		}
	}
	return lately, err
}

// touched are the IDs of all objects of this change, also of the new ones.
func (s State) touched() (all []string) {
	for i, st := range s.Steps {
		id := st.ID
		if i < len(s.Got) {
			id = cmp.Or(s.Got[i].ID, id)
		}
		if id != "" {
			all = append(all, id)
		}
	}
	return all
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
	b, err := d.Backup(ctx, s.Steps)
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

// Finish looks at the changes that began and have no end, for example after the computer stopped. It sends nothing.
func (r *Relay) Finish(ctx context.Context) error {
	return r.FinishOn(ctx, func(string) bool { return true })
}

// FinishOn is Finish only for the devices for which may says yes. It asks may right before the relay asks the device about
// a change, so may can count that. That is a change without a known end, or a finished one of a device that shows only later whether it
// does it. Now and then the relay finds the answer without the device, and it counts all the same. The changes of the other
// devices stay as they are.
func (r *Relay) FinishOn(ctx context.Context, may func(device string) bool) error {
	// Two that look at the same time would both write the end.
	return r.alone(func() error { return errors.Join(r.finish(ctx, may), r.tidy()) })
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

func (r *Relay) finish(ctx context.Context, may func(device string) bool) error {
	all, err := r.all()
	if err != nil {
		return err
	}
	var bad []error
	for _, s := range all {
		switch _, claimed := os.Stat(r.path(s.ID, used)); {
		case s.Where == Done && s.InUse == "" && r.Devices[s.Device] != nil && r.Devices[s.Device].Slow() > 0 && r.Now().Sub(s.Sent) >= r.Devices[s.Device].Slow() && may(s.Device):
			if err := r.use(ctx, r.Devices[s.Device], s, all); err != nil {
				bad = append(bad, fmt.Errorf("change %s: %w", s.ID, err))
			}
		case s.Where == Started && r.Now().Sub(s.At) > settled:
			d := r.Devices[s.Device]
			if d == nil {
				bad = append(bad, fmt.Errorf("change %s has no end, and its device is not in the config", s.ID))
				continue
			}
			if r.Now().Sub(s.Sent) < d.Slow() || !may(s.Device) {
				continue
			}
			where, each, err := r.look(ctx, d, &s, false)
			if err != nil {
				bad = append(bad, fmt.Errorf("change %s: %w", s.ID, err))
				continue
			}
			if where == part {
				for i, one := range each {
					s.Why += fmt.Sprintf(" Step %d: %s.", i+1, one)
				}
			}
			if _, err := r.end(ctx, s, whole(where), strings.TrimSpace(s.Why+" The relay looked at the device afterwards.")); err != nil {
				bad = append(bad, err)
			}
		case s.Where == Prepared && claimed == nil:
			// It stopped between the approval and the first line about it, so nothing was sent. No other program is at it now: see alone.
			if _, err := r.end(ctx, s, NotDone, "The relay stopped before it began."); err != nil {
				bad = append(bad, err)
			}
		}
	}
	return errors.Join(bad...)
}

// use says once, when the device can show it, whether it does what a finished change saved.
func (r *Relay) use(ctx context.Context, d Device, s State, all []State) error {
	touched := s.touched()
	later := func(o State) bool {
		return o.Device == s.Device && o.Sent.After(s.Sent) && slices.ContainsFunc(o.touched(), func(id string) bool { return slices.Contains(touched, id) })
	}
	switch {
	case slices.ContainsFunc(all, later):
		s.InUse = "not known, because this was changed again"
	default:
		s.InUse = "yes"
		for i, st := range s.Steps {
			o := d.Table()[st.Object]
			if slices.Contains(o.Blind, st.Action) || st.Action == Delete {
				s.InUse = blind
				break
			}
			t, err := d.Read(ctx, st.Object, cmp.Or(st.ID, s.Got[i].ID))
			if err != nil {
				return err
			}
			if st.All == nil && !t.has(st.Values) { // somebody else changed it
				s.InUse = "not known, because this was changed again"
				break
			}
			if st.Action == Edit && slices.ContainsFunc(st.Values, func(v Value) bool { return slices.Contains(t.Blind, v.Field) }) {
				s.InUse = blind
				break
			}
			if t.Waits {
				s.InUse = "no"
				break
			}
		}
	}
	if err := r.record(s, "looked again"); err != nil {
		return err
	}
	return r.save(s)
}

const blind = "not known, because the device doesn't show it"

var errWaits = errors.New("the device saved something else than it does")

// look compares the device with the preview, as a whole and for each step. sure means that the device answered the change
// and said that it does it now. It also writes down the ID and the hash that each object has now.
func (r *Relay) look(ctx context.Context, d Device, s *State, sure bool) (where string, each []string, err error) {
	if !sure && r.Now().Sub(s.Sent) < d.Slow() {
		return "", nil, errors.New("the device can still show the time before the change")
	}
	if len(s.Got) != len(s.Steps) { // a change of an older relay, or one that never began
		s.Got = make([]Got, len(s.Steps))
	}
	s.Also = ""
	lists, taken := map[string][]Thing{}, map[string][]string{} // two kinds can have the same ID
	ordered := map[string]bool{}
	for i, st := range s.Steps {
		o, err := objectOf(ctx, d, st.Object)
		if err != nil {
			return "", nil, fmt.Errorf("the relay can't look at this change any more: %w", err)
		}
		ordered[st.Object] = o.Ordered
		if _, ok := lists[st.Object]; st.Action != Edit && !ok {
			if lists[st.Object], err = d.List(ctx, st.Object); err != nil {
				return "", nil, err
			}
		}
		one, t, err := s.step(ctx, d, o, i, lists[st.Object], taken)
		if err != nil {
			return "", nil, err
		}
		if !sure && t != nil && t.Waits {
			return "", nil, errWaits
		}
		if !sure && (slices.Contains(o.Blind, st.Action) || t != nil && st.Action == Edit && slices.ContainsFunc(st.Values, func(v Value) bool { return slices.Contains(t.Blind, v.Field) })) {
			one = Different // what is saved doesn't say what the device does
		}
		if t != nil {
			whole, err := sumOf(t.Fields)
			if err != nil {
				return "", nil, err
			}
			s.Got[i] = Got{t.ID, whole}
		}
		each = append(each, one)
	}
	for o, all := range lists {
		if !s.fits(o, ordered[o], ids(all), each) {
			return Different, each, nil
		}
	}
	where = each[0]
	for _, one := range each[1:] {
		switch {
		case one == Different || where == Different:
			where = Different
		case one != where:
			where = part
		}
	}
	return where, each, nil
}

// step says how one step ended, and what the object is now. nil means that it is not there.
func (s *State) step(ctx context.Context, d Device, o Object, i int, all []Thing, taken map[string][]string) (string, *Thing, error) {
	st := s.Steps[i]
	if st.Action == Edit {
		t, err := d.Read(ctx, st.Object, st.ID)
		if err != nil {
			return "", nil, err
		}
		same, err := st.restIs(o, t)
		switch {
		case err != nil:
			return "", nil, err
		case same && t.has(st.Values):
			return Done, &t, nil
		case same && t.has(st.back().Values):
			return NotDone, &t, nil
		}
		s.Also = st.others(ctx, t)
		return Different, &t, nil
	}
	if st.Action == Add {
		for _, t := range all {
			if slices.Contains(s.Had[st.Object], t.ID) || slices.Contains(taken[st.Object], t.ID) {
				continue
			}
			is := t.Name == st.Name && t.has(st.Values)
			if st.All != nil {
				var err error
				if is, err = o.same(t, st.All); err != nil {
					return "", nil, err
				}
			}
			if !is {
				continue
			}
			taken[st.Object] = append(taken[st.Object], t.ID)
			if t.Never != "" {
				s.Also = "The new entry has something in the field " + t.Never + ". Look at it on the device."
				return Different, &t, nil
			}
			return Done, &t, nil
		}
		return NotDone, nil, nil // fits says when there is another one
	}
	n := slices.IndexFunc(all, func(t Thing) bool { return t.ID == st.ID })
	if n < 0 {
		if st.Action == Delete {
			return Done, nil, nil
		}
		return Different, nil, nil
	}
	t := all[n]
	next, _ := nextTo(all, st.ID)
	rest, err := o.rest(t, nil)
	switch {
	case err != nil:
		return "", nil, err
	case rest != st.Rest:
		return Different, &t, nil
	case st.Action == Delete || next == st.Was:
		return NotDone, &t, nil
	}
	return Done, &t, nil // and fits looks at the whole order
}

// fits says whether the list is the one from before with exactly the steps in it that are done.
func (s *State) fits(object string, ordered bool, now, each []string) bool {
	want := slices.Clone(s.Had[object])
	for i, st := range s.Steps {
		if st.Object != object || st.Action == Edit || each[i] != Done {
			continue
		}
		if st.Action != Add {
			want = slices.DeleteFunc(want, func(id string) bool { return id == st.ID })
		}
		if st.Action != Delete {
			at := slices.Index(want, st.Next)
			if at < 0 {
				at = len(want)
			}
			want = slices.Insert(want, at, s.Got[i].ID)
		}
	}
	if !ordered {
		slices.Sort(want)
		now = slices.Sorted(slices.Values(now))
	}
	return slices.Equal(want, now)
}

// end writes the last record and then the state. Without the record, the change keeps its open end, and Finish tries again.
func (r *Relay) end(ctx context.Context, s State, where, why string) (State, error) {
	last := s
	last.Where, last.Why, last.Ended = where, why, r.Now().UTC()
	if s.Finding != "" && where == Done {
		last.Gone = "not known"
		if s.Steps[0].Action == Delete {
			last.Gone = "yes" // with the rule that it was about
		} else if found, err := r.Finds(ctx, s.Device, s.Steps[0].ID); err == nil {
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
	steps := slices.Clone(s.Steps)
	for i := range steps {
		steps[i].All, steps[i].Each = nil, nil // the backup has it, and the hash is here
	}
	all := map[string]any{"change": s.ID, "kind": s.Kind, "steps": steps, "got": s.Got, "approved": s.Hash(), "approver": s.Approver, "state": what, "takes_back": s.TakesBack,
		"finding": s.Finding, "finding_gone": s.Gone, "in_use": s.InUse, "backup_sha256": s.Backup, "exchanges": s.Exchanges}
	if s.Kept != nil {
		all["kept"] = s.Kept
	}
	if s.Also != "" {
		all["also"] = s.Also
	}
	args, err := json.Marshal(all)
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
	if s = r.now(s, nil); err != nil || s.Where != Done {
		return s, err
	}
	all, err := r.all()
	return r.now(s, all), err
}

// now is what a change is at this moment: a file doesn't say that its time is over, or that a later one of all undid it.
func (r *Relay) now(s State, all []State) State {
	switch {
	case s.Where == Prepared && !r.waits(s):
		s.Where, s.Why, s.Ended = NotDone, "Nobody approved it in time.", s.Until
	case s.Where == Done:
		if s.UndoneBy = undoneBy(all, s.ID); s.UndoneBy != "" {
			s.Where = TakenBack
		}
	}
	return s
}

const told = 7 * 24 * time.Hour // how long after its end Of names a change

// Of are the changes of one person: those that wait, the oldest first, and the others, the newest first.
func (r *Relay) Of(person string) (waiting, others []State, err error) {
	all, err := r.all()
	for _, s := range all {
		if s.For.ID != person {
			continue
		}
		switch s = r.now(s, all); {
		case s.Where == Prepared:
			waiting = append(waiting, s)
		case s.Where == Started || r.Now().Sub(s.End()) <= told:
			others = append(others, s)
		}
	}
	slices.SortFunc(waiting, func(a, b State) int { return cmp.Or(a.Made.Compare(b.Made), cmp.Compare(a.ID, b.ID)) })
	slices.SortFunc(others, func(a, b State) int { return cmp.Or(b.End().Compare(a.End()), cmp.Compare(a.ID, b.ID)) })
	return waiting, others, err
}

// End is when a change ended. One under way has the time of its approval, and so has one that an older relay ended.
func (s State) End() time.Time {
	switch {
	case !s.Ended.IsZero():
		return s.Ended
	case !s.At.IsZero():
		return s.At
	}
	return s.Until
}

// undoneBy is the change that undid this one, when nothing undid that one again.
func undoneBy(all []State, id string) string {
	for _, s := range all {
		if s.TakesBack == id && s.Where == Done && undoneBy(all, s.ID) == "" { // each one is newer than the one before
			return s.ID
		}
	}
	return ""
}

// Open are the previews that can still be approved, the oldest first.
func (r *Relay) Open() (open []State, err error) {
	all, err := r.all()
	for _, s := range all {
		if r.waits(s) {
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
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber() // a number of an object that was deleted stays word for word
	if len(b) > maxState || d.Decode(&s) != nil || s.ID != id {
		return s, fmt.Errorf("the file of change %s can't be read", id)
	}
	if len(s.Steps) == 0 {
		// An older relay wrote one value of one rule.
		var old struct {
			Rule   string `json:"rule"`
			Name   string `json:"rule_name"`
			Before string `json:"before"`
			After  string `json:"after"`
			Whole  string `json:"rule_sha256"`
		}
		if json.Unmarshal(b, &old) != nil || old.Rule == "" {
			return s, fmt.Errorf("the file of change %s can't be read", id)
		}
		s.Steps = []Step{{Action: Edit, Object: RuleObject, ID: old.Rule, Name: old.Name, Whole: old.Whole, Values: []Value{{s.Kind, []string{old.Before}, []string{old.After}}}}}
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

// room makes sure that one more change can wait. instead is the number of the one that it replaces, and old is that one. Does the
// same change of this person wait already, it is there.
func (r *Relay) room(p Preview, instead string) (there *Preview, old *State, err error) {
	all, err := r.all()
	if err != nil {
		return nil, nil, err
	}
	wait := 0
	for _, s := range all {
		if s.For.ID != p.For.ID || !r.waits(s) {
			continue
		}
		if s.like(p) {
			there = &s.Preview
		}
		if s.ID == instead && s.Device != p.Device {
			return nil, nil, errors.New("the change that this one replaces is for another device, so nothing was prepared. End that one, and prepare this one without instead_of")
		}
		if s.ID == instead {
			old = &s
		} else {
			wait++
		}
	}
	switch {
	case instead != "" && old == nil:
		return nil, nil, errors.New("the change that this one replaces doesn't wait any more, so nothing was prepared. Look at its state first")
	case there == nil && wait >= mostWait:
		return nil, nil, fmt.Errorf("%d changes of this person wait already. First they approve or skip one of them", wait)
	case there != nil && old != nil && there.ID == old.ID:
		return there, nil, nil // it is as they want it already
	}
	return there, old, nil
}

// like says whether a preview is the same but for its number, its time and how often it was tried.
func (p Preview) like(o Preview) bool {
	o.ID, o.Made, o.Until, o.Tried = p.ID, p.Made, p.Until, p.Tried
	return p.Hash() == o.Hash() && p.Kind == o.Kind && maps.Equal(p.Order, o.Order)
}

func (r *Relay) waits(s State) bool { return s.Where == Prepared && !r.Now().After(s.Until) }

// drop ends a change that waits. Only alone calls it.
func (r *Relay) drop(s State, why string) error {
	if err := r.claim(s.ID); err != nil {
		return err
	}
	s.Where, s.Why, s.Ended = NotDone, why, r.Now().UTC()
	return r.save(s)
}

// Decline ends a change that waits, because the person doesn't want it. One that has ended stays as it is.
func (r *Relay) Decline(id string) error {
	return r.alone(func() error {
		s, err := r.load(id)
		switch {
		case err != nil:
			return err
		case r.waits(s):
			return r.drop(s, "Skipped. The person decided against it.")
		case s.Where == Prepared || s.Where == NotDone:
			return nil
		}
		return fmt.Errorf("this change can't be ended any more: it is %s", s.Where)
	})
}

// on says why no change of this device may begin now.
func (r *Relay) on(device string) error {
	if r.On == nil {
		return nil
	}
	return r.On(device)
}

// TurnedOff ends all changes that wait for the devices that off names, after somebody turned changes off there. It says how many
// these were, and which others have begun and have no end yet.
func (r *Relay) TurnedOff(off func(device string) bool) (ended int, begun []string, err error) {
	err = r.alone(func() error {
		all, err := r.all()
		if err != nil {
			return err
		}
		for _, s := range all {
			switch {
			case !off(s.Device):
			case s.Where == Started:
				begun = append(begun, s.ID)
			case r.waits(s):
				if err := r.drop(s, "An administrator turned changes off on this device."); err != nil {
					return err
				}
				ended++
			}
		}
		return nil
	})
	return ended, begun, err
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

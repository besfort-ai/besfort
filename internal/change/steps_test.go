// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package change

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/internal/audit"
)

// device is a made-up firewall in memory, with rules in an order and addresses without one.
type device struct {
	uses             []Use
	rules, addresses []Thing
	next             int
	load             int
	reverts          bool
	do               func(n int, s Step) (goesIn bool, err error) // for the nth step that comes
	came             int
	inUse            string // an address that a rule still uses
}

var made = Table{
	RuleObject: {Actions: []string{Add, Edit, Delete, Move}, Ordered: true, Places: []string{"seq"}, Given: []string{"id"}, Effects: map[string]string{Delete: "its counters are gone"}, Fields: map[string]Field{
		"source": {Name: "src", Is: Names, Of: []string{"address"}, Needed: true},
		"port":   {Name: "port", Is: Ports, Needed: true},
		"action": {Name: "act", Is: Choice, Of: []string{"pass", "block"}, Needed: true},
		Comment:  {Name: "text", Is: Words},
		Status:   {Name: "on", Is: Choice, Of: []string{"enable", "disable"}, Whole: true},
	}},
	"address": {Actions: []string{Add, Delete}, Given: []string{"id"}, Fields: map[string]Field{"network": {Name: "net", Is: Network, Needed: true}}},
}

func (d *device) list(object string) *[]Thing {
	if object == RuleObject {
		return &d.rules
	}
	return &d.addresses
}

func thing(object, id, name string, values map[string][]string) Thing {
	t := Thing{ID: id, Name: name, Values: map[string][]string{}, Fields: map[string]any{"id": id, "name": name, "more": "kept"}}
	for f, v := range values {
		t.Values[f], t.Fields[made[object].Fields[f].Name] = v, v
	}
	return t
}

func (d *device) Name() string { return "fw" }
func (d *device) Table() Table { return made }
func (d *device) List(_ context.Context, object string) ([]Thing, error) {
	all := slices.Clone(*d.list(object))
	for i := range all {
		all[i].Fields = maps.Clone(all[i].Fields)
		all[i].Fields["seq"] = i // it is another one as soon as something moves
		all[i].Values = maps.Clone(all[i].Values)
	}
	return all, nil
}

func (d *device) RuleNames(context.Context) (all []RuleName, _ error) {
	for _, r := range d.rules {
		all = append(all, RuleName{ID: r.ID, Name: r.Name})
	}
	return all, nil
}

func (d *device) Read(ctx context.Context, object, id string) (Thing, error) {
	all, _ := d.List(ctx, object)
	if i := slices.IndexFunc(all, func(t Thing) bool { return t.ID == id }); i >= 0 {
		return all[i], nil
	}
	return Thing{}, errors.New("it is not there")
}

func (d *device) Check(_ context.Context, steps []Step, _ []string) ([]string, error) {
	for _, s := range steps {
		if s.Object == "address" && s.Action == Delete && s.ID == d.inUse {
			return nil, errors.New("a rule uses this address")
		}
	}
	return nil, nil
}
func (d *device) Backup(context.Context, []Step) ([]byte, error)   { return []byte("all"), nil }
func (d *device) Uses(context.Context, []Step) ([]Use, error)      { return slices.Clone(d.uses), nil }
func (d *device) Place(s Step, _ []Thing) (string, error)          { return s.Next, nil }
func (d *device) Reverts() bool                                    { return d.reverts }
func (d *device) Slow() time.Duration                              { return 0 }
func (d *device) Load(context.Context, []Step) ([]Exchange, error) { d.load++; return nil, nil }

func (d *device) Do(_ context.Context, s Step) (string, []Exchange, error) {
	n := d.came
	d.came++
	goes, err := true, error(nil)
	if d.do != nil {
		goes, err = d.do(n, s)
	}
	went := []Exchange{{Method: "POST", Path: "/" + s.Action, Status: 200}}
	if !goes {
		return "", went, err
	}
	all := d.list(s.Object)
	id := s.ID
	at := slices.IndexFunc(*all, func(t Thing) bool { return t.ID == s.ID })
	var t Thing
	if s.Action != Add {
		t = (*all)[at]
	}
	switch s.Action {
	case Edit:
		t.Values, t.Fields = maps.Clone(t.Values), maps.Clone(t.Fields)
		for _, v := range s.Values {
			t.Values[v.Field], t.Fields[made[s.Object].Fields[v.Field].Name] = v.After, v.After
		}
		(*all)[at] = t
	case Add:
		d.next++
		id = fmt.Sprint(d.next)
		values := map[string][]string{}
		for _, v := range s.Values {
			values[v.Field] = v.After
		}
		t = thing(s.Object, id, s.Name, values)
		if s.All != nil {
			t.Fields = maps.Clone(s.All)
			t.Fields["id"] = id
			delete(t.Fields, "seq")
		}
	}
	if s.Action == Delete || s.Action == Move {
		*all = slices.Delete(slices.Clone(*all), at, at+1)
	}
	if s.Action == Add || s.Action == Move {
		to := slices.IndexFunc(*all, func(t Thing) bool { return t.ID == s.Next })
		if to < 0 {
			to = len(*all)
		}
		*all = slices.Insert(slices.Clone(*all), to, t)
	}
	if err != nil { // the answer got lost
		id = ""
	}
	return id, went, err
}

func (d *device) says() string {
	var all []string
	for _, o := range []string{RuleObject, "address"} {
		for _, t := range *d.list(o) {
			all = append(all, t.Name)
		}
	}
	return strings.Join(all, " ")
}

var bea = audit.Party{ID: "u2", Name: "Bea"}

func relay(t *testing.T) (*Relay, *device, *time.Time) {
	t.Helper()
	d := &device{next: 100, rules: []Thing{
		thing(RuleObject, "1", "web", map[string][]string{"source": {"office"}, "port": {"443"}, "action": {"pass"}, Comment: {"a"}, Status: {"enable"}}),
		thing(RuleObject, "2", "mail", map[string][]string{"source": {"office"}, "port": {"25"}, "action": {"pass"}, Comment: {""}, Status: {"enable"}}),
		thing(RuleObject, "3", "rest", map[string][]string{"source": {"office", "guests"}, "port": {"1-65535"}, "action": {"block"}, Comment: {"c"}, Status: {"enable"}}),
	}, addresses: []Thing{thing("address", "7", "office", map[string][]string{"network": {"192.0.2.0/24"}})}}
	dir := t.TempDir()
	l, err := audit.Open(filepath.Join(dir, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	return &Relay{Name: "office", ID: "r-1", Version: "test", Dir: filepath.Join(dir, "changes"), Log: l, Devices: map[string]Device{"fw": d},
		Hides: func(string) bool { return false }, Now: func() time.Time { return now }}, d, &now
}

func newRule(name, next string) Step {
	return Step{Action: Add, Object: RuleObject, Name: name, Next: next, Values: []Value{{Field: "source", After: []string{"office"}}, {Field: "port", After: []string{"8443"}}, {Field: "action", After: []string{"pass"}}, {Field: Comment, After: []string{"new"}}, {Field: Status, After: []string{"enable"}}}}
}

func newAddress(name string) Step {
	return Step{Action: Add, Object: "address", Name: name, Values: []Value{{Field: "network", After: []string{"198.51.100.0/24"}}}}
}

func change(t *testing.T, r *Relay, steps ...Step) State {
	t.Helper()
	p, err := r.Prepare(t.Context(), Wish{Device: "fw", Steps: steps, For: bea})
	if err != nil {
		t.Fatal(err)
	}
	s, err := r.Approve(t.Context(), p.ID, p.Hash(), "root")
	if err != nil {
		t.Fatalf("%v %+v", err, s)
	}
	return s
}

// Each action there and back. Afterwards the device is as before, also the order.
func TestEachActionThereAndBack(t *testing.T) {
	for name, c := range map[string]struct {
		steps []Step
		after string
		text  []string
	}{
		"edit":            {[]Step{{Action: Edit, Object: RuleObject, ID: "3", Values: []Value{{Field: "source", After: []string{"guests"}}, {Field: "port", After: []string{"80", "8000-8080"}}}}}, "web mail rest office", []string{`edit one rule`, `3 "rest"`, `"office", "guests"`, `"80", "8000-8080"`}},
		"add":             {[]Step{newRule("api", "3")}, "web mail api rest office", []string{`add one rule`, `new, "api"`, `right before 3 "rest"`, `"8443"`}},
		"at end":          {[]Step{newRule("api", "")}, "web mail rest api office", []string{"at the end of the list"}},
		"delete":          {[]Step{{Action: Delete, Object: RuleObject, ID: "2"}}, "web rest office", []string{`delete one rule`, `right before 3 "rest"`, `"25"`, "its counters are gone"}},
		"move":            {[]Step{{Action: Move, Object: RuleObject, ID: "3", Next: "1"}}, "rest web mail office", []string{`move one rule`, "at the end of the list", `right before 1 "web"`}},
		"with an address": {[]Step{newAddress("partner"), newRule("api", "1")}, "api web mail rest office partner", []string{"1 of 2, add one address", "2 of 2, add one rule", `"198.51.100.0/24"`}},
	} {
		t.Run(name, func(t *testing.T) {
			r, d, _ := relay(t)
			was := d.says()
			p, err := r.Prepare(t.Context(), Wish{Device: "fw", Steps: c.steps, For: bea})
			if err != nil || d.says() != was || d.came != 0 {
				t.Fatalf("%v %s", err, d.says())
			}
			for _, part := range append(c.text, `"office" r-1`) {
				if !strings.Contains(p.Text(), part) {
					t.Errorf("%q is missing in\n%s", part, p.Text())
				}
			}
			s, err := r.Approve(t.Context(), p.ID, p.Hash(), "root")
			if err != nil || s.Where != Done || d.says() != c.after || d.load != 1 {
				t.Fatalf("%v %s %s, the device has %q", err, s.Where, s.Why, d.says())
			}
			back, err := r.TakeBack(t.Context(), s.ID, bea)
			if err != nil {
				t.Fatal(err)
			}
			if s, err = r.Approve(t.Context(), back.ID, back.Hash(), "root"); err != nil || s.Where != Done || d.says() != was {
				t.Fatalf("%v %s %s, the device has %q", err, s.Where, s.Why, d.says())
			}
			for _, one := range d.rules {
				if one.Fields["more"] != "kept" {
					t.Errorf("%s lost a field", one.Name)
				}
			}
		})
	}
}

// A text that the relay doesn't show is not in the text of a delete, and it comes back all the same.
func TestDeletedWithAHiddenText(t *testing.T) {
	r, d, _ := relay(t)
	secret := "a line\nand hushhush"
	d.rules[1].Values[Comment], d.rules[1].Fields["text"], d.rules[1].Fields["number"] = []string{secret}, []string{secret}, json.Number("12345678901234567890")
	s := change(t, r, Step{Action: Delete, Object: RuleObject, ID: "2"})
	if strings.Contains(s.Text(), "hushhush") || !strings.Contains(s.Text(), "(not shown)") {
		t.Error(s.Text())
	}
	p, err := r.TakeBack(t.Context(), s.ID, bea)
	if err != nil {
		t.Fatal(err)
	}
	if s, err = r.Approve(t.Context(), p.ID, p.Hash(), "root"); err != nil || s.Where != Done || d.says() != "web mail rest office" || fmt.Sprintf("%v %v", d.rules[1].Fields["text"], d.rules[1].Fields["number"]) != "["+secret+"] 12345678901234567890" {
		t.Errorf("%v %s %s %v", err, s.Where, s.Why, d.rules[1].Fields)
	}
}

// The device refuses a later step. Then the relay takes the ones before it back, and says so.
func TestALaterStepIsRefused(t *testing.T) {
	r, d, _ := relay(t)
	was := d.says()
	no := func(advice string) error { return fmt.Errorf("%w: %w", ErrRefused, &Told{Status: 403, Advice: advice}) }
	d.do = func(n int, _ Step) (bool, error) {
		if n == 1 {
			return false, no("give the key the right")
		}
		return true, nil
	}
	s := change(t, r, newAddress("partner"), newRule("api", "1"))
	if kept, err := r.State(s.ID); err != nil || kept.Advice != "Give the key the right." || kept.Reason() != kept.Why+" "+kept.Advice {
		t.Errorf("%v: %q", err, kept.Reason())
	}
	if s.Where != NotDone || !strings.Contains(s.Why, "refused a step") || d.says() != was || d.came != 3 {
		t.Errorf("%s %s, the device has %q after %d steps", s.Where, s.Why, d.says(), d.came)
	}
	// It refuses to take it back, too. Then the end says that a part is there.
	r, d, _ = relay(t)
	d.do = func(n int, _ Step) (bool, error) {
		switch {
		case n == 1:
			return false, no("give the key the right")
		case n > 1:
			return false, no("something else")
		}
		return true, nil
	}
	if s = change(t, r, newAddress("partner"), newRule("api", "1")); s.Advice != "Give the key the right." {
		t.Errorf("not the advice of the first refusal: %q", s.Advice)
	}
	if s.Where != Different || !strings.HasSuffix(d.says(), "partner") {
		t.Errorf("%s %s %q", s.Where, s.Why, d.says())
	}
	// What has to stay holds nothing else back, and the end says why it stays.
	r, d, _ = relay(t)
	was = d.says()
	d.do = func(n int, s Step) (bool, error) {
		switch {
		case n == 2:
			return false, no("give the key the right")
		case s.Action == Delete && s.Object != RuleObject:
			return false, &KeptError{&InUseError{Object: s.Object, ID: s.ID, By: []string{"something new"}}}
		}
		return true, nil
	}
	loads := d.load
	if s = change(t, r, newAddress("partner"), newAddress("other"), newRule("api", "1")); s.Where != Different || d.came != 5 || d.load != loads+1 || d.says() == was ||
		!strings.HasPrefix(s.Advice, "Give the key the right. Something that was to be deleted stays: ") || strings.Count(s.Advice, "still in use: something new.") != 2 {
		t.Errorf("%s %q after %d steps, loaded %d times: %q", s.Where, s.Reason(), d.came, d.load-loads, d.says())
	}
	// Somebody else changed something when it refuses. The advice is kept all the same.
	r, d, _ = relay(t)
	d.do = func(int, Step) (bool, error) {
		d.rules = d.rules[:2]
		return false, no("give the key the right")
	}
	if s = change(t, r, newRule("api", "1")); s.Where != Different || s.Advice != "Give the key the right." {
		t.Errorf("%s %q", s.Where, s.Advice)
	}
}

// An error of the encrypted connection doesn't ask to send a change again.
func TestBrokenDoesNotAskToTryAgain(t *testing.T) {
	err := Broken(&net.OpError{Op: "local error", Err: errors.New("tls: bad record MAC")}, true)
	if !strings.HasPrefix(err.Error(), Unknown) || strings.Contains(err.Error(), "try again,") {
		t.Error(err)
	}
}

// The answer to a step gets lost. The relay looks what is there, and never sends it again.
func TestALostAnswer(t *testing.T) {
	lost := errors.New("no answer")
	for name, c := range map[string]struct {
		in      bool // the device did it all the same
		reverts bool
		where   string
		later   string
		has     string
		came    int
	}{
		"it is there":               {true, false, Done, Done, "web mail api rest office", 1},
		"it is not there":           {false, false, Started, NotDone, "web mail rest office", 1},
		"not there, and taken back": {false, true, NotDone, NotDone, "web mail rest office", 1},
	} {
		r, d, now := relay(t)
		d.reverts = c.reverts
		d.do = func(int, Step) (bool, error) { return c.in, lost }
		s := change(t, r, newRule("api", "3"))
		if s.Where != c.where || d.says() != c.has || d.came != c.came {
			t.Errorf("%s: %s %s, %q after %d", name, s.Where, s.Why, d.says(), d.came)
		}
		*now = now.Add(10 * time.Minute)
		if err := r.Finish(t.Context()); err != nil {
			t.Error(err)
		}
		if s, err := r.State(s.ID); err != nil || s.Where != c.later || d.came != c.came {
			t.Errorf("%s later: %v %s", name, err, s.Where)
		}
	}
}

// The first step is done and nobody knows about the second. Finish says it for each step and sends nothing.
func TestStoppedInTheMiddle(t *testing.T) {
	r, d, now := relay(t)
	d.do = func(n int, _ Step) (bool, error) {
		if n == 1 {
			return false, errors.New("no answer")
		}
		return true, nil
	}
	s := change(t, r, newAddress("partner"), newRule("api", "1"))
	if s.Where != Started {
		t.Fatalf("%s %s", s.Where, s.Why)
	}
	*now = now.Add(10 * time.Minute)
	if err := r.Finish(t.Context()); err != nil {
		t.Fatal(err)
	}
	if s, err := r.State(s.ID); err != nil || s.Where != Different || !strings.Contains(s.Why, "Step 1: done. Step 2: not done.") || d.came != 2 {
		t.Errorf("%v %s %s, %d steps", err, s.Where, s.Why, d.came)
	}
}

// Between the preview and the approval, or while it runs, somebody else changes something.
func TestSomebodyElse(t *testing.T) {
	other := thing(RuleObject, "50", "theirs", map[string][]string{"source": {"office"}, "port": {"22"}, "action": {"pass"}, Comment: {""}, Status: {"enable"}})
	steps := map[string]Step{"add": newRule("api", "3"), "delete": {Action: Delete, Object: RuleObject, ID: "2"}, "move": {Action: Move, Object: RuleObject, ID: "3", Next: "1"}}
	for name, s := range steps {
		r, d, _ := relay(t)
		p, err := r.Prepare(t.Context(), Wish{Device: "fw", Steps: []Step{s}, For: bea})
		if err != nil {
			t.Fatal(err)
		}
		d.rules = append(slices.Clone(d.rules), other)
		if s, err := r.Approve(t.Context(), p.ID, p.Hash(), "root"); err != nil || s.Where != NotDone || !strings.Contains(s.Why, "list on the device changed") || d.came != 0 {
			t.Errorf("%s before: %v %s %s", name, err, s.Where, s.Why)
		}
		r, d, _ = relay(t)
		d.do = func(int, Step) (bool, error) { d.rules = append(slices.Clone(d.rules), other); return true, nil }
		if s := change(t, r, s); s.Where != Different {
			t.Errorf("%s meanwhile: %s %s", name, s.Where, s.Why)
		}
	}
}

// What somebody changed since stays, and taking back says why.
func TestNotTakenBack(t *testing.T) {
	edit := func(d *device, i int) {
		d.rules[i].Fields = maps.Clone(d.rules[i].Fields)
		d.rules[i].Fields["more"] = "other"
	}
	for name, c := range map[string]struct {
		step  Step
		since func(d *device)
		want  string
	}{
		"a new one that was changed": {newRule("api", ""), func(d *device) { edit(d, 3) }, "changed this new rule since"},
		"a new one that is gone":     {newRule("api", ""), func(d *device) { d.rules = d.rules[:3] }, "not there"},
		"another order":              {Step{Action: Move, Object: RuleObject, ID: "3", Next: "1"}, func(d *device) { slices.Reverse(d.rules) }, "changed the order since"},
		"the neighbor is gone":       {Step{Action: Delete, Object: RuleObject, ID: "2"}, func(d *device) { d.rules = d.rules[:1] }, "right after it is not there"},
		"an address in use":          {newAddress("partner"), func(d *device) { d.inUse = d.addresses[1].ID }, "a rule uses this address"},
		"on again, but wider":        {Step{Action: Edit, Object: RuleObject, ID: "1", Values: []Value{{Field: Status, After: []string{"disable"}}}}, func(d *device) { edit(d, 0) }, "something else in this rule changed"},
	} {
		r, d, _ := relay(t)
		s := change(t, r, c.step)
		c.since(d)
		if _, err := r.TakeBack(t.Context(), s.ID, bea); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestStepsRefused(t *testing.T) {
	value := func(field string, after ...string) Step {
		return Step{Action: Edit, Object: RuleObject, ID: "1", Values: []Value{{Field: field, After: after}}}
	}
	without := newRule("api", "")
	without.Values = without.Values[1:]
	many := make([]Step, mostSteps+1)
	for name, c := range map[string]struct {
		steps []Step
		want  string
	}{
		"an action that isn't there":  {[]Step{{Action: Edit, Object: "address", ID: "7", Values: []Value{{Field: "network", After: []string{"192.0.2.0/25"}}}}}, "no such change"},
		"an object that isn't there":  {[]Step{{Action: Delete, Object: "user", ID: "1"}}, "no such change"},
		"a field that isn't there":    {[]Step{value("password", "x")}, "no such change"},
		"a place that isn't there":    {[]Step{{Action: Move, Object: RuleObject, ID: "1", Next: "99"}}, "is not there"},
		"right before itself":         {[]Step{{Action: Move, Object: RuleObject, ID: "1", Next: "1"}}, "is not there"},
		"where it is already":         {[]Step{{Action: Move, Object: RuleObject, ID: "1", Next: "2"}}, "there already"},
		"no source":                   {[]Step{without}, "needs the field source"},
		"nothing in a list":           {[]Step{value("source")}, "empty"},
		"twice in a list":             {[]Step{value("source", "guests", "guests")}, "twice"},
		"another action":              {[]Step{value("action", "log")}, "doesn't know this value"},
		"a port that is none":         {[]Step{value("port", "0")}, "doesn't know this value"},
		"ports the wrong way":         {[]Step{value("port", "90-80")}, "doesn't know this value"},
		"a line end":                  {[]Step{value(Comment, "a\nb")}, "line end"},
		"no step":                     {nil, "no such change"},
		"too many":                    {many, "at most"},
		"the same one twice":          {[]Step{value(Comment, "x"), value("port", "80")}, "about the same rule"},
		"a network with a wrong mask": {[]Step{{Action: Add, Object: "address", Name: "x", Values: []Value{{Field: "network", After: []string{"192.0.2.1/24"}}}}}, "doesn't know this value"},
		"nothing to change":           {[]Step{{Action: Edit, Object: RuleObject, ID: "1"}}, "changes nothing"},
		"a new one without a name":    {[]Step{newRule("", "")}, "needs a name"},
	} {
		r, d, _ := relay(t)
		if _, err := r.Prepare(t.Context(), Wish{Device: "fw", Steps: c.steps, For: bea}); err == nil || !strings.Contains(err.Error(), c.want) || d.came != 0 {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Each part of a step is in the text that somebody approves.
func TestTheTextHoldsEachPart(t *testing.T) {
	base := func() Preview {
		return Preview{ID: "N", Relay: "office", RelayID: "r-1", Device: "fw", Order: map[string]string{RuleObject: "o"}, Steps: []Step{
			{Action: Move, Object: RuleObject, ID: "3", Name: "rest", Next: "1", NextName: "web", Was: "4", WasName: "last", Whole: "w"},
			{Action: Edit, Object: RuleObject, ID: "2", Name: "mail", Values: []Value{{Field: "port", Before: []string{"25"}, After: []string{"587"}}}, Effects: []string{"e"}}}}
	}
	for name, do := range map[string]func(p *Preview){
		"relay": func(p *Preview) { p.RelayID = "r-2" }, "order": func(p *Preview) { p.Order[RuleObject] = "x" }, "action": func(p *Preview) { p.Steps[0].Action = Delete },
		"object": func(p *Preview) { p.Steps[0].Object = "address" }, "id": func(p *Preview) { p.Steps[0].ID = "5" }, "name": func(p *Preview) { p.Steps[0].Name = "x" },
		"next": func(p *Preview) { p.Steps[0].Next = "2" }, "next name": func(p *Preview) { p.Steps[0].NextName = "x" }, "was": func(p *Preview) { p.Steps[0].Was = "2" },
		"whole": func(p *Preview) { p.Steps[0].Whole = "x" }, "field": func(p *Preview) { p.Steps[1].Values[0].Field = "x" }, "before": func(p *Preview) { p.Steps[1].Values[0].Before = nil },
		"after": func(p *Preview) { p.Steps[1].Values[0].After = []string{"587", "465"} }, "effect": func(p *Preview) { p.Steps[1].Effects = nil }, "one less": func(p *Preview) { p.Steps = p.Steps[:1] },
	} {
		p, q := base(), base()
		do(&q)
		if p.Hash() == q.Hash() {
			t.Errorf("%s is not in the text", name)
		}
	}
}

// A change that v0.7.0 did can still be read and taken back.
func TestChangeOfAnOlderRelay(t *testing.T) {
	r, d, _ := relay(t)
	d.rules[0].Fields["text"], d.rules[0].Values[Comment] = "a", []string{"a"} // one text, as every value was then
	t0, _ := d.Read(t.Context(), RuleObject, "1")
	whole, err := sumOf(t0.Fields)
	if err != nil {
		t.Fatal(err)
	}
	d.rules[0].Fields["text"], d.rules[0].Values[Comment] = "b", []string{"b"}
	const id = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	b, err := json.Marshal(map[string]any{"id": id, "relay": "office", "device": "fw", "kind": Comment, "rule": "1", "rule_name": "web", "before": "a", "after": "b", "rule_sha256": whole, "for": bea, "where": Done, "turn": 1})
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(os.MkdirAll(r.Dir, 0o700), os.WriteFile(filepath.Join(r.Dir, id+".json"), b, 0o600)); err != nil {
		t.Fatal(err)
	}
	s, err := r.State(id)
	if err != nil {
		t.Fatal(err)
	}
	if where, _, err := r.look(t.Context(), d, &s, true); err != nil || where != Done {
		t.Errorf("%v %s", err, where)
	}
	p, err := r.TakeBack(t.Context(), id, bea)
	if err != nil {
		t.Fatal(err)
	}
	if s, err := r.Approve(t.Context(), p.ID, p.Hash(), "root"); err != nil || s.Where != Done || d.rules[0].Values[Comment][0] != "a" {
		t.Errorf("%v %s %s", err, s.Where, s.Why)
	}
}

// A change that was undone says so, until its undoing is undone, too.
func TestTakenBack(t *testing.T) {
	r, _, _ := relay(t)
	first := change(t, r, Step{Action: Delete, Object: RuleObject, ID: "2"})
	last := first.ID
	for _, want := range []string{TakenBack, Done} {
		p, err := r.TakeBack(t.Context(), last, bea)
		if err != nil {
			t.Fatal(err)
		}
		if s, err := r.Approve(t.Context(), p.ID, p.Hash(), "root"); err != nil || s.Where != Done {
			t.Fatalf("%v %s %s", err, s.Where, s.Why)
		}
		s, err := r.State(first.ID)
		if err != nil || s.Where != want || want == TakenBack && s.UndoneBy != p.ID {
			t.Errorf("%v %s, undone by %q", err, s.Where, s.UndoneBy)
		}
		last = p.ID
	}
}

// A new or deleted object has one line for each field, so that a person can read all of it.
func TestTheTextOfWhatComesAndGoes(t *testing.T) {
	values := []Value{{Field: "source", Before: []string{"a", "b"}, After: []string{"a", "b"}}, {Field: "action", Before: []string{"block"}, After: []string{"block"}}}
	for action, want := range map[string]string{Add: "With:     source: \"a\", \"b\"\nWith:     action: \"block\"\n", Delete: "Has:      source: \"a\", \"b\"\nHas:      action: \"block\"\n"} {
		if text := (Preview{Steps: []Step{{Action: action, Object: RuleObject, ID: "7", Name: "x", Values: values}}}).Text(); !strings.Contains(text, want) || strings.Contains(text, "Before") {
			t.Errorf("%s:\n%s", action, text)
		}
	}
}

// What a change relies on is as it was at the preview, or nothing is sent. The reason names it, but no name that stays in the relay.
func TestReliesOn(t *testing.T) {
	office, web := Use{"address", "Office", "aa"}, Use{"service", "web", "bb"}
	for name, c := range map[string]struct {
		was, is []Use
		hide    bool
		where   string
		why     string
	}{
		"the same":              {[]Use{office, web}, []Use{web, office}, false, Done, ""},
		"another inside":        {[]Use{office, web}, []Use{{"address", "Office", "cc"}, web}, false, NotDone, `The address "Office" changed since the preview.`},
		"gone":                  {[]Use{office, web}, []Use{office}, false, NotDone, `The service "web" changed since the preview.`},
		"one more":              {[]Use{office}, []Use{office, web}, false, NotDone, `The service "web" changed since the preview.`},
		"not readable any more": {[]Use{office}, []Use{{"address", "Office", ""}}, false, NotDone, `The address "Office" changed since the preview.`},
		"never readable":        {[]Use{{"schedule", "nights", ""}}, []Use{{"schedule", "nights", ""}}, false, Done, ""},
		"with a hidden name":    {[]Use{office}, []Use{{"address", "Office", "cc"}}, true, NotDone, "The address (name not shown) changed since the preview."},
	} {
		t.Run(name, func(t *testing.T) {
			r, d, now := relay(t)
			r.Hides = func(string) bool { return c.hide }
			d.uses = c.was
			p, err := r.Prepare(t.Context(), Wish{Device: "fw", Steps: []Step{{Action: Edit, Object: RuleObject, ID: "1", Values: []Value{{Field: "port", After: []string{"8443"}}}}}, For: bea})
			if err != nil {
				t.Fatal(err)
			}
			if name == "never readable" && !strings.Contains(p.Text(), `so it only knows their names: schedule "nights"`) {
				t.Errorf("the person doesn't learn it: %s", p.Text())
			}
			d.uses = c.is
			*now = now.Add(23 * time.Hour)
			s, err := r.Approve(t.Context(), p.ID, p.Hash(), "root")
			if err != nil || s.Where != c.where || s.Why != c.why || (d.came != 0) != (c.where == Done) {
				t.Errorf("%v %s %q, %d steps", err, s.Where, s.Why, d.came)
			}
		})
	}
}

// A change waits through a clean-up and a new start of the relay. One of another version that says less doesn't begin.
func TestWaitsThroughANewStart(t *testing.T) {
	r, d, now := relay(t)
	var all []Preview
	for _, port := range []string{"8443", "9443"} {
		p, err := r.Prepare(t.Context(), Wish{Device: "fw", Steps: []Step{{Action: Edit, Object: RuleObject, ID: "1", Values: []Value{{Field: "port", After: []string{port}}}}}, For: bea})
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, p)
	}
	*now = now.Add(23 * time.Hour)
	r = &Relay{Name: r.Name, ID: r.ID, Version: "the next", Dir: r.Dir, Log: r.Log, Devices: r.Devices, Hides: r.Hides, Now: r.Now}
	if err := r.Finish(t.Context()); err != nil {
		t.Fatal(err)
	}
	if open, err := r.Open(); err != nil || len(open) != 2 {
		t.Fatalf("%v, %d wait", err, len(open))
	}
	file := r.path(all[0].ID, ".json")
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, bytes.Replace(b, []byte(`"uses":[],`), nil, 1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Approve(t.Context(), all[0].ID, all[0].Hash(), "root"); err == nil || !strings.Contains(err.Error(), "another version of the relay prepared this change") || d.came != 0 {
		t.Errorf("%v, %d steps", err, d.came)
	}
	if s, err := r.Approve(t.Context(), all[1].ID, all[1].Hash(), "root"); err != nil || s.Where != Done {
		t.Errorf("%v %+v", err, s)
	}
}

// Can the corrected change not be written down, the one before still waits. One of another device is never replaced.
func TestTheOldOneStays(t *testing.T) {
	r, d, _ := relay(t)
	r.Devices["other"] = d
	wish := func(device, port, instead string) (Preview, error) {
		return r.Prepare(t.Context(), Wish{Device: device, Instead: instead, Steps: []Step{{Action: Edit, Object: RuleObject, ID: "1", Values: []Value{{Field: "port", After: []string{port}}}}}, For: bea})
	}
	first, err := wish("fw", "8443", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wish("other", "9443", first.ID); err == nil || !strings.Contains(err.Error(), "is for another device") {
		t.Error(err)
	}
	if os.Geteuid() != 0 && runtime.GOOS != "windows" { // nothing stops root
		if err := os.Chmod(r.Dir, 0o500); err != nil {
			t.Fatal(err)
		}
		if _, err := wish("fw", "9443", first.ID); err == nil {
			t.Error("it was written")
		}
		if err := os.Chmod(r.Dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if s, err := r.State(first.ID); err != nil || s.Where != Prepared {
		t.Errorf("%v %+v", err, s)
	}
}

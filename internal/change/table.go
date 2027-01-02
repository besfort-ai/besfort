// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package change

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// What a step does with an object.
const (
	Add    = "add"
	Edit   = "edit"
	Delete = "delete"
	Move   = "move"
)

// Table says what the relay can change on a device. The objects have the words of the relay, such as "rule", and so do the fields.
type Table map[string]Object

// Object is one kind of thing on a device.
type Object struct {
	Actions []string // nothing else goes out
	Ordered bool     // its place in the list says what it does
	Right   string   // what the key for changes needs, in the words of the device
	Fields  map[string]Field
	// Places are the fields that the device writes by itself for an object that is there, such as its place in the list. That
	// they differ says nothing.
	Places []string
	// Given are the fields that the device writes itself, such as an ID. A new object has its own.
	Given []string
	// Private are fields that the relay never keeps, such as what is in an alias. That they change is still seen.
	Private []string
	// Blind are the actions of which the device never shows whether it does what it saved.
	Blind []string
	// Again says that a new object can get the ID of one that is gone. Then one change can't delete one first and add
	// another after it.
	Again bool
	// Effects are for each action a sentence for the person who approves, such as what doesn't come back after a delete. Under
	// Return stands the one for a deleted object that comes back.
	Effects map[string]string
	// Off is the value of an object that does nothing, such as a rule that is switched off. Before and after a step like this,
	// no traffic changes.
	Off Value
	// First are the sentences that the text of a change begins with.
	First []string
	// Bare takes the marks out that stand in place of a value, so that none of them goes back to the device. Without it, there are none.
	Bare func(fields map[string]any) map[string]any
}

func (o Object) bare(fields map[string]any) map[string]any {
	if o.Bare == nil {
		return maps.Clone(fields)
	}
	return o.Bare(fields)
}

// Return is no action: a deleted object comes back with Add, whole as it was.
const Return = "return"

const offEffect = "it is switched off and stays off, so no traffic changes now"

// off says whether this is the value of an object that does nothing.
func (o Object) off(got []string) bool { return o.Off.Field != "" && slices.Equal(got, o.Off.After) }

// Field is one field of an object.
type Field struct {
	Name   string   // on the device
	Also   []string // more fields on the device that change with it, such as the same value in words
	Is     string
	Of     []string // the choices, or the kinds of object whose names it takes
	Needed bool     // a new object has to have it
	New    bool     // only a new object takes it
	Note   string   // for whoever asks for a change: what the values mean, where the words don't say it
	// Whole says that it is only put back when nothing else in the object changed since.
	Whole bool
	// Effect is a sentence for the person who approves. Without one, the text shows only before and after.
	Effect func(before, after []string) string
	// No says why the relay never changes this field.
	No string
	// Fits says why an Own field doesn't take these values.
	Fits func(values []string) error
}

// What a field takes.
const (
	Words   = "words"   // a text of their own, on one line
	Choice  = "choice"  // one of a few words
	Names   = "names"   // of objects that are there
	Network = "network" // addresses or networks
	Ports   = "ports"
)

// Value is one field in a step. A field with one value has one entry.
type Value struct {
	Field  string   `json:"field"`
	Before []string `json:"before,omitempty"`
	After  []string `json:"after,omitempty"`
}

// Step is one thing that a change does.
type Step struct {
	Action string  `json:"action"`
	Object string  `json:"object"`
	ID     string  `json:"id,omitempty"` // on the device. A new object gets it there
	Name   string  `json:"name"`
	Values []Value `json:"values,omitempty"`
	Back   bool    `json:"back,omitempty"`     // it only puts back what was there before
	Next   string  `json:"next,omitempty"`     // for add and move: the ID of the one that comes right after it. Empty is the end
	Was    string  `json:"was_next,omitempty"` // for move and delete: the same, as it was
	Whole  string  `json:"sha256,omitempty"`   // of the object before
	Rest   string  `json:"rest_sha256,omitempty"`

	Effects  []string `json:"effects,omitempty"`
	Placed   bool     `json:"placed,omitempty"` // the place in the list is a part of this step
	NextName string   `json:"next_name,omitempty"`
	WasName  string   `json:"was_name,omitempty"`
	// All is the whole object of a delete, and of the add that undoes it. Whole is its hash.
	All map[string]any `json:"all,omitempty"`

	First []string          `json:"first,omitempty"` // what the text begins with
	Final bool              `json:"final,omitempty"` // it can't be taken back
	Each  map[string]string `json:"each,omitempty"`  // a hash for each field of a setting before
	Lost  []string          `json:"lost,omitempty"`  // the fields of a deleted entry that can't come back
}

// back is the step that undoes this one.
func (s Step) back() Step {
	b := Step{Action: s.Action, Object: s.Object, ID: s.ID, Name: s.Name, Next: s.Was, Was: s.Next, NextName: s.WasName, WasName: s.NextName, Placed: s.Placed, All: s.All, Lost: s.Lost}
	for _, v := range s.Values {
		b.Values = append(b.Values, Value{Field: v.Field, Before: v.After, After: v.Before})
	}
	switch s.Action {
	case Add:
		b.Action = Delete
	case Delete:
		b.Action, b.ID = Add, ""
	}
	return b
}

// check refuses a step that the table doesn't have, or a value that the field doesn't take. It is the same for what an AI
// client asks and for what goes out.
func (t Table) check(ctx context.Context, s Step) error {
	o, ok := t[s.Object]
	if !ok || !slices.Contains(o.Actions, s.Action) {
		return errors.New("the relay knows no such change")
	}
	if (s.Action == Add) != (s.ID == "") {
		return fmt.Errorf("a new %s has no number yet, and every other step needs one", s.Object)
	}
	if s.Action == Add {
		if s.Name == "" {
			return fmt.Errorf("a new %s needs a name", s.Object)
		}
		if s.All == nil {
			if err := written(ctx, s.Name); err != nil {
				return fmt.Errorf("the name: %w", err)
			}
		}
	}
	if s.Action == Move && !o.Ordered {
		return fmt.Errorf("the place of a %s says nothing", s.Object)
	}
	seen := map[string]bool{}
	for _, v := range s.Values {
		f, ok := o.Fields[v.Field]
		if !ok || seen[v.Field] {
			return errors.New("the relay knows no such change")
		}
		seen[v.Field] = true
		if f.New && s.Action == Edit {
			return fmt.Errorf("the %s of a %s stays. Make a new one instead", v.Field, s.Object)
		}
		if s.All != nil {
			continue // it only says what goes, or what comes back
		}
		if err := f.Takes(ctx, v.After); err != nil {
			return fmt.Errorf("the new %s: %w", v.Field, err)
		}
	}
	switch {
	case s.Action == Edit && len(s.Values) == 0:
		return errors.New("this step changes nothing")
	case s.Action == Move && len(s.Values) != 0:
		return errors.New("a step moves an object or changes its fields, not both")
	case s.Action == Add:
		for _, name := range slices.Sorted(maps.Keys(o.Fields)) {
			if o.Fields[name].Needed && !seen[name] {
				return fmt.Errorf("a new %s needs the field %s", s.Object, name)
			}
		}
	}
	return nil
}

// removed is what stands in an answer in place of a text: the relay's own words, and the signs of a device for a password.
var removed = regexp.MustCompile(`(?i)removed by relay:|\[removed:|cut by relay:|\((?:name |secret, |about people, )?not shown\)|^\s*(?:\*{4,}|ENC(?:\s+X+)?)\s*$`)

// removedOwn is what else stands in place of a value in an entry of a table in the words of the device. In the comment of a rule, it is
// a text like every other.
var removedOwn = regexp.MustCompile(`(?i)\(not described, not shown\)|\(long text, not shown|\(not sent by the FortiGate\)|^\s*(?:[*•]{3,}|\(empty\))\s*$|^\s*(?-i:ENC)\s+\S+\s*$`)

// IsMark says whether a text in such an entry stands in place of a value that isn't shown, in the words of the relay or of a device.
func IsMark(s string) bool { return removed.MatchString(s) || removedOwn.MatchString(s) }

var errMark = errors.New("it holds a text that stands in the place of something that isn't shown. Leave this field out, and it stays as it is")

// written refuses a new value that shown refuses, or that only stands in the place of another one.
func written(ctx context.Context, s string) error {
	if removed.MatchString(s) {
		return errMark
	}
	return shown(ctx, s)
}

// Takes says why the relay doesn't write these values into the field.
func (f Field) Takes(ctx context.Context, all []string) error {
	if f.No != "" {
		return errors.New(f.No)
	}
	if (f.Is == Words || f.Is == Choice) && len(all) != 1 {
		return errors.New("it takes one value")
	}
	if len(all) == 0 && f.Needed {
		return errors.New("it is empty")
	}
	if len(all) > mostValues {
		return fmt.Errorf("it has more than %d values", mostValues)
	}
	for i, v := range all {
		if err := written(ctx, v); err != nil {
			return err
		}
		if f.Is == Own && IsMark(v) {
			return errMark
		}
		if slices.Contains(all[:i], v) {
			return errors.New("a value is in it twice")
		}
		ok := false
		switch f.Is {
		case Words, Own:
			ok = true
		case Choice:
			ok = slices.Contains(f.Of, v)
		case Names:
			ok = v != ""
		case Network:
			_, a := netip.ParseAddr(v)
			p, n := netip.ParsePrefix(v)
			ok = a == nil && !strings.Contains(v, "%") || n == nil && p == p.Masked()
		case Ports:
			ok = IsPorts(v)
		}
		if !ok {
			return errors.New("the relay doesn't know this value for it")
		}
	}
	if f.Is == Own {
		return f.Fits(all)
	}
	return nil
}

const mostValues = 200

// IsPorts takes 443 and 8000-8080.
func IsPorts(s string) bool {
	from, to, more := strings.Cut(s, "-")
	if !more {
		to = from
	}
	a, err := strconv.Atoi(from)
	b, err2 := strconv.Atoi(to)
	return err == nil && err2 == nil && a >= 1 && a <= b && b <= 65535 && strconv.Itoa(a) == from && strconv.Itoa(b) == to
}

// Thing is one object as the device sent it just now.
type Thing struct {
	ID     string
	Name   string
	Values map[string][]string // each field of the table that the device sent
	Fields map[string]any      // all of it, so that a change of anything is seen
	Waits  bool                // what is saved is not what the device does
	Blind  []string            // the fields of which the device never shows whether it does what it saved
	Lists  map[string][]string // lists inside an entry, for the text of a delete
	Lost   []string            // the fields that the relay couldn't put back after a delete
	// Never names a field with a value that the relay never writes, and says why. Empty is none.
	Never string
}

// rest is the hash of the object without the fields of this step.
func (o Object) rest(t Thing, values []Value) (string, error) {
	fields := maps.Clone(t.Fields)
	for _, name := range o.Places {
		delete(fields, name)
	}
	for _, v := range values {
		f := o.Fields[v.Field]
		delete(fields, f.Name)
		for _, also := range f.Also {
			delete(fields, also)
		}
	}
	return sumOf(fields)
}

// has says whether the object has the values that this step writes.
func (t Thing) has(values []Value) bool {
	for _, v := range values {
		if got, ok := t.Values[v.Field]; !ok || !slices.Equal(got, v.After) {
			return false
		}
	}
	return true
}

// same says whether this is the object that was deleted, made again. The device gives it a new ID and a new place. A field that
// it did not have before, as after an update of the device, has no value to compare with.
func (o Object) same(t Thing, all map[string]any) (bool, error) {
	var sums [2]string
	for i, fields := range []map[string]any{t.Fields, all} {
		fields = o.bare(fields)
		for _, name := range slices.Concat(o.Given, o.Places, o.Private) {
			delete(fields, name)
		}
		maps.DeleteFunc(fields, func(name string, _ any) bool { _, had := all[name]; return !had })
		var err error
		if sums[i], err = sumOf(fields); err != nil {
			return false, err
		}
	}
	return sums[0] == sums[1], nil
}

// nextTo is the ID of the object that comes right after this one, and whether this one is there at all.
func nextTo(all []Thing, id string) (next string, there bool) {
	i := slices.IndexFunc(all, func(t Thing) bool { return t.ID == id })
	switch {
	case i < 0:
		return "", false
	case i+1 < len(all):
		return all[i+1].ID, true
	}
	return "", true
}

// LoggingEffect is what a person has to know about the logging of a rule.
func LoggingEffect(_, after []string) string {
	if slices.Equal(after, []string{"all"}) {
		return "the firewall logs every session of this rule. That needs more space. No traffic changes"
	}
	return "the firewall logs less of this rule, or nothing. No traffic changes"
}

// StatusEffect is what a person has to know when a rule goes off or on.
func StatusEffect(_, after []string) string {
	if slices.Equal(after, []string{"disable"}) {
		return "THIS CHANGES TRAFFIC. The rule no longer allows or denies anything. The rules below it decide, and connections can break"
	}
	return "THIS CHANGES TRAFFIC. The rule allows or denies again what it says, before the rules below it"
}

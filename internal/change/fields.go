// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package change

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
)

// ErrVersion refuses a device whose version nobody can read.
var ErrVersion = errors.New("the relay can't read which version this device has, so it changes nothing")

// Fields are what a device sends with every object of a kind in the versions that the relay is made for, each with its kind.
// Another version can send something else. Then only the needed ones have to be there.
type Fields struct {
	kinds  map[string]string
	more   func(name string) (kind string) // for a field that not every object has. Empty for one that the relay doesn't know
	needed map[string]bool
}

// The kinds of a field. Known is one of the first three, for a field that can have any of them.
const (
	Text   = "text"
	Number = "number"
	List   = "list" // of objects
	Part   = "part" // an object with fields of its own
	Known  = "known"
)

// NewFields takes the names of each kind, with spaces between them.
func NewFields(names map[string]string, more func(name string) (kind string)) Fields {
	f := Fields{map[string]string{}, more, map[string]bool{}}
	for kind, all := range names {
		for name := range strings.FieldsSeq(all) {
			f.kinds[name] = kind
		}
	}
	return f
}

// Needs names the fields without which the relay can't tell what an object does, or whether a change is safe.
func (f Fields) Needs(names string) Fields {
	f.needed = map[string]bool{}
	for name := range strings.FieldsSeq(names) {
		f.needed[name] = true
	}
	return f
}

// Always says whether every object has this field in the versions that the relay is made for.
func (f Fields) Always(name string) bool { return f.kinds[name] != "" }

var fieldName = regexp.MustCompile(`^[%@#]?[A-Za-z0-9_.-]{1,64}$`)

// Check says which fields of an object the relay doesn't know, or knows in another form only. It refuses an object without a
// field that the relay needs, or with a needed one in another form. made says that the relay is made for this version: then all
// fields count as needed.
func (f Fields) Check(ctx context.Context, object map[string]any, made bool) (unknown []string, err error) {
	for _, name := range slices.Sorted(maps.Keys(f.kinds)) {
		if _, ok := object[name]; !ok && (made || f.needed[name]) {
			return nil, fmt.Errorf("the device sent this one without the field %q, so the relay changes nothing", name)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(object)) {
		want := f.kinds[name]
		if want == "" {
			want = f.more(name)
		}
		has := kindOf(object[name])
		switch {
		case want != "" && (want == has || want == Known && has != "" && has != Part):
		case !fieldName.MatchString(name) || shown(ctx, name) != nil: // the device could write anything there
			return nil, errors.New("the device sent this one with a field whose name the relay can't show, so the relay changes nothing")
		case want != "" && (made || f.needed[name]):
			return nil, fmt.Errorf("the device sent the field %q in a form that the relay doesn't know, so the relay changes nothing", name)
		default:
			unknown = append(unknown, name)
		}
	}
	return unknown, nil
}

// Knows says whether the relay knows a field with this name.
func (f Fields) Knows(name string) bool { return f.kinds[name] != "" || f.more(name) != "" }

// Strange are those of these names that the relay doesn't know.
func (f Fields) Strange(names []string) []string {
	return slices.DeleteFunc(slices.Clone(names), f.Knows)
}

// Needed says whether an object without this field is refused on every version.
func (f Fields) Needed(name string) bool { return f.needed[name] }

// Unknown are those of these names that the relay doesn't know. It refuses one that nobody may see.
func (f Fields) Unknown(ctx context.Context, names []string) ([]string, error) {
	object := map[string]any{}
	for _, name := range names {
		if !f.Knows(name) {
			object[name] = nil
		}
	}
	return Fields{map[string]string{}, f.more, nil}.Check(ctx, object, false)
}

// Lacks is the first field that every object should have and that is not among these names.
func (f Fields) Lacks(names []string) string {
	for _, name := range slices.Sorted(maps.Keys(f.kinds)) {
		if !slices.Contains(names, name) {
			return name
		}
	}
	return ""
}

// CameBack looks at a deleted object before it comes back. now are the objects of its kind that are there, and goes says which
// fields are sent for one. It refuses when the device no longer has a field of it, as after an update. unknown are the fields of the
// object that the relay doesn't know. The notes name those that the device has now and this object did not have.
func (f Fields) CameBack(ctx context.Context, was map[string]any, now []map[string]any, goes func(name string) bool, of, then string) (unknown, notes []string, err error) {
	if unknown, err = f.Check(ctx, was, false); err != nil || len(now) == 0 {
		return unknown, nil, err
	}
	in := map[string]int{}
	for _, one := range now {
		for name := range one {
			in[name]++
		}
	}
	for _, name := range slices.Sorted(maps.Keys(was)) {
		if in[name] == 0 && goes(name) && f.Always(name) {
			return nil, nil, fmt.Errorf("the device no longer sends the field %q, so this can't come back as it was", name)
		}
	}
	var added []string
	for _, name := range slices.Sorted(maps.Keys(in)) {
		if _, had := was[name]; !had && in[name] == len(now) && goes(name) {
			added = append(added, name)
		}
	}
	if _, err = f.Unknown(ctx, added); err != nil || len(added) == 0 {
		return unknown, nil, err
	}
	what := "a field that " + of + " did not have before: "
	if len(added) > 1 {
		what = fmt.Sprintf("%d fields that %s did not have before: ", len(added), of)
	}
	return unknown, []string{"the device has " + what + fewOf(added) + ". " + then}, nil
}

const mostFields = 5 // that a note names

func fewOf(names []string) string {
	few := quoted(names[:min(len(names), mostFields)])
	if len(names) > mostFields {
		few += fmt.Sprintf(" and %d more", len(names)-mostFields)
	}
	return few
}

// UnknownNote names the fields that the relay doesn't know, never what is in them. of says whose they are, such as "rule 5", and
// then what happens to them.
func UnknownNote(names []string, of, then string) []string {
	// What a page of the device shows for a value stands under the same name with % in front.
	names = slices.DeleteFunc(slices.Clone(names), func(name string) bool {
		field, shown := strings.CutPrefix(name, "%")
		return shown && slices.Contains(names, field)
	})
	if len(names) == 0 {
		return nil
	}
	which := "this field of " + of + " does: "
	if len(names) > 1 {
		which = fmt.Sprintf("these %d fields of %s do: ", len(names), of)
	}
	return []string{"the relay doesn't know what " + which + fewOf(names) + ". " + then}
}

// VersionNote is for a version that the relay isn't made for.
func VersionNote(madeFor, has string) string {
	return "Besfort was made for " + madeFor + ". This one has " + has + ". Please check the preview before you approve"
}

func kindOf(v any) string {
	switch v := v.(type) {
	case string:
		return Text
	case json.Number:
		return Number
	case map[string]any:
		return Part
	case []any:
		if !slices.ContainsFunc(v, func(one any) bool { _, ok := one.(map[string]any); return !ok }) {
			return List
		}
	}
	return ""
}

// NotKept takes the values of these fields out of what was sent, for the record: they could be a secret.
func NotKept(sent string, names []string) string {
	var body any
	d := json.NewDecoder(strings.NewReader(sent))
	d.UseNumber()
	if len(names) == 0 || sent == "" {
		return sent
	}
	if d.Decode(&body) != nil {
		return "(not kept)"
	}
	var clean func(v any)
	clean = func(v any) {
		all, _ := v.(map[string]any)
		for name, in := range all {
			if slices.Contains(names, name) {
				all[name] = "(not kept)"
				continue
			}
			clean(in)
		}
	}
	clean(body)
	b, err := json.Marshal(body)
	if err != nil {
		return "(not kept)"
	}
	return string(b)
}

// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package change

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
)

// ErrVersion refuses a version that the guide doesn't name.
var ErrVersion = errors.New("the relay changes rules only on the versions in its guide")

// Fields are what a device sends with every rule in the versions that the relay changes, each with its kind. A newer
// version can send something else. Then the relay changes nothing.
type Fields struct {
	kinds map[string]string
	more  func(name string) (kind string) // for a field that not every rule has. Empty for one that the relay doesn't know
}

// The kinds of a field. Known is one of them, for a field that can have any of the other kinds.
const (
	Text   = "text"
	Number = "number"
	List   = "list" // of objects
	Known  = "known"
)

// NewFields takes the names of each kind, with spaces between them.
func NewFields(names map[string]string, more func(name string) (kind string)) Fields {
	f := Fields{map[string]string{}, more}
	for kind, all := range names {
		for name := range strings.FieldsSeq(all) {
			f.kinds[name] = kind
		}
	}
	return f
}

var fieldName = regexp.MustCompile(`^[%@#]?[A-Za-z0-9_.-]{1,64}$`)

// Check says which field of a rule is missing, new or of another kind.
func (f Fields) Check(rule map[string]any) error {
	for _, name := range slices.Sorted(maps.Keys(f.kinds)) {
		if _, ok := rule[name]; !ok {
			return fmt.Errorf("the device sent this rule without the field %q, so the relay changes nothing", name)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(rule)) {
		want := f.kinds[name]
		if want == "" {
			want = f.more(name)
		}
		has := kindOf(rule[name])
		switch {
		case want != "" && (want == has || want == Known && has != ""):
		case !fieldName.MatchString(name): // the device could write anything there
			return errors.New("the device sent this rule with a field whose name the relay can't show, so the relay changes nothing")
		case want == "":
			return fmt.Errorf("the device sent this rule with the field %q, which the relay doesn't know, so the relay changes nothing", name)
		default:
			return fmt.Errorf("the device sent the field %q of this rule in a form that the relay doesn't know, so the relay changes nothing", name)
		}
	}
	return nil
}

func kindOf(v any) string {
	switch v := v.(type) {
	case string:
		return Text
	case json.Number:
		return Number
	case []any:
		if !slices.ContainsFunc(v, func(one any) bool { _, ok := one.(map[string]any); return !ok }) {
			return List
		}
	}
	return ""
}

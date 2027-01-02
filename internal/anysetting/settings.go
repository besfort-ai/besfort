// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package anysetting reads any kind of setting of a device in the device's own words. A device brings the list of its kinds, a
// description of the fields, and the values. This package decides which values may be shown: only those of described
// fields that it doesn't take for a secret.
package anysetting

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/besfort-ai/besfort/pkg/secret"
)

// Source is a device whose settings can be read.
type Source interface {
	// Name is the device's name in the relay.
	Name() string
	// Kinds are the names that the relay knows. A device can have more, and may not have all of them.
	Kinds() []string
	// VersionNote is what a person has to know about the version of the device, or empty.
	VersionNote(ctx context.Context) (string, error)
	// Describe asks what a kind of setting consists of.
	Describe(ctx context.Context, kind string) (*Kind, error)
	// Read gives all entries of a kind, or the only one of a kind that is a single page.
	Read(ctx context.Context, kind *Kind) ([]map[string]any, error)
}

// Kind describes one kind of setting.
type Kind struct {
	Name   string
	Own    string // the name as the device writes it in its answer. Empty when it doesn't say it
	Single bool   // one page and no list
	Key    string // the field that names an entry
	Fields []Field
	Right  string // what a key needs for it, in the words of the device. Empty when nobody knows
}

// Field describes one field of a kind.
type Field struct {
	Name     string
	Type     string
	Help     string
	Values   []string // the ones it takes, when there are only a few
	Default  any      // nil when the device names none
	PointsTo []string // the kinds whose entries it names
	Required bool
	ReadOnly bool
	Secret   bool    // the device says so, or the relay knows it
	Harmless bool    // it only sounds like a secret
	People   bool    // it names people, and they stay in the relay
	Fields   []Field // of a list inside the entry
}

// Marks in place of a value.
const (
	Secret    = "(secret, not shown)" //nolint:gosec // the words in place of one
	People    = "(about people, not shown)"
	EmptyMark = "(empty)"
	LongText  = "(long text, not shown: it can hold a password)"
)

// secretRE is a word in the name of a field that can mean a secret.
var secretRE = regexp.MustCompile(`(?i)pass(w|wd|word|phrase|code)?s?([^a-z]|$)|passw|passphrase|keytab|key[_-]?data|history\d|secret|psk|(^|[^a-z])keys?([^a-z]|$)|key$|token|priv|prv|(^|[^a-z])(otp|pin|seed|hash|salt|auth|credentials?|community|cookie|script|headers?|body|cli|commands?)([^a-z]|$)|seed$|webhook|^code$|voucher[_-]?codes?$`)

// wordRE is where a word begins inside a name such as preJobScript.
var wordRE = regexp.MustCompile(`([a-z0-9])([A-Z])`)

// noSecretRE are words that only have one of these in them.
var noSecretRE = regexp.MustCompile(`(?i)bypass|compass`)

// plainRE are types of values that can't hold a secret: a number, one of a few words, an address, a time.
var plainRE = regexp.MustCompile(`^(integer|number|option|boolean|reference|port|network|ipv[46]-.*|mac-address|time|date|datetime)$`)

// Hidden reports whether the value of a field stays in the relay.
func (f *Field) Hidden() bool { return f.hidden(false) }

// hidden is Hidden for a field in a list. inside says that the name of that list sounds like a secret, such as headers.
func (f *Field) hidden(inside bool) bool {
	return f.Secret || !f.Harmless && len(f.Fields) == 0 && !plainRE.MatchString(f.Type) && (inside || f.sounds())
}

// sounds reports whether the name can mean a secret.
func (f *Field) sounds() bool {
	name := noSecretRE.ReplaceAllString(f.Name, "x")
	return secretRE.MatchString(name) || secretRE.MatchString(wordRE.ReplaceAllString(name, "${1}_$2"))
}

// Entry is one entry as it may be shown.
type Entry struct {
	Values map[string]any `json:"values"`
	// Unknown are fields that the device sent and doesn't describe.
	Unknown []string `json:"not_described,omitempty"`
	// Defaults is how many fields have the value that the device gives by itself.
	Defaults int `json:"fields_at_default,omitempty"`
}

// Show gives the values that may leave the relay. With all, also those that are at their default.
func (k *Kind) Show(values map[string]any, all bool) Entry {
	e := Entry{}
	e.Values = show(k.Fields, values, "", all, false, k.Key, &e)
	slices.Sort(e.Unknown)
	e.Unknown = slices.Compact(e.Unknown)
	return e
}

func show(fields []Field, values map[string]any, at string, all, inside bool, key string, e *Entry) map[string]any {
	out := map[string]any{}
	for name, v := range values {
		i := slices.IndexFunc(fields, func(f Field) bool { return f.Name == name })
		if i < 0 {
			if !strings.HasPrefix(name, "q_") { // what a FortiGate adds for its own pages
				e.Unknown = append(e.Unknown, at+name)
			}
			continue
		}
		f := &fields[i]
		switch {
		case f.hidden(inside):
			if out[name] = Secret; empty(v) {
				out[name] = EmptyMark
			}
		case f.People && !empty(v):
			out[name] = People
		case len(f.Fields) > 0:
			if below := list(f.Fields, v, at+name+".", all, inside || f.sounds(), e); all || !empty(below) {
				out[name] = below
			} else {
				e.Defaults++
			}
		case !all && name != key && f.Default != nil && fmt.Sprint(v) == fmt.Sprint(f.Default):
			e.Defaults++
		case !flat(v):
			e.Unknown = append(e.Unknown, at+name) // the description says nothing about what is inside
		default:
			out[name] = f.may(v)
		}
	}
	return out
}

// longest is how much text goes out from a field that nobody has decided about. More can be a script or a whole page.
const longest = 300

// inText is a value that is a secret whatever the name of its field is: one that the device wrote in place of a password, or an
// address with a password in it. A private key is one, too: see secret.PrivateKey.
var inText = regexp.MustCompile(`^ENC |^[*•]{3,}$|://[^/@\s]*:[^/@\s]*@`)

// may gives a plain value, or a list of them, as it may be shown.
func (f *Field) may(v any) any {
	switch v := v.(type) {
	case string:
		switch {
		case inText.MatchString(v) || secret.PrivateKey(v):
			return Secret
		case !f.Harmless && (len(v) > longest || strings.ContainsAny(strings.TrimSpace(v), "\r\n")):
			return LongText
		}
	case []any:
		out := make([]any, len(v))
		var key secret.KeyLines
		for i, one := range v {
			if text, ok := one.(string); ok && key.Next(text) {
				out[i] = Secret
				continue
			}
			out[i] = f.may(one)
		}
		return out
	case []string:
		out := make([]string, len(v))
		var key secret.KeyLines
		for i, one := range v {
			if out[i] = Secret; !key.Next(one) {
				out[i], _ = f.may(one).(string)
			}
		}
		return out
	}
	return v
}

// list is what stands inside an entry: one more object, or several.
func list(fields []Field, v any, at string, all, inside bool, e *Entry) any {
	switch v := v.(type) {
	case map[string]any:
		return show(fields, v, at, all, inside, "", e)
	case []any:
		out := []any{}
		for _, one := range v {
			object, ok := one.(map[string]any)
			if !ok {
				e.Unknown = append(e.Unknown, strings.TrimSuffix(at, "."))
				continue
			}
			out = append(out, show(fields, object, at, all, inside, "", e))
		}
		return out
	case nil:
		return nil
	}
	if !empty(v) {
		e.Unknown = append(e.Unknown, strings.TrimSuffix(at, "."))
	}
	return nil
}

// flat reports whether v is a plain value or a list of them.
func flat(v any) bool {
	switch v := v.(type) {
	case map[string]any:
		return false
	case []any:
		return !slices.ContainsFunc(v, func(one any) bool {
			switch one.(type) {
			case map[string]any, []any:
				return true
			}
			return false
		})
	}
	return true
}

func empty(v any) bool {
	switch v := v.(type) {
	case nil:
		return true
	case string:
		return v == ""
	case []any:
		return len(v) == 0
	case map[string]any:
		return len(v) == 0
	}
	return false
}

// About is a field as an assistant reads it.
type About struct {
	Name     string   `json:"name"`
	Type     string   `json:"type,omitempty"`
	Help     string   `json:"help,omitempty"`
	Values   []string `json:"values,omitempty"`
	Default  any      `json:"default,omitempty"`
	PointsTo []string `json:"points_to,omitempty"`
	Required bool     `json:"required,omitempty"`
	ReadOnly bool     `json:"read_only,omitempty"`
	Secret   bool     `json:"secret,omitempty"`
}

// About lists the fields, those inside a list as list.field.
func (k *Kind) About() []About { return about(k.Fields, "", false) }

func about(fields []Field, at string, inside bool) []About {
	var out []About
	for _, f := range fields {
		a := About{at + f.Name, f.Type, f.Help, f.Values, f.Default, f.PointsTo, f.Required, f.ReadOnly, f.hidden(inside)}
		if a.Secret {
			a.Default = nil
		}
		out = append(out, a)
		out = append(out, about(f.Fields, at+f.Name+".", inside || f.sounds())...)
	}
	return out
}

// Find gives the entry that a name means.
func (k *Kind) Find(all []map[string]any, name string) (map[string]any, error) {
	for _, one := range all {
		if v, ok := one[k.Key]; ok && fmt.Sprint(v) == name {
			return one, nil
		}
	}
	return nil, fmt.Errorf("no entry of %s has this %s. Capital and small letters count", k.Name, k.Key)
}

// Matching are the kinds with all words of text in their name.
func Matching(kinds []string, text string) []string {
	words := strings.FieldsFunc(strings.ToLower(text), func(r rune) bool { return strings.ContainsRune(" /.-_", r) })
	out := []string{}
	for _, k := range slices.Sorted(maps.Keys(set(kinds))) {
		if !slices.ContainsFunc(words, func(w string) bool { return !strings.Contains(k, w) }) {
			out = append(out, k)
		}
	}
	return out
}

func set(all []string) map[string]bool {
	m := map[string]bool{}
	for _, one := range all {
		m[one] = true
	}
	return m
}

// ErrPeople is for a kind that is about people, on a device whose people are to stay in the relay.
var ErrPeople = errors.New("this kind of setting is about people, and hide_users_and_public_addresses is on for this device, so the relay doesn't read it this way")

// Partial means the device has more entries than it sent, for example because the key may not see the rest.
// Read returns the entries that came together with this error so read_settings can show them with a note,
// while callers that need the whole list still see an error.
type Partial struct {
	Of int
}

func (p Partial) Error() string {
	return fmt.Sprintf("the device has %d entries and sent fewer", p.Of)
}

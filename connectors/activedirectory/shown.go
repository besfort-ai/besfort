// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package activedirectory

import (
	"context"
	"slices"
	"strings"

	"github.com/besfort-ai/besfort/internal/guard"
)

// What somebody finds, how many there are, in which order, and whether there is an error must not depend on a
// text that the relay hides. So the relay looks once more at what the domain controller found.

// found reports whether somebody may see that a search found an object. texts are what the domain controller
// looked at, as it sent them, and hidden says that it looked at one more, which is not shown. fits compares a
// text, in small letters, with what somebody looks for: it has to fit as it was sent and as it is shown. When
// nothing is hidden, the domain controller is right: it also knows that ö can be written as o.
func found(ctx context.Context, fits func(string) bool, hidden bool, texts ...string) bool {
	for _, t := range texts {
		clean, reason := guard.Text(ctx, t)
		if reason != "" {
			hidden = true
		} else if fits(strings.ToLower(t)) && fits(strings.ToLower(clean)) {
			return true
		}
	}
	return !hidden
}

// having fits a text that contains this one. Characters that nobody sees are never in what the relay shows.
func having(text string) func(string) bool {
	text = strings.ToLower(text)
	return func(s string) bool { return strings.Contains(s, text) }
}

// being fits only the same text.
func being(text string) func(string) bool {
	text = strings.ToLower(text)
	return func(s string) bool { return s == text }
}

// commonName is the cn of a group for found. The relay shows it only as the first part of the DN, so it is hidden
// with it, or when it is another one. It is empty when the domain controller didn't send it: then no search
// finds the group by it.
func commonName(ctx context.Context, cn, dn string) (text string, hidden bool) {
	if cn == "" {
		return "", false
	}
	if _, reason := guard.Text(ctx, dn); reason != "" || !strings.EqualFold(cn, firstName(dn)) {
		return "", true
	}
	return cn, false
}

// sortShown sorts by the names as the relay shows them, and those with the same name by their DN. dn can be nil.
func sortShown[T any](ctx context.Context, all []T, name, dn func(T) string) {
	type entry struct {
		of      T
		key, dn string
		known   bool // dn is worked out, which is only needed next to the same name
	}
	shown := func(s string) string {
		clean, _ := guard.Text(ctx, s)
		return clean
	}
	list := make([]*entry, len(all))
	for i, t := range all {
		list[i] = &entry{of: t, key: strings.ToLower(shown(name(t)))}
	}
	where := func(e *entry) string {
		if !e.known {
			e.dn, e.known = shown(dn(e.of)), true
		}
		return e.dn
	}
	slices.SortStableFunc(list, func(a, b *entry) int {
		c := strings.Compare(a.key, b.key)
		if c == 0 && dn != nil {
			c = strings.Compare(where(a), where(b))
		}
		return c
	})
	for i, e := range list {
		all[i] = e.of
	}
}

func itself(s string) string { return s }

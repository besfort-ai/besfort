// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package checks

import (
	"context"
	"unicode/utf8"

	"github.com/besfort-ai/besfort/internal/guard"
)

// A finding with more objects, or with a longer name, goes out without them.
const (
	maxObjects    = 1000
	maxObjectName = 200
)

// looked is what a check looked at in one object.
type looked struct {
	object, id string
	values     []any
}

// About says what the finding is about, so that somebody can accept it and it is known the next time. The id is one that
// the device never gives to anything else, and stays when somebody changes the name. The values are what the check looked
// at: with other values, the finding is a new one. A date or a counter would make it a new one every day.
func (f *Finding) About(object, id string, values ...any) *Finding {
	f.unclear = f.unclear || id == ""
	f.looked = append(f.looked, looked{object, id, values})
	return f
}

// Unclear says that something is missing that the check would have to know, so that a change could stay unseen. Then
// nobody can accept the finding.
func (f *Finding) Unclear(yes bool) { f.unclear = f.unclear || yes }

// WithObjects are the same findings with [Finding.Objects].
func WithObjects(ctx context.Context, device string, findings []Finding, fingerprint func(any) (string, error)) []Finding {
	list := make([]Finding, len(findings))
	for i, f := range findings {
		list[i] = f
		if f.unclear {
			continue
		}
		values := make(map[string]any, len(f.looked))
		for _, l := range f.looked {
			values[ObjectName(l.object)] = []any{l.id, l.values}
		}
		if len(values) == len(f.looked) { // and not two with the same name
			list[i].Objects = Fingerprints(ctx, values, func(_ string, v any) (string, error) { return fingerprint([]any{f.ID, device, v}) })
		}
	}
	return list
}

// ObjectName is the name under which an object goes out. Two that differ only in how a line ends get the same one.
func ObjectName(object string) string { return oneLine.Replace(marks.Replace(object)) }

// Fingerprints makes one for each object, or none at all when one of them can't go out.
func Fingerprints(ctx context.Context, looked map[string]any, fingerprint func(object string, values any) (string, error)) map[string]string {
	if len(looked) == 0 || len(looked) > maxObjects {
		return nil
	}
	out := make(map[string]string, len(looked))
	for object, values := range looked {
		text, err := fingerprint(object, values)
		if err != nil || utf8.RuneCountInString(object) > maxObjectName {
			return nil
		}
		out[object] = text
	}
	// Every answer goes through this check once more. It takes some names for the name of a secret, and would always
	// put the same words in place of the fingerprint.
	if checked, err := guard.CheckContext(ctx, out, 1<<30); err != nil || len(checked.Warnings) > 0 {
		return nil
	}
	return out
}

// WithoutObjects are the same findings without [Finding.Objects], for when an answer gets too large.
func WithoutObjects(findings []Finding) []Finding {
	list := make([]Finding, len(findings))
	for i, f := range findings {
		f.Objects = nil
		list[i] = f
	}
	return list
}

// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package checks

import (
	"cmp"
	"context"
	"regexp"
	"strings"

	"github.com/besfort-ai/besfort/internal/guard"
)

// The guard takes out a whole text when a part of it looks like a secret or like an order to an
// AI. A sentence of a finding must not get lost because of a name that somebody gave a policy.
// So names from a device are marked while a sentence is made, and Sentence takes out only them.
const (
	begin = "\x01"
	end   = "\x02"
)

var (
	marks = strings.NewReplacer(begin, "", end, "")
	// The guard has to see that a name holds characters nobody sees, so they become another one.
	inName  = strings.NewReplacer(begin, "\x03", end, "\x03")
	oneLine = lineEnds(" ")
	lines   = lineEnds("\n")
	marked  = regexp.MustCompile(begin + `[^` + end + `]*` + end)
)

// lineEnds puts something else in place of everything that can end a line.
func lineEnds(with string) *strings.Replacer {
	return strings.NewReplacer("\r\n", with, "\n", with, "\r", with, "\t", " ", "\v", with, "\f", with, "\u0085", with, "\u2028", with, "\u2029", with)
}

// maxName is the longest name in a sentence, in bytes. Real names are much shorter. Looking for
// secrets in one of several MB, in each sentence that has it, would take most of a minute.
const maxName = 1000

// TooLong reports whether a name is left out because of its length.
func TooLong(s string) bool { return len(s) > maxName }

// Field is a text of a device for a field of its own in a report. One that is too long is left out.
func Field(s string) string {
	if TooLong(s) {
		return guard.LeftOut("length")
	}
	return s
}

// Name marks a name that comes from a device, for a sentence that goes through Sentence. One that
// is too long is left out, and the guard says so in the result.
func Name(s string) string { return name("", s, "") }

// Bracketed is Name with brackets around it. They are a part of the marked text, so a name that is
// left out has no second pair.
func Bracketed(s string) string { return name("(", s, ")") }

func name(before, s, after string) string {
	switch {
	case s == "":
		return ""
	case TooLong(s):
		return begin + guard.LeftOut("length") + end
	}
	return begin + inName.Replace(before+s+after) + end
}

// Names marks each name.
func Names(all []string) []string {
	out := make([]string, len(all))
	for i, s := range all {
		out[i] = Name(s)
	}
	return out
}

// NoNames returns a text without the marked names.
func NoNames(s string) string { return strings.TrimSpace(marked.ReplaceAllString(s, "")) }

// Sentence returns a text without its marks. If the guard would take it out, the names it
// objects to are left out, and when that is not enough, every name is. The guard says so in the
// result, as for everything else it removes. When ctx is over first, the text comes back as it is,
// and the guard must not let it out.
//
// A name stays on one line: with line ends in it, it could look like more findings. The guard
// judges a word by what else is on its line, so it is asked about the name as it was, too.
func Sentence(ctx context.Context, s string) string {
	why := func(s string) string {
		s = marks.Replace(s)
		_, reason := guard.Text(ctx, s)
		for _, form := range []string{lines.Replace(s), oneLine.Replace(s)} {
			if reason == "" && form != s {
				_, reason = guard.Text(ctx, form)
			}
		}
		return reason
	}
	whole := why(s)
	for _, leaveOut := range []func(name string) string{
		func(string) string { return "" },
		why,
		func(name string) string { return cmp.Or(why(name), whole) },
	} {
		if out := marked.ReplaceAllStringFunc(s, func(name string) string {
			if reason := leaveOut(name); reason != "" {
				return guard.LeftOut(reason)
			}
			return name
		}); why(out) == "" {
			return marks.Replace(marked.ReplaceAllStringFunc(out, oneLine.Replace))
		}
	}
	return marks.Replace(s) // no name is the reason, so the guard decides
}

// Sentences takes the marks off everything a review says, as [Sentence] does. It fails only when ctx
// is over, because sentences are missing then.
func Sentences(ctx context.Context, findings []Finding, gaps []Gap, notes []string) error {
	for i := range findings {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		f := &findings[i]
		f.Object, f.Title, f.Detail = Sentence(ctx, f.Object), Sentence(ctx, f.Title), Sentence(ctx, f.Detail)
	}
	for i := range gaps {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		gaps[i].Reason = Sentence(ctx, gaps[i].Reason)
	}
	for i := range notes {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		notes[i] = Sentence(ctx, notes[i])
	}
	return ctx.Err()
}

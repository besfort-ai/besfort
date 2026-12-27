// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package checks

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// Open is something behind a firewall that a rule lets everybody on the internet reach. Its texts can hold names from
// the device, marked by [Name].
type Open struct {
	Machine  string   `json:"machine,omitempty"`   // the name that the rule has for it
	Address  string   `json:"address,omitempty"`   // when the review knows it
	Members  []string `json:"members,omitempty"`   // the first ones, when the name stands for several
	About    string   `json:"name_note,omitempty"` // what the name is, when it is not that of a machine
	Services []string `json:"services"`
	OpenedBy string   `json:"opened_by"`
}

// OpenList is the part of a review about what is open to the internet.
type OpenList struct {
	OpenToInternet []Open `json:"open_to_internet,omitzero"` // nil when it is not in this answer, and empty when there is nothing
	OpenMore       int    `json:"open_to_internet_more,omitempty"`
	OpenNote       string `json:"open_to_internet_note,omitempty"`
}

const (
	maxOpen  = 20 // entries in the list
	maxDoubt = 5  // names of rules in doubt
	maxInOne = 10 // services or members in one entry

	maxNames = 1000     // bytes of names in one place. Real names are far shorter
	maxBytes = 16 << 10 // of all entries together, so that the findings have room after them
)

// OpenWords are what the list says about one kind of firewall.
type OpenWords struct {
	Rules     string // such as "policies"
	NotLooked string // a sentence for a list with something in it, about what can still limit it
	Scope     string // a sentence about what is never in the list
	Blocked   string // a sentence for an empty list, when a finding names a rule whose traffic earlier ones block
}

// Opened collects what is open while a review looks at the rules.
type Opened struct {
	risky, other []Open
	total        int
	doubt        []string
	doubts       int
	blocked      bool
}

// Blocked notes that a finding names a rule although earlier ones block all that it opens.
func (o *Opened) Blocked() { o.blocked = true }

// Add takes something that is open for sure. What is risky comes first in the list.
func (o *Opened) Add(one Open, risky bool) {
	o.total++
	list := &o.other
	if risky {
		list = &o.risky
	}
	if len(*list) < maxOpen {
		*list = append(*list, one)
	}
}

// Doubt takes a rule that may open something, or more than the list says.
func (o *Opened) Doubt(rule string) {
	if o.doubts++; len(o.doubt) < maxDoubt && len(o.doubt) == o.doubts-1 && (o.doubt == nil || len(strings.Join(o.doubt, ""))+len(rule) <= maxNames) {
		o.doubt = append(o.doubt, rule)
	}
}

// List is the part of the report. gaps are the checks about open services that could not judge everything.
func (o *Opened) List(ctx context.Context, words OpenWords, gaps []string) OpenList {
	all, size := []Open{}, 0
	for _, one := range slices.Concat(o.risky, o.other) {
		one.Machine, one.Address, one.About, one.OpenedBy = Sentence(ctx, one.Machine), Sentence(ctx, one.Address), Sentence(ctx, one.About), Sentence(ctx, one.OpenedBy)
		one.Members, one.Services = sentences(ctx, one.Members), sentences(ctx, one.Services)
		text, _ := json.Marshal(one)
		if len(all) < maxOpen && size+len(text) <= maxBytes {
			all, size = append(all, one), size+len(text)
		}
	}
	var says []string
	if o.total > 0 {
		says = append(says, "The "+words.Rules+" let everybody on the internet through to these. That doesn't say whether anything answers there.", words.NotLooked,
			"This is no list of open work: it stays the same when somebody accepted a finding in Besfort.",
			"Before you say what to fix first, look at what these machines are, for example their system in the domain: an old one comes before everything else.")
	} else if o.doubts > 0 || o.blocked { // not "found nothing" when a finding can name one of them
		says = append(says, "The relay can't name anything behind the firewall that the "+words.Rules+" surely open to everybody on the internet.")
	} else {
		says = append(says, "The relay found nothing behind the firewall that the "+words.Rules+" surely open to everybody on the internet.")
	}
	if says = append(says, words.Scope); o.total == 0 && o.blocked {
		says = append(says, words.Blocked)
	}
	if o.doubts > 0 || len(gaps) > 0 {
		says = append(says, "This list is not complete.")
	}
	if o.doubts > 0 {
		says = append(says, "The relay can't tell for sure what these open, because that depends on something like a schedule, users, an earlier one that can block them, what is behind another line to the internet or a list that it could not read: "+strings.Join(andMore(o.doubt, o.doubts), ", ")+".")
	}
	if len(gaps) > 0 {
		says = append(says, "See also what was not checked for "+strings.Join(gaps, " and ")+".")
	}
	return OpenList{OpenToInternet: all, OpenMore: o.total - len(all), OpenNote: Sentence(ctx, strings.Join(says, " "))}
}

func sentences(ctx context.Context, all []string) []string {
	var out []string
	for _, s := range all {
		out = append(out, Sentence(ctx, s))
	}
	return out
}

// Few marks the first names of a list, and says how many more there are.
func Few(names []string) []string {
	return FewTexts(Names(names[:min(len(names), maxInOne)]), len(names))
}

// FewTexts is Few for texts whose names are marked already. total is how many there are, when all doesn't have each of them.
func FewTexts(all []string, total int) []string {
	size := 0
	for i, text := range all {
		if size += len(text); i == maxInOne || i > 0 && size > maxNames {
			return andMore(all[:i], total)
		}
	}
	return andMore(all, total)
}

func andMore(first []string, total int) []string {
	if more := total - len(first); more > 0 {
		return append(first[:len(first):len(first)], fmt.Sprintf("and %d more", more))
	}
	return first
}

// GapsOf are the IDs of those checks that have a gap.
func GapsOf[G any](gaps []G, id func(G) string, all ...*Check) (ids []string) {
	for _, c := range all {
		for _, g := range gaps {
			if id(g) == c.ID {
				ids = append(ids, c.ID)
				break
			}
		}
	}
	return ids
}

// Markdown is the list for people, or nothing when there is nothing to say.
func (l OpenList) Markdown() string {
	if l.OpenNote == "" {
		return ""
	}
	var b strings.Builder
	b.WriteString("## Open to the internet\n\n" + InMarkdown(l.OpenNote) + "\n\n")
	for _, one := range l.OpenToInternet {
		name := one.Machine
		var more []string
		for _, s := range []string{one.Address, strings.Join(one.Members, ", "), one.About} {
			if s != "" && name == "" {
				name = s
			} else if s != "" {
				more = append(more, s)
			}
		}
		if more != nil {
			name += " (" + strings.Join(more, "; ") + ")"
		}
		fmt.Fprintf(&b, "- %s: %s. Opened by %s\n", InMarkdown(name), InMarkdown(strings.Join(one.Services, ", ")), InMarkdown(one.OpenedBy))
	}
	if l.OpenMore > 0 {
		fmt.Fprintf(&b, "- And %d more\n", l.OpenMore)
	}
	if len(l.OpenToInternet) > 0 {
		b.WriteString("\n")
	}
	return b.String()
}

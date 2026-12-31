// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package rules

import (
	"slices"
	"strings"

	"github.com/besfort-ai/besfort/internal/checks"
)

// Opening is one entry of the list of what is open to the internet, while it is made.
type Opening struct {
	checks.Open
	Risky    bool
	Target   Target
	Services []OpenService
	Each     []string // the members of a group, when nobody is left out again
	Key      string   // what the name stands for, when the entry doesn't show all of it
	Six      bool

	left         [][]Ports // of each service, what is open for sure on at least one of the machines
	part, unsure bool      // not all of that on all of them, or something else may be open too
}

// OpenService is a service in it. Shown is its text for the ports that are left, and whether something risky is left.
type OpenService struct {
	Name  string
	Ports []Ports // none when nobody can tell which ports it has
	Shown func(left []Ports) (text string, risky bool)
}

// Without says for a sentence which of the ports an earlier rule blocks, or nothing.
func Without(all, left []Ports) string {
	taken := PortsWithout(all, left)
	if len(taken) == 0 {
		return ""
	}
	if len(taken) > 3 {
		return "without some ports"
	}
	texts := make([]string, len(taken))
	for i, p := range taken {
		texts[i] = p.String()
	}
	return "without " + strings.Join(texts, ", ")
}

// RiskyAt names the services on these ports that should never be open to the whole internet.
func RiskyAt(ports []Ports) (names []string) {
	for _, r := range RiskyPorts {
		at := r.Line()
		if !slices.Contains(names, r.Name) && slices.ContainsFunc(ports, func(p Ports) bool { return p.From <= at && at <= p.To }) {
			names = append(names, r.Name)
		}
	}
	return names
}

// Described is the name of a service with something about it.
func Described(name string, about ...string) string {
	if about = slices.DeleteFunc(about, func(s string) bool { return s == "" }); len(about) == 0 {
		return checks.Name(name)
	}
	return checks.Name(name) + " (" + strings.Join(about, "; ") + ")"
}

// Fill writes the services into an entry that the blocks leave, and takes out the members of a group that nobody reaches any
// more. rule is what the maker calls one. unsure says that nobody can tell all of it.
func (b *Blocks) Fill(one *Opening, member func(name string) Target, rule string) (unsure bool) {
	one.Key = strings.Join([]string{one.Machine, one.Address, one.About, one.Key}, "\x00")
	look := func(t Target) (left []Left, whole bool) {
		whole = true
		for _, s := range one.Services {
			t.Service, t.Ports = s.Name, s.Ports
			l := b.Leave(t, one.Six)
			left, whole = append(left, l), whole && l.Open == Yes && !l.Part && !l.Doubt && len(PortsWithout(t.Ports, l.Ports)) == 0
		}
		return left, whole
	}
	all, whole := look(one.Target)
	units := [][]Left{all}
	if !whole && one.Each != nil {
		units = nil
		var kept []string
		for _, m := range one.Each {
			left, _ := look(member(m))
			if units = append(units, left); slices.ContainsFunc(left, func(l Left) bool { return l.Open == Yes }) {
				kept = append(kept, m)
			}
		}
		one.Members = checks.Few(kept)
	}
	one.left = make([][]Ports, len(one.Services))
	var shown []string
	for i, s := range one.Services {
		var ports []Ports
		for _, left := range units {
			if left[i].Part && one.Members != nil && one.Each == nil {
				left[i].Open = CantTell // of a group that leaves some out, nobody knows here what is left
			}
			if one.unsure = one.unsure || left[i].Open == CantTell || left[i].Doubt; left[i].Open == Yes {
				ports = append(ports, left[i].Ports...)
			}
		}
		if ports = MergedPorts(ports); ports == nil {
			continue
		}
		one.left[i] = ports
		for _, left := range units {
			one.part = one.part || left[i].Open != Yes || left[i].Part || !slices.Equal(MergedPorts(left[i].Ports), ports)
		}
		text, risky := s.Shown(ports)
		shown, one.Risky = append(shown, text), one.Risky || risky
	}
	one.Open.Services = checks.FewTexts(shown, len(shown))
	switch {
	case one.part && one.unsure:
		one.about("an earlier " + rule + " may block a part of this")
	case one.part:
		one.about("an earlier " + rule + " blocks a part of this")
	}
	return one.unsure
}

// Beyond reports whether others open something that the list doesn't show, or may do so. Both are of the same rule, with other
// ways out.
func Beyond(list, others []Opening) bool {
	return slices.ContainsFunc(others, func(o Opening) bool {
		at := slices.IndexFunc(list, func(x Opening) bool { return x.Key == o.Key && x.Six == o.Six })
		for i, ports := range o.left {
			var shown []Ports
			if at >= 0 && !list[at].part { // else nobody knows here on which machine
				shown = list[at].left[i]
			}
			if len(PortsWithout(ports, shown)) > 0 || o.unsure && (shown == nil || len(PortsWithout(o.Services[i].Ports, shown)) > 0) {
				return true
			}
		}
		return false
	})
}

// Alike reports whether each rule says the same about all of these ways out.
func (b *Blocks) Alike(out []string) bool {
	about := b.aboutThese("out", out, func(one *Block, name string) Answer { return one.Out(name) })
	return !b.used() && !slices.ContainsFunc(about, func(s side) bool { return !s.same })
}

func (one *Opening) about(text string) {
	if one.About != "" {
		text = one.About + "; " + text
	}
	one.About = text
}

// InBoth leaves out what is the same for IPv4 and IPv6, and what is blocked. When only one of the two is open, it says which.
func InBoth(all []Opening) (out []Opening) {
	for i := range all {
		one := &all[i]
		at := slices.IndexFunc(all, func(x Opening) bool { return x.Key == one.Key && x.Six != one.Six })
		if at >= 0 && slices.Equal(all[at].Open.Services, one.Open.Services) && slices.Equal(all[at].Members, one.Members) {
			if one.Six {
				continue
			}
		} else if at >= 0 {
			one.about(map[bool]string{false: "over IPv4", true: "over IPv6"}[one.Six])
		}
		if len(one.Open.Services) > 0 {
			out = append(out, *one)
		}
	}
	return out
}

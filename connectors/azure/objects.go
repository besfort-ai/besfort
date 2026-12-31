// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package azure

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"slices"
	"strings"

	"github.com/besfort-ai/besfort/internal/checks"
	"github.com/besfort-ai/besfort/internal/rules"
)

var onlyGUID = regexp.MustCompile("^" + guid + "$")

// WithoutObjects is the same page without them, for when it gets too large.
func (r *Report) WithoutObjects() any {
	page := *r
	page.Findings = checks.WithoutObjects(r.Findings)
	return &page
}

// known sets what tells the group apart from every other one, also from a later one with the same name, and where it hangs.
// When Azure names a place without its ID, nobody would see it change to another one, so hangs stays empty.
func (g *group) known(id string, subnets, cards []resource) {
	if id = strings.ToLower(id); onlyGUID.MatchString(id) {
		g.id = id
	}
	var all []string
	for _, one := range slices.Concat(subnets, cards) {
		if strings.TrimSpace(one.ID) == "" {
			return
		}
		all = append(all, strings.ToLower(one.ID))
	}
	slices.Sort(all)
	sum := sha256.Sum256([]byte(strings.Join(slices.Compact(all), "\n")))
	g.hangs = hex.EncodeToString(sum[:])
}

// about says what a finding about a rule is about, so that somebody can accept it until that changes. earlier is the rule
// that hides it, or nil. Azure has no ID for a rule that stays: its name is the last part of the ID.
func (g *group) about(f *checks.Finding, r, earlier *rule) {
	traffic, ok := r.traffic()
	values := []any{g.hangs, traffic}
	if earlier != nil {
		other, known := earlier.traffic()
		values, ok = append(values, strings.ToLower(earlier.Name), other), ok && known
	}
	id := g.id + "/" + strings.ToLower(r.Name)
	f.About(g.accepted(r), id, values...).Unclear(!ok || g.id == "" || g.hangs == "" || r.Name == "")
}

// accepted is the name under which somebody accepts a rule. It has no priority: the next rule there would get the same name.
func (g *group) accepted(r *rule) string {
	return strings.ToLower(r.Direction) + " rule " + checks.Bracketed(r.Name) + " of group " + checks.Bracketed(g.Group.Group) + " " + g.id[:min(8, len(g.id))]
}

// traffic is all in a rule that says which traffic it is for and what happens to it. It is not ok when a change could stay unseen.
// A rule with something else that the relay can't read is no finding and hides none.
func (r *rule) traffic() (says []any, ok bool) {
	ok = !r.portsUnread
	side := func(all []address) (names []string) {
		for _, a := range all {
			ok = ok && strings.TrimSpace(a.name) != "" // an application security group without its ID could be any
			names = append(names, a.name)
		}
		slices.Sort(names)
		return slices.Compact(names)
	}
	ports := func(all []rules.Ports) []rules.Ports {
		all = slices.Clone(all)
		slices.SortFunc(all, func(a, b rules.Ports) int { return strings.Compare(a.String(), b.String()) })
		return slices.Compact(all)
	}
	says = []any{r.Direction, r.Access, r.Protocol, side(r.from), ports(r.fromPorts), side(r.to), ports(r.toPorts)}
	return says, ok
}

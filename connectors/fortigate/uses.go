// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"slices"
	"strings"

	"github.com/besfort-ai/besfort/internal/guard"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

// UsesArgs asks where an object is used.
type UsesArgs struct {
	Device string `json:"device,omitempty" jsonschema:"Name of the device, as list_devices gives it. Leave out when there is only one."`
	Name   string `json:"name" jsonschema:"The whole name of an address object, a service, a virtual IP or a group, as the lists show it."`
	Offset int    `json:"offset,omitempty" jsonschema:"Skip this many rules. Default 0."`
	Limit  int    `json:"limit,omitempty" jsonschema:"Return at most this many rules. Default 100, at most 500."`
}

// ObjectUses are the rules and the virtual IPs that use an object, and the groups it is in.
type ObjectUses struct {
	*Page[RuleUse]
	Name        string     `json:"name"`
	Kinds       []string   `json:"kinds"` // several things can have the same name
	Groups      []GroupUse `json:"in_groups"`
	GroupsTotal int        `json:"in_groups_total"`
	VIPs        []VIPUse   `json:"in_virtual_ips"`
	VIPsTotal   int        `json:"in_virtual_ips_total"`
	Note        string     `json:"uses_note"`
}

// RuleUse is a rule that uses the object.
type RuleUse struct {
	ID      int      `json:"id"`
	Place   int      `json:"place,omitempty"` // in the list of all rules, only when the FortiGate left out the number
	Name    string   `json:"name,omitempty"`
	Enabled bool     `json:"enabled"`
	Action  string   `json:"action"`
	Uses    []Use    `json:"uses,omitempty"`
	Unsure  []string `json:"unsure,omitempty"` // the lists that the FortiGate left out, wholly or in part
	NotSent []string `json:"not_sent,omitempty"`
}

// Use is one place in a rule.
type Use struct {
	As      string   `json:"as"`                          // such as source, destination or service
	Through []string `json:"through,omitempty"`           // the groups on the way, from the object to the one that the rule names
	Skipped int      `json:"through_not_named,omitempty"` // how many groups are missing before the last one of through
	LeftOut bool     `json:"left_out,omitempty"`          // the rule or a group on the way means everything but this

	end step // the name in the rule
}

// VIPUse is a virtual IP that names the object or a group that it is in.
type VIPUse struct {
	Name string `json:"name"`
	Use
}

// GroupUse is a group that names the object itself.
type GroupUse struct {
	Name    string `json:"name"`
	Kind    string `json:"kind"`
	LeftOut bool   `json:"left_out,omitempty"` // the group leaves the object out
}

// How many groups and virtual IPs an answer names, and how many groups on one way.
const (
	maxGroupUses = 100
	maxWay       = 20
)

// space is a set of names in which each one means one thing. Rules name virtual IPs as addresses.
type space struct {
	lists  []objectList
	fields []ruleList

	kinds  map[string][]string   // by the name of the object
	groups map[string][]GroupUse // by the name of the member
	vips   []vipName
}

// vipName is a name in a virtual IP. The virtual IPs for IPv6 name no other objects.
type vipName struct{ vip, as, name string }

type objectList struct{ path, kind string }

// ruleList is a list of a rule that names objects.
type ruleList struct {
	as, field string
	of        func(*Policy) []string
}

func objectSpaces() []*space {
	also := func(as, field string) ruleList {
		return ruleList{as, field, func(p *Policy) []string { return p.alsoNames[field] }}
	}
	return []*space{
		{lists: []objectList{{PathAddresses, "address object"}, {PathAddrGroups, "address group"}, {PathVIPs, "virtual IP"}, {PathVIPGroups, "virtual IP group"}},
			fields: []ruleList{{"source", "srcaddr", func(p *Policy) []string { return p.Sources }}, {"destination", "dstaddr", func(p *Policy) []string { return p.Destinations }},
				also("ZTNA tag", "ztna-ems-tag"), also("second ZTNA tag", "ztna-ems-tag-secondary"), also("ZTNA country tag", "ztna-geo-tag"), also("address for RTP", "rtp-addr")}},
		{lists: []objectList{{PathAddresses6, "IPv6 address object"}, {PathAddrGroups6, "IPv6 address group"}, {PathVIPs6, "IPv6 virtual IP"}, {PathVIPGroups6, "IPv6 virtual IP group"}},
			fields: []ruleList{{"IPv6 source", "srcaddr6", func(p *Policy) []string { return p.Sources6 }}, {"IPv6 destination", "dstaddr6", func(p *Policy) []string { return p.Destinations6 }},
				also("IPv6 ZTNA tag", "ztna-ems-tag6")}},
		{lists: []objectList{{PathServices, "service"}, {PathServiceGroups, "service group"}},
			fields: []ruleList{{"service", "service", func(p *Policy) []string { return p.Services }}}},
	}
}

// gaps are the kinds of objects that the relay does not know completely.
type gaps struct {
	unread []string // the list could not be read
	partly []string // the FortiGate left out a name or the members of a group
	empty  []string // the list is empty, which can be right
}

// read fills in what the objects are, and which groups and virtual IPs name them. services gets the
// services that virtual IPs name.
func (s *space) read(ctx context.Context, c *Client, services *[]vipName) (g gaps, err error) {
	s.kinds, s.groups = map[string][]string{}, map[string][]GroupUse{}
	for _, l := range s.lists {
		var raw []entry[struct {
			Name          string    `json:"name"`
			Member        []nameRef `json:"member"`
			Exclude       string    `json:"exclude"`
			ExcludeMember []nameRef `json:"exclude-member"`

			// of a virtual IP
			Type     string    `json:"type"`
			External []nameRef `json:"extaddr"`
			Mapped   string    `json:"mapped-addr"`
			Service  []nameRef `json:"service"`
			Servers  []struct {
				Type    string `json:"type"`
				IP      string `json:"ip"`
				Address string `json:"address"`
			} `json:"realservers"`
		}]
		env, err := c.get(ctx, l.path, &raw)
		if ctx.Err() != nil {
			return g, ctx.Err()
		}
		// Every FortiGate has address objects and services. Without the right to read them, some send an empty list.
		if err != nil || len(raw) == 0 && slices.Contains([]string{PathAddresses, PathAddresses6, PathServices}, l.path) {
			g.unread = append(g.unread, l.kind+"s")
			continue
		}
		if len(raw) == 0 {
			g.empty = append(g.empty, l.kind+"s")
		}
		group, open := strings.HasSuffix(l.kind, " group"), false
		for _, e := range raw {
			name := guard.Visible(e.raw.Name) // as the lists show it, so somebody asks for it like that
			s.kinds[name] = append(s.kinds[name], l.kind)
			if !group {
				open = open || name == ""
				if l.path == PathVIPs {
					kind := e.raw.Type
					open = open || e.without("extaddr", "service") != nil || kind == "fqdn" && e.raw.Mapped == "" || kind == "server-load-balance" && e.all["realservers"] == nil ||
						kind == "" && e.notSent("mapped-addr", "realservers") != nil
					vip := func(as string, names ...string) (out []vipName) {
						for _, n := range names {
							if n != "" {
								out = append(out, vipName{name, as, guard.Visible(n)})
							}
						}
						return out
					}
					s.vips = append(append(s.vips, vip("external address", names(e.raw.External)...)...), vip("mapped address", e.raw.Mapped)...)
					for _, server := range e.raw.Servers {
						s.vips = append(s.vips, vip("address of a server", server.Address)...)
						open = open || server.Address == "" && (server.Type == "address" || server.Type == "" && (server.IP == "" || server.IP == "0.0.0.0"))
					}
					*services = append(*services, vip("service", names(e.raw.Service)...)...)
				}
				continue
			}
			open = open || name == "" || e.without("member") != nil
			if strings.HasSuffix(l.kind, "address group") { // the others leave nothing out
				never := l.path == PathAddrGroups6 && before(string(env.Version), "7.4", 0) // it didn't have the field
				open = open || e.raw.Exclude != "disable" && !never && e.without("exclude-member") != nil
			}
			if name == "" { // nobody can find it in a rule
				continue
			}
			for _, m := range names(e.raw.Member) {
				m = guard.Visible(m)
				s.groups[m] = append(s.groups[m], GroupUse{Name: name, Kind: l.kind})
			}
			if e.raw.Exclude != "disable" {
				for _, m := range names(e.raw.ExcludeMember) {
					m = guard.Visible(m)
					s.groups[m] = append(s.groups[m], GroupUse{Name: name, Kind: l.kind, LeftOut: true})
				}
			}
		}
		if open {
			g.partly = append(g.partly, l.kind+"s")
		}
	}
	return g, nil
}

// step is a name that a rule can have in place of the object. There are two ways to it: one that means
// the object, and one that means everything but the object.
type step struct {
	name    string
	leftOut bool
}

// way is the last step to a name in a rule: where it comes from, and how many groups are on it. Of a
// very long way it also knows the last of the first groups, so that nobody has to go all the way back.
type way struct {
	from, head step
	long       int
}

// above finds the shortest way from an object to each group that it is in, also through others.
func (s *space) above(ctx context.Context, name string) (map[step]way, error) {
	ways := map[step]way{{name: name}: {}}
	for next := []step{{name: name}}; len(next) > 0; next = next[1:] {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		for _, g := range s.groups[next[0].name] {
			to := step{g.Name, next[0].leftOut || g.LeftOut}
			if _, been := ways[to]; !been {
				last := ways[next[0]]
				w := way{from: next[0], head: last.head, long: last.long + 1}
				if w.long < maxWay {
					w.head = to
				}
				ways[to] = w
				next = append(next, to)
			}
		}
	}
	return ways, nil
}

// through names the groups on the way to the end of a use. Of a very long way it names the first ones
// and the last one.
func (u *Use) through(ways map[step]way) {
	last := ways[u.end]
	u.Through = make([]string, min(last.long, maxWay))
	u.Skipped = last.long - len(u.Through)
	for at, i := u.end, len(u.Through)-1; i >= 0; i-- {
		u.Through[i] = at.name
		if at = ways[at].from; u.Skipped > 0 && i == maxWay-1 {
			at = last.head
		}
	}
}

// Uses finds the rules, the groups and the virtual IPs that use an object. It says nothing about
// places that the relay doesn't read.
func (c *Client) Uses(ctx context.Context, a UsesArgs) (*ObjectUses, error) {
	name := guard.Visible(a.Name)
	if strings.TrimSpace(name) == "" || len(name) > 500 {
		return nil, &sdk.ArgError{Err: errors.New("name is missing or too long: give the whole name of one object")}
	}
	if _, hidden := guard.Text(ctx, name); ctx.Err() != nil {
		return nil, ctx.Err()
	} else if hidden != "" {
		return nil, &sdk.ArgError{Err: errors.New("the relay hides texts like this name, so it can't say anything about it")}
	}
	policies, err := c.Policies(ctx)
	if err != nil {
		return nil, err
	}
	out := &ObjectUses{Kinds: []string{}, Groups: []GroupUse{}, VIPs: []VIPUse{}}
	spaces := objectSpaces()
	var all gaps
	var services []vipName
	open := map[*space]bool{} // something in it could not be read, so the object can be there
	for _, s := range spaces {
		g, err := s.read(ctx, c, &services)
		if err != nil {
			return nil, err
		}
		open[s] = g.unread != nil || g.partly != nil
		all.unread, all.partly, all.empty = append(all.unread, g.unread...), append(all.partly, g.partly...), append(all.empty, g.empty...)
	}
	spaces[len(spaces)-1].vips = services
	name, err = asShown(c.shown(ctx), name, namesIn(spaces, policies))
	if err != nil {
		return nil, &sdk.ArgError{Err: fmt.Errorf("name: %w", err)}
	}
	if trimmed := strings.TrimSpace(name); trimmed != name && !slices.ContainsFunc(spaces, func(s *space) bool { return s.has(name, policies) }) {
		name = trimmed // a space around it is mostly not part of the name
	}
	out.Name = name

	var found []RuleUse
	rules := make([]RuleUse, len(policies))
	waysOf := map[string]map[step]way{} // by the field of a rule
	for _, s := range spaces {
		out.Kinds = append(out.Kinds, s.kinds[name]...)
	}
	for _, s := range spaces {
		for _, g := range s.groups[name] {
			if out.GroupsTotal++; len(out.Groups) < maxGroupUses {
				out.Groups = append(out.Groups, g)
			}
		}
		ways, err := s.above(ctx, name)
		if err != nil {
			return nil, err
		}
		for _, v := range s.vips {
			for _, left := range []bool{false, true} {
				end := step{v.name, left}
				if _, ok := ways[end]; !ok {
					continue
				}
				if out.VIPsTotal++; len(out.VIPs) < maxGroupUses {
					u := VIPUse{v.vip, Use{As: v.as, LeftOut: left, end: end}}
					u.through(ways)
					out.VIPs = append(out.VIPs, u)
				}
			}
		}
		for _, f := range s.fields {
			waysOf[f.as] = ways
		}
		for i := range policies {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			for _, f := range s.fields {
				// A rule can also name what is in none of the lists, such as a list of addresses from the internet.
				rules[i].add(&policies[i], f, ways, open[s] || len(out.Kinds) == 0 || len(s.kinds[name])+len(s.groups[name]) > 0)
			}
		}
	}
	sure, unsure := 0, []string{}
	for i, r := range rules {
		if r.Uses == nil && r.Unsure == nil {
			continue
		}
		if r.Uses != nil {
			sure++
		}
		if r.Unsure != nil {
			unsure = append(unsure, (ReviewInput{Policies: policies}).policyLabel(i))
		}
		p := &policies[i]
		r.ID, r.Name, r.Enabled, r.Action = p.ID, p.Name, p.Enabled, p.Action
		for _, f := range []string{"policyid", "status", "action"} {
			if slices.Contains(p.NotSent, f) {
				r.NotSent = append(r.NotSent, f)
			}
		}
		if p.missing([]string{"policyid"}) {
			r.Place = i + 1
		}
		found = append(found, r)
	}
	missing := all.say(len(policies), len(unsure))
	if len(out.Kinds) == 0 && out.GroupsTotal == 0 && out.VIPsTotal == 0 && sure == 0 {
		if c.shown(ctx).Unknown(a.Name) {
			missing = append(missing, unknownNote)
		}
		if len(unsure) > 0 { // there is no list of rules in this answer
			missing[0] = fmt.Sprintf("The object could be in a rule all the same: the FortiGate left out what is in a list of %d of the rules, such as %s.", len(unsure), strings.Join(unsure[:min(len(unsure), 10)], ", "))
		}
		return nil, &sdk.ArgError{Err: fmt.Errorf("%s has no address object, service, virtual IP or group with this name, as far as the relay sees, and no rule names it. Names must be whole, with the same upper and lower case: "+
			"list_address_objects, list_service_objects and list_nat_rules show them. This tool doesn't know other kinds of objects, such as IP pools. %s", c.Name(), strings.Join(append(missing, countUses), " "))}
	}
	if out.Page, err = notedPage(c, found, a.Offset, a.Limit); err != nil {
		return nil, err
	}
	for i := range out.Items {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		for j := range out.Items[i].Uses {
			u := &out.Items[i].Uses[j]
			u.through(waysOf[u.As])
		}
	}
	out.Note = usesNote(out, sure, missing)
	return out, nil
}

// namesIn are all names of the objects and of what rules, groups and virtual IPs name.
func namesIn(spaces []*space, policies []Policy) iter.Seq[string] {
	return func(yield func(string) bool) {
		for _, s := range spaces {
			for name := range s.kinds {
				if !yield(name) {
					return
				}
			}
			for name := range s.groups {
				if !yield(name) {
					return
				}
			}
			for _, v := range s.vips {
				if !yield(v.name) {
					return
				}
			}
			for i := range policies {
				for _, f := range s.fields {
					for _, name := range f.of(&policies[i]) {
						if !yield(guard.Visible(name)) {
							return
						}
					}
				}
			}
		}
	}
}

// has reports whether an object, a group, a virtual IP or a rule has this name.
func (s *space) has(name string, policies []Policy) bool {
	same := func(n string) bool { return guard.Visible(n) == name }
	return s.kinds[name] != nil || s.groups[name] != nil || slices.ContainsFunc(s.vips, func(v vipName) bool { return v.name == name }) ||
		slices.ContainsFunc(policies, func(p Policy) bool {
			return slices.ContainsFunc(s.fields, func(f ruleList) bool { return slices.ContainsFunc(f.of(&p), same) })
		})
}

// add notes how a rule uses the object in one of its lists. known says that the object is one of
// those that the list can name, or may be one.
func (r *RuleUse) add(p *Policy, f ruleList, ways map[step]way, known bool) {
	if known && (p.missing([]string{f.field}) || slices.Contains(p.alsoUnclear, f.field)) {
		r.Unsure = append(r.Unsure, f.as)
	}
	best := map[bool]*Use{}
	for _, n := range f.of(p) {
		for _, out := range []bool{false, true} {
			end := step{guard.Visible(n), out}
			if _, ok := ways[end]; !ok {
				continue
			}
			u := &Use{As: f.as, end: end, LeftOut: out || p.negates(f.field) || slices.Contains(p.alsoNegated, f.field)}
			if b := best[u.LeftOut]; b == nil || ways[end].long < ways[b.end].long {
				best[u.LeftOut] = u
			}
		}
	}
	for _, out := range []bool{false, true} {
		if best[out] != nil {
			r.Uses = append(r.Uses, *best[out])
		}
	}
	if turned := f.field + "-negate"; len(best) > 0 && (p.missing([]string{turned}) || slices.Contains(p.alsoUnclear, turned)) { // it may be left out instead
		r.NotSent = append(r.NotSent, turned)
	}
}

const countUses = "In the FortiGate, somebody can click the number in the column Ref. of the list of objects: a window then lists the places that use the object."

// say names what is missing. rules is how many rules there are, and unsure in how many the FortiGate
// left out a list that could name the object.
func (g gaps) say(rules, unsure int) (say []string) {
	if rules == 0 {
		say = append(say, "The FortiGate sent no firewall rules at all, so perhaps the relay may not read them.")
	}
	if unsure > 0 {
		say = append(say, fmt.Sprintf("In %d of the rules the FortiGate left out what is in a list, so the object could be there: see unsure.", unsure))
	}
	if g.unread != nil {
		say = append(say, "The relay could not read the "+strings.Join(g.unread, ", ")+", so uses through them can be missing, and the object can be one of them.")
	}
	if g.partly != nil {
		say = append(say, "The FortiGate left out names or members of some "+strings.Join(g.partly, ", ")+", so uses through them can be missing.")
	}
	if g.empty != nil {
		say = append(say, "The FortiGate sent no "+strings.Join(g.empty, ", ")+". That is normal when there are none, but it can also mean that the relay may not read them.")
	}
	return say
}

func usesNote(o *ObjectUses, sure int, missing []string) string {
	say := []string{"This tool only reads. It deletes nothing.",
		"It looks only at firewall rules, at virtual IPs, and at groups of addresses, services and virtual IPs. VPN, routes, interfaces, other kinds of rules and more can use an object too. So nothing in this answer means that it is unused or can be deleted.", countUses}
	if len(o.Kinds) > 1 {
		say = append(say, "Several things have this name, see kinds. The answer is about all of them.")
	}
	switch {
	case sure == 0 && len(o.Groups)+len(o.VIPs) > 0:
		say = append(say, "Groups or virtual IPs name it, but the relay found no rule that names it or one of these groups.")
	case sure == 0:
		say = append(say, "The relay found no rule, no group and no virtual IP that names it.")
	default:
		say = append(say, "A rule that is switched off is in the list too, with enabled false. through is the way from the object to the group that the rule names. left_out means that the rule or a group on the way is for everything but this object.")
	}
	if len(o.VIPs) > 0 {
		say = append(say, "To see which rules use one of the virtual IPs, ask again with its name.")
	}
	if o.GroupsTotal > len(o.Groups) {
		say = append(say, fmt.Sprintf("Only the first %d of %d groups are named.", len(o.Groups), o.GroupsTotal))
	}
	if o.VIPsTotal > len(o.VIPs) {
		say = append(say, fmt.Sprintf("Only the first %d of %d places in virtual IPs are named.", len(o.VIPs), o.VIPsTotal))
	}
	return strings.Join(append(say, missing...), " ")
}

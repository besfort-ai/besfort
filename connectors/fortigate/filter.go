// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/besfort-ai/besfort/internal/guard"
	"github.com/besfort-ai/besfort/internal/rules"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

// filteredRules is a page of the rules that fit, and what somebody has to know about the others.
type filteredRules struct {
	*Page[Policy]
	OnDevice int    `json:"rules_on_device"`
	Unsure   int    `json:"unsure_rules"` // how many of total may not fit
	Note     string `json:"filter_note"`
}

// filters reports whether somebody asks for certain traffic. The word any limits nothing.
func (a PolicyArgs) filters() bool {
	return certain(a.From) || certain(a.To) || a.SourceIP != "" || a.DestinationIP != "" || a.Search != ""
}

func certain(ifc string) bool { return ifc != "" && ifc != "any" }

// check refuses what can't be asked, before the FortiGate is asked anything.
func (a PolicyArgs) check(h *guard.Hide) error {
	if a.PolicyID != 0 && a.filters() {
		return &sdk.ArgError{Err: errors.New("rule_id asks for one rule, so leave out the filters")}
	}
	from, err1 := oneAddress("source_ip", a.SourceIP, h)
	to, err2 := oneAddress("destination_ip", a.DestinationIP, h)
	if from.IsValid() && to.IsValid() && from.Is4() != to.Is4() {
		return &sdk.ArgError{Err: errors.New("source_ip and destination_ip must both be IPv4 or both be IPv6")}
	}
	if a.Search == "" {
		return errors.Join(err1, err2)
	}
	s, err := newSearch(a.Search, h)
	if err == nil && s.ip.IsValid() {
		err = &sdk.ArgError{Err: errors.New("to find the rules for an IP address, use source_ip or destination_ip in place of search")}
	}
	return errors.Join(err1, err2, err)
}

// oneAddress reads the address that somebody asks about.
func oneAddress(field, text string, h *guard.Hide) (netip.Addr, error) {
	if text == "" {
		return netip.Addr{}, nil
	}
	ip, err := netip.ParseAddr(h.Address(text))
	if err != nil && h.Unknown(text) {
		return netip.Addr{}, &sdk.ArgError{Err: errors.New(field + ": " + unknownNote)}
	}
	if err != nil || ip.Zone() != "" {
		such := ", such as 192.0.2.10 or 2001:db8::10"
		if h != nil { // each would become a text that looks like an address of this device
			such = ""
		}
		return netip.Addr{}, &sdk.ArgError{Err: fmt.Errorf("%s must be one IP address%s, not a name or a network", field, such)}
	}
	return ip.Unmap(), nil
}

// question asks one thing about a rule, such as whether it is for a certain source.
type question struct {
	name string
	fits func(*Policy) answer
}

// filter leaves out the rules that don't fit for sure. A rule in doubt stays and says why, because a
// missing one would mean that nothing allows or blocks the traffic. notes are for somebody who reads
// the answer.
func (c *Client) filter(ctx context.Context, all []Policy, a PolicyArgs) (fit []Policy, notes []string, err error) {
	ask, notes, err := c.questions(ctx, all, a, nil)
	if err != nil {
		return nil, nil, err
	}
	for i := range all {
		p, keep := all[i], true
		for _, q := range ask {
			switch q.fits(&p) {
			case no:
				keep = false
			case cantTell:
				p.Unsure = append(p.Unsure, q.name)
			}
		}
		if keep {
			fit = append(fit, p)
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	return fit, notes, nil
}

// questions are the filters that somebody sets. in are the interfaces and zones, or nil to read them when they are needed.
func (c *Client) questions(ctx context.Context, all []Policy, a PolicyArgs, in *network) (ask []question, notes []string, err error) {
	var why []string // what could not be read
	unread := func(what string, err error) error {
		if err != nil && !slices.Contains(why, what) {
			why = append(why, what)
		}
		return ctx.Err()
	}
	h := c.shown(ctx)

	if certain(a.From) || certain(a.To) {
		if in == nil {
			read, err := c.network(ctx, unread)
			if err != nil {
				return nil, nil, err
			}
			in = &read
		}
		n := *in
		n.partly = n.partly || len(why) > 0
		named := map[string]bool{}
		for _, p := range all {
			for _, name := range append(slices.Clone(p.From), p.To...) {
				named[name] = true
			}
		}
		names := func(yield func(string) bool) {
			for _, all := range []iter.Seq[string]{maps.Keys(n.ports), maps.Keys(n.zones), maps.Keys(named)} {
				for name := range all {
					if !yield(name) {
						return
					}
				}
			}
		}
		for _, x := range []struct {
			name, asked, field string
			of                 func(*Policy) []string
		}{
			{"from_interface", a.From, "srcintf", func(p *Policy) []string { return p.From }},
			{"to_interface", a.To, "dstintf", func(p *Policy) []string { return p.To }},
		} {
			if !certain(x.asked) {
				continue
			}
			var err error
			if x.asked, err = asShown(h, x.asked, names); err != nil {
				return nil, nil, &sdk.ArgError{Err: fmt.Errorf("%s: %w", x.name, err)}
			}
			if n.elsewhere(x.asked) {
				return nil, nil, &sdk.ArgError{Err: fmt.Errorf("%s: this interface belongs to another VDOM of %s than the one that the relay reads, and that one has rules of its own", x.name, c.Name())}
			}
			if !n.known(x.asked) {
				notes = append(notes, "The relay could not find out everything about the name in "+x.name+", so rules for others can be in the list too.")
			} else if _, port := n.ports[x.asked]; !port && n.zones[x.asked] == nil && x.asked != sdwanZone && !named[x.asked] {
				err := fmt.Errorf("%s: %s has no interface with this name, and no zone with interfaces in it; list_interfaces shows the names of the interfaces", x.name, c.Name())
				if h.Unknown(x.asked) {
					err = fmt.Errorf("%w. %s", err, unknownNote)
				}
				return nil, nil, &sdk.ArgError{Err: err}
			}
			names, alone := n.with(x.asked), false
			if _, port := n.ports[x.asked]; port && n.zones[x.asked] == nil && !slices.ContainsFunc(names, func(name string) bool { return named[name] || n.inZone(name) }) {
				alone = true
				notes = append(notes, "No rule and no zone that the relay could read names the interface in "+x.name+". If it is a part of another one, such as a switch, ask for that one.")
			}
			ask = append(ask, question{x.name, func(p *Policy) answer {
				if p.missing([]string{x.field}) {
					return cantTell
				}
				return n.leads(x.of(p), names, alone)
			}})
		}
	}

	books := map[bool]*addressBook{}
	for _, x := range []struct {
		name, asked, addresses, services string
		side                             func(Policy, bool) rules.List
	}{
		{"source_ip", a.SourceIP, "srcaddr", "-src", Policy.src},
		{"destination_ip", a.DestinationIP, "dstaddr", "", Policy.dst},
	} {
		ip, err := oneAddress(x.name, x.asked, h)
		if err != nil {
			return nil, nil, err
		}
		if !ip.IsValid() {
			continue
		}
		six := ip.Is6()
		book := books[six]
		if book == nil {
			objects, err := c.AddressObjects(ctx, six)
			if err := unread("the address objects", err); err != nil {
				return nil, nil, err
			}
			book = newAddressBook(objects, six, 0)
			books[six] = book
		}
		needed := []string{x.addresses, x.addresses + "-negate", "internet-service" + x.services}
		if six {
			needed = []string{x.addresses + "6", x.addresses + "6-negate", "internet-service6" + x.services}
		}
		known := map[string]answer{} // many rules can name the same group
		ask = append(ask, question{x.name, func(p *Policy) answer {
			s := x.side(*p, six)
			if s.Makers || p.missing(needed) {
				return cantTell
			}
			result := no
			for _, name := range s.Names {
				one, ok := known[name]
				if !ok {
					one = book.has(ctx, name, ip)
					known[name] = one
				}
				if result = max(result, one); result == yes {
					break
				}
			}
			if s.Not && len(s.Names) > 0 {
				result = -result // yes and no change places
			}
			return result
		}})
	}

	if a.Search != "" {
		s, err := newSearch(a.Search, h)
		if err != nil {
			return nil, nil, err
		}
		ask = append(ask, question{"search", func(p *Policy) answer {
			switch {
			case s.in(ctx, append(p.texts(), s.comment(p.Comment))...), s.inUsers(ctx, p.Users):
				return yes
			case p.textLeftOut, slices.ContainsFunc(p.NotSent, func(f string) bool { return !slices.Contains(withoutText, f) && !strings.HasSuffix(f, "-negate") }):
				return cantTell
			}
			return no
		}})
	}

	if why != nil {
		slices.Sort(why)
		notes = append(notes, "The relay could not read "+strings.Join(why, " and ")+", so more rules than usual can be unsure.")
	}
	return ask, notes, nil
}

// network says which interfaces there are, and which of them are in which zone.
type network struct {
	ports  map[string]Interface
	parts  map[string][]string // the aggregate or redundant interfaces that a port is a part of
	zones  map[string][]string // "" in a list is an interface that nobody knows the name of
	sdwan  map[string][]string // of these zones, those of SD-WAN
	vdom   string              // the one that the relay reads, empty when nobody knows
	partly bool                // something could not be read, or has no name
}

func (c *Client) network(ctx context.Context, unread func(string, error) error) (network, error) {
	n := network{ports: map[string]Interface{}, parts: map[string][]string{}, zones: map[string][]string{}, vdom: c.vdom}
	for i, read := range []func(context.Context) (map[string][]string, string, error){c.zonesIn, c.sdwanZonesIn} {
		zones, vdom, err := read(ctx)
		if err := unread("the zones", err); err != nil {
			return n, err
		}
		if n.vdom == "" {
			n.vdom = vdom
		}
		if i == 1 {
			n.sdwan = zones
		}
		for name, members := range zones {
			n.partly = n.partly || name == ""
			if n.zones[name] == nil {
				n.zones[name] = []string{} // a zone without members is known too
			}
			n.zones[name] = append(n.zones[name], members...)
		}
	}
	interfaces, err := c.Interfaces(ctx)
	if err := unread("the interfaces", err); err != nil {
		return n, err
	}
	for _, i := range interfaces {
		n.partly = n.partly || i.Name == ""
		n.ports[i.Name] = i
		if i.Name == "" {
			continue // what its ports are a part of stays unknown, and "" must not count as a name
		}
		for _, part := range i.parts {
			n.parts[part] = append(n.parts[part], i.Name)
		}
	}
	return n, nil
}

// elsewhere reports whether an interface belongs to a VDOM that the relay doesn't read. The list of
// interfaces is for the whole device.
func (n network) elsewhere(name string) bool {
	vdom := n.ports[name].VDOM
	return vdom != "" && n.vdom != "" && vdom != n.vdom
}

// known reports whether nobody has to guess what a name stands for. A zone stays one, also when the
// list of interfaces has it too.
func (n network) known(name string) bool {
	members, zone := n.zones[name]
	if !zone && !n.mayBeZone(name) && (n.vdom != "" || n.ports[name].VDOM == "") {
		return true
	}
	return !slices.Contains(members, "") && (zone || !n.partly)
}

// mayBeZone reports whether a name, of which no zone is known, can stand for one all the same: when
// it isn't an interface, or when the FortiGate has it among them without its type.
func (n network) mayBeZone(name string) bool {
	port, isPort := n.ports[name]
	return !isPort || name == sdwanZone || n.partly && port.Type == ""
}

// with adds to an interface those that it is a part of. The rules name only them.
func (n network) with(name string) []string { return append([]string{name}, n.parts[name]...) }

func (n network) inZone(name string) bool {
	for _, members := range n.zones {
		if slices.Contains(members, name) {
			return true
		}
	}
	return false
}

// leads says whether a list of interfaces and zones has the one that somebody asks about: the first of
// asked, or one that it is a part of. alone says that no rule and no zone names any of them.
func (n network) leads(names, asked []string, alone bool) answer {
	has := func(list []string) bool { return rules.Shared(list, asked) }
	of := n.zones[asked[0]]
	stray := n.zones[""] // in a zone whose name was left out. "" in it can be any interface
	result := no
	for _, name := range names {
		members, zone := n.zones[name]
		port := n.ports[name]
		switch {
		case name == "any", slices.Contains(asked, name), has(members), slices.Contains(of, name):
			return yes
		case !n.known(asked[0]), slices.Contains(members, ""), !zone && n.mayBeZone(name):
			result = cantTell // a zone that nobody knows all of, or a name that nobody knows
		case zone && (has(stray) || slices.Contains(stray, "")), of != nil && (slices.Contains(stray, name) || slices.Contains(stray, "")):
			result = cantTell
		case slices.Contains(port.parts, "") && port.mayHaveParts(), alone && (zone || port.mayHaveParts()):
			result = cantTell
		}
	}
	return result
}

// mayHaveParts reports whether other ports can belong to this interface. For a switch the list of
// interfaces doesn't say which ones. An interface sent without its type can be one.
func (i Interface) mayHaveParts() bool {
	return slices.Contains([]string{"", "aggregate", "redundant", "switch", "hard-switch", "vap-switch"}, i.Type)
}

// has says whether a name holds this address.
func (b *addressBook) has(ctx context.Context, name string, ip netip.Addr) answer {
	if _, there := b.objects[name]; name == "all" && !there {
		return yes
	}
	h := b.collect(ctx, []string{name})
	in := func(r rules.Range) bool { return r.From.Compare(ip) <= 0 && ip.Compare(r.To) <= 0 }
	switch {
	case slices.ContainsFunc(h.sure, in):
		return yes
	case slices.ContainsFunc(h.atMost, in), h.unclear, h.few, h.scattered > 0, len(h.elsewhere.names) > 0:
		return cantTell
	}
	return no
}

// rulesFor answers list_firewall_rules with filters.
func (c *Client) rulesFor(ctx context.Context, all []Policy, a PolicyArgs) (any, error) {
	fit, notes, err := c.filter(ctx, all, a)
	if err != nil {
		return nil, err
	}
	p, err := notedPage(c, fit, a.Offset, a.Limit)
	if err != nil {
		return nil, err
	}
	out := &filteredRules{Page: p, OnDevice: len(all)}
	for _, x := range fit {
		if len(x.Unsure) > 0 {
			out.Unsure++
		}
	}
	why := "they are not for what you asked"
	if others := a; a.Search != "" {
		if others.Search = ""; others.filters() {
			why += ", or do not have this text where the search looks"
		} else {
			why = "they do not have this text where the search looks"
		}
	}
	say := []string{fmt.Sprintf("%d of %d rules were left out, because %s.", len(all)-len(fit), len(all), why)}
	if out.Unsure > 0 {
		say = append(say, "In a rule with unsure, nobody can tell from here whether it fits what unsure names, for example because of a DNS name, a country, a virtual IP or an internet service, or because the FortiGate left something out: look at the rule yourself.")
	}
	say = append(say, notes...)
	if a.Search != "" {
		if len(fit) == 0 && c.shown(ctx).Unknown(a.Search) {
			say = append(say, unknownNote)
		}
		out.Note = strings.Join(say, " ") + " " + noteFor(c.shown(ctx)) + " The search looks at the names" + ifShown(c.shown(ctx), " and the comment") + " in a rule, not at its action, status, logging, inspection_mode or expires, not into groups and not at the addresses in its objects. For the name of an object, list_address_objects finds the groups that it is in. So this list doesn't say which traffic is allowed: for that, leave out search and use source_ip and destination_ip."
		return out, nil
	}
	if a.Offset > 0 {
		say = append(say, "The rules before this page count first.")
	}
	var open []string // what the rules were not compared with
	for _, x := range []struct{ name, asked string }{{"from_interface", a.From}, {"to_interface", a.To}, {"source_ip", a.SourceIP}, {"destination_ip", a.DestinationIP}} {
		if x.asked == "" || x.asked == "any" {
			open = append(open, x.name)
		}
	}
	say = append(say, "The FortiGate takes the first enabled rule, from the top, that fits the traffic in everything. Not compared here: "+strings.Join(append(open, "service", "users", "schedule", "expires", "other_limits"), ", ")+".",
		"If no rule fits, none of these allows the traffic. But some traffic needs no rule here: between two interfaces of a zone that allows it, on many versions back out of the interface it came in on, multicast, and traffic to the FortiGate itself.")
	if a.DestinationIP != "" {
		say = append(say, "For a server behind a virtual IP, ask for its internal address too, because with central NAT the rules name that one.")
	}
	out.Note = strings.Join(say, " ")
	return out, nil
}

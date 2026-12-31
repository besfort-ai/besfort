// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package azure

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/besfort-ai/besfort/internal/checks"
	"github.com/besfort-ai/besfort/internal/rules"
)

// mostPairs is for how many pairs of a rule and a name in its group the relay looks whether one holds the other.
const mostPairs = 5_000_000

// port is a protocol with ports, as a name in the common form.
type port struct {
	protocol string // in capitals
	rules.Ports
}

func (p port) name() string {
	switch {
	case p.From == 0 && p.To == 65535:
		return p.protocol
	case p.From == p.To:
		return fmt.Sprintf("%s %d", p.protocol, p.From)
	}
	return fmt.Sprintf("%s %d-%d", p.protocol, p.From, p.To)
}

// shown is the name for a sentence.
func (p port) shown() string {
	if p.protocol == every {
		return "any protocol" + strings.TrimPrefix(p.name(), every)
	}
	return p.name()
}

// translator brings the rules of one group into the common form. Lists are compared by their names there. So a list has not only
// its own names, but also those from other rules of the group that lie in it: 10.0.0.0/8 has 10.1.0.0/16, too.
type translator struct {
	nets  []netip.Prefix
	ports []port
}

// common returns the rules for one direction in the common form, in the order in which Azure looks at them. The reader has to
// know by himself whether the group hangs somewhere. cut: there are too many names, so hidden rules can be missed.
func (g *group) common(direction string) (out []rules.Rule, cut bool) {
	var mine []*rule
	nets, ports := map[netip.Prefix]bool{}, map[port]bool{}
	for _, r := range g.rules {
		if r.Direction != direction {
			continue
		}
		mine = append(mine, r)
		for _, a := range slices.Concat(r.from, r.to) {
			if a.net.IsValid() {
				nets[a.net] = true
			}
		}
		for _, p := range r.toPorts {
			ports[port{strings.ToUpper(r.Protocol), p}] = true
		}
	}
	t := &translator{}
	if cut = len(mine)*(len(nets)+len(ports)) > mostPairs; !cut {
		for n := range nets {
			t.nets = append(t.nets, n)
		}
		for p := range ports {
			t.ports = append(t.ports, p)
		}
	}
	for _, r := range mine {
		out = append(out, t.rule(r))
	}
	return out, cut
}

func (t *translator) rule(r *rule) rules.Rule {
	in := r.Direction == "Inbound"
	out := rules.Rule{
		Label: fmt.Sprintf("%d %s", r.Priority, checks.Bracketed(r.Name)), Given: r.Default, Stops: r.Access == "Deny", On: rules.Yes, Action: r.Access,
		In: rules.List{Names: []string{every}, All: true, Shown: "anywhere"}, Out: rules.List{Names: []string{every}, All: true, Shown: "where the group hangs"},
		FromInternet: rules.No, ToInternet: rules.No, FromInside: rules.Yes, Unknown: map[rules.Question]string{},
	}
	if in {
		out.FromInternet = rules.Yes
	} else {
		out.ToInternet, out.In, out.Out = rules.Yes, out.Out, out.In
	}
	switch r.Access {
	case "Allow":
		out.Allows = rules.Yes
	case "Deny":
		out.Allows = rules.No
	}
	if len(r.unread) > 0 {
		out.Unknown[rules.WhoGoesWhere] = strings.Join(r.unread, ", ")
		out.Unknown[rules.WhatComesFirst] = out.Unknown[rules.WhoGoesWhere]
	} else if r.tied {
		out.Unknown[rules.WhatComesFirst] = "the place"
	}
	// For a protocol without ports, a range that leaves out port 0 may leave out all of it. How * is meant then is said by
	// the names of its services.
	out.Limited = !everyPort(r.fromPorts) || !allPorts(r.fromPorts) && r.Protocol != every && !slices.Contains(withPorts, strings.ToUpper(r.Protocol))
	// The word Internet is everybody out there, but nobody inside. So there is a path for the internet and one for all
	// the rest, each for IPv4 and for IPv6. A network can lie in both. onlyOutside counts on this order.
	for _, outside := range []bool{true, false} {
		for _, six := range []bool{false, true} {
			out.Paths = append(out.Paths, rules.Path{From: t.side(r.from, in, outside, six), To: t.side(r.to, !in, outside, six)})
		}
	}
	t.services(r, &out)
	return out
}

// onlyOutside is the part of a rule that is for the internet.
func onlyOutside(r *rules.Rule) *rules.Rule {
	out := *r
	out.Paths = r.Paths[:2]
	return &out
}

// side is one side of a rule on one path. far: it is the other end of the traffic, not where the group hangs.
func (t *translator) side(all []address, far, outside, six bool) (l rules.List) {
	var ranges []rules.Range
	var shown []string
	for _, a := range all {
		if a.name == every {
			shown = append(shown, "any address")
		} else {
			shown = append(shown, a.shown)
		}
		switch {
		case a.net.IsValid():
			if a.net.Addr().Is6() == six {
				ranges = append(ranges, rules.PrefixRange(a.net))
			} else if a.name == "0.0.0.0/0" { // Microsoft's guide writes this for all addresses, and doesn't say whether IPv6 is meant
				l.Unclear = true
			} else {
				continue
			}
		case a.name == every:
			l.All = true
		case a.name == internet && far:
			if !outside {
				continue
			}
			l.All = true
		case !a.known, a.name == internet, a.name == nearby: // Microsoft's guide: the last one can have default routes in it
			l.Unclear = true
		case a.name == "azurecloud" || strings.HasPrefix(a.name, "azurecloud."):
			if six {
				continue // it has no IPv6, says the guide
			}
			l.Unclear = true // it holds the addresses of machines that anybody can rent
		}
		l.Names = append(l.Names, a.name)
	}
	l.Shown = strings.Join(checks.Names(shown), ", ")
	ranges = rules.Merged(ranges)
	l.All = l.All || rules.EveryAddress(ranges)
	l.Unclear = !l.All && (l.Unclear || rules.Size(ranges, six) >= rules.Many(six))
	if l.All || len(ranges) == 0 {
		return l
	}
	for _, n := range t.nets {
		r := rules.PrefixRange(n)
		i, found := slices.BinarySearchFunc(ranges, r.From, func(one rules.Range, a netip.Addr) int { return one.From.Compare(a) })
		if !found {
			i--
		}
		if i >= 0 && !ranges[i].To.Less(r.To) && n.Addr().Is6() == six {
			l.Names = append(l.Names, n.String())
		}
	}
	return l
}

// withPorts are the protocols that have ports.
var withPorts = []string{"TCP", "UDP"}

// everyPort reports whether no port is left out that TCP or UDP uses. Nothing uses port 0.
func everyPort(all []rules.Ports) bool {
	return len(rules.PortsWithout([]rules.Ports{{From: 1, To: 65535}}, all)) == 0
}

// allPorts reports whether it is really for every port. Only then it is for a protocol without ports, too, for sure.
func allPorts(all []rules.Ports) bool {
	return len(rules.PortsWithout([]rules.Ports{{From: 0, To: 65535}}, all)) == 0
}

// services sets the ports of the rule, and which of them should not be open to the internet.
//
// Microsoft's guide says that * is TCP, UDP and ICMP, and nothing about ESP and AH. It doesn't say either what a range of
// ports means for ICMP. So a rule for * and every port may hold more than its names say: its list is unclear.
func (t *translator) services(r *rule, out *rules.Rule) {
	l := &out.Services
	protocol := strings.ToUpper(r.Protocol)
	out.EveryPort = r.Protocol == every && everyPort(r.toPorts)
	// The source ports leave out port 0. That is nothing for TCP and UDP, and nobody knows what it is for the rest of *.
	narrow := r.Protocol == every && !allPorts(r.fromPorts)
	const narrowed = " from source port 1 on"
	var shown []string
	for _, p := range r.toPorts {
		one := port{protocol, p}
		name, text := one.name(), one.shown()
		if narrow {
			name += narrowed
		}
		l.Names, shown = append(l.Names, name), append(shown, text)
		var risky []string
		for _, one := range withPorts {
			if protocol == one || protocol == every {
				risky = append(risky, rules.RiskyIn(one, p.From, p.To)...)
			}
		}
		if len(risky) > 0 && !out.EveryPort {
			slices.Sort(risky)
			out.Risky = append(out.Risky, rules.Service{Name: name, Shown: text + " (" + strings.Join(slices.Compact(risky), ", ") + ")"})
		}
	}
	if r.portsUnread {
		const odd = "ports that the relay can't read"
		l.Names, shown = append(l.Names, odd), append(shown, odd)
		l.Unclear, out.MayBeEveryPort = true, true
		out.Unresolved = []rules.Service{{Name: odd, Shown: odd}}
	}
	l.Shown = strings.Join(shown, ", ")
	if out.EveryPort {
		l.Unclear, l.Shown = true, "any protocol"
		out.Risky = []rules.Service{{Name: l.Names[0], Shown: "every port"}}
	}
	for _, p := range t.ports {
		if len(rules.PortsWithout([]rules.Ports{p.Ports}, r.toPorts)) > 0 {
			continue
		}
		switch {
		case r.Protocol != every && p.protocol == protocol, r.Protocol == every && slices.Contains(withPorts, p.protocol),
			r.Protocol == every && p.protocol == "ICMP" && allPorts(r.toPorts) && !narrow:
			l.Names = append(l.Names, p.name())
		case r.Protocol == every && p.protocol == every:
			l.Names = append(l.Names, p.name()+narrowed)
			if !narrow {
				l.Names = append(l.Names, p.name())
			}
		}
	}
}

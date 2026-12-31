// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/besfort-ai/besfort/internal/checks"
	"github.com/besfort-ai/besfort/internal/rules"
)

// noServer are protocols without ports: ping, the parts of IPsec, and what routers and firewalls say to each other.
var noServer = []string{"ICMP", "ICMPV6", "IPV6-ICMP", "ESP", "AH", "IGMP", "PIM", "OSPF", "CARP", "PFSYNC"}

// loopback are the addresses that every computer has for itself, for IPv4 and IPv6.
var loopback = [2]rules.Range{rules.PrefixRange(netip.MustParsePrefix("127.0.0.0/8")), rules.PrefixRange(netip.MustParsePrefix("::1/128"))}

// opener collects what the rules and the port forwards let everybody on the internet reach.
type opener struct {
	*Report
	t       *translator
	blocks  rules.Blocks // the rules so far that keep traffic out
	extents map[string]rules.Extent
}

// opener begins with what applies wherever a rule stands: the ones that somebody made for traffic on its way out. The firewall
// asks them again after it let the traffic in.
func (r *Report) opener(t *translator, all []Rule) *opener {
	o := &opener{Report: r, t: t, extents: map[string]rules.Extent{}}
	for i := range all {
		if a := &all[i]; a.Direction != "in" && !a.Automatic && keepsOut(a) && t.towardsInside(a) {
			one := o.block(a)
			one.Sure, one.In = false, func(string) rules.Answer { return rules.CantTell }
			o.blocks.Add(one)
		}
	}
	return o
}

// keepsOut reports whether a rule can keep traffic out. Nobody knows here what an unknown action does. One with the action match
// does so only with quick: then the rules below it, which could let the traffic in, are not asked.
func keepsOut(r *Rule) bool {
	return r.Enabled && !r.NotApplied && r.Action != "pass" && (r.Action != onlyMatches || r.Quick)
}

// towardsInside reports whether the rule can be for an interface that doesn't lead to the internet.
func (t *translator) towardsInside(r *Rule) bool {
	list, _ := t.interfaces(r)
	return list.Unclear || slices.ContainsFunc(list.Names, func(id string) bool {
		return !slices.ContainsFunc(t.networks, func(n Network) bool { return n.ID == id && n.DefaultWay })
	})
}

// next takes the next rule in the order in which they decide, if it keeps traffic out.
func (o *opener) next(r *Rule) {
	if keepsOut(r) && r.Direction != "out" {
		o.blocks.Add(o.block(r))
	}
}

// block is a rule that keeps traffic out, or may do so.
func (o *opener) block(r *Rule) rules.Block {
	list, _ := o.t.interfaces(r)
	one := rules.Block{Services: map[string]bool{}, Out: always, In: func(id string) rules.Answer {
		switch {
		case slices.Contains(list.Names, id):
			return rules.Yes
		case list.Unclear:
			return rules.CantTell
		}
		return rules.No
	}}
	limited := r.SourcePort != "" && !strings.EqualFold(r.SourcePort, "any") || len(r.OtherLimits) > 0
	one.Sure = knownAction(r) && !limited && r.Schedule == "" && r.Gateway == ""
	for v, version := range []string{"4", "6"} {
		if r.IPVersion == "4 and 6" || r.IPVersion == version {
			one.From[v], one.To[v] = o.extent(r, r.Sources, r.NotSources, v), o.extent(r, r.Destinations, r.NotDestinations, v)
		}
	}
	own := o.t.services(r)
	if own == nil {
		one.Ports, one.MostPorts = rules.EveryPort, rules.EveryPort
	}
	for _, name := range own {
		p := o.t.portsOf(name)
		ports, every := p.line()
		one.Ports, one.Services[name] = append(one.Ports, ports...), true
		if p.exact {
			every = ports
		}
		one.MostPorts = append(one.MostPorts, every...)
	}
	return one
}

func always(string) rules.Answer { return rules.Yes }

// portsOf is what the name of a service holds, also when no rule has it.
func (t *translator) portsOf(name string) portSet {
	if p, known := t.ports[name]; known {
		return p
	}
	return t.holdPorts(name)
}

// line are the ports on the line of rules.Ports, and all of the protocol. Other protocols than TCP and UDP have none.
func (p portSet) line() (own, every []rules.Ports) {
	at, has := map[string]int{"TCP": 0, "UDP": rules.UDP}[p.protocol]
	if !has {
		return nil, nil
	}
	for _, r := range p.ranges {
		own = append(own, rules.Ports{From: at + r[0], To: at + r[1]})
	}
	return own, []rules.Ports{{From: at, To: at + 65535}}
}

// extent is what the sources or the destinations of a rule hold. The addresses of the firewall itself are not in it.
func (o *opener) extent(r *Rule, names []string, not bool, v int) rules.Extent {
	key := fmt.Sprint(v, not, r.Automatic, "\x00", strings.Join(names, "\x00"))
	e, known := o.extents[key]
	if known {
		return e
	}
	e.Names = map[string]bool{}
	for _, name := range names {
		o.collect(name, v, r.Automatic, &e)
	}
	switch e.Sure, e.Most = rules.Merged(e.Sure), rules.Merged(e.Most); {
	case not && len(names) > 1: // OPNsense could mean "not one of them" or "not the first, or not the second"
		e = rules.Extent{Any: true}
	case not:
		e = e.But(v == 1)
	}
	o.extents[key] = e
	return e
}

// collect adds what a name in a rule holds. own says that OPNsense made the rule itself.
func (o *opener) collect(name string, v int, own bool, e *rules.Extent) {
	t := o.t
	if name == "any" {
		e.Sure = append(e.Sure, rules.Everywhere(v == 1))
		return
	}
	if s, ok := literal(name); ok {
		e.Sure = append(e.Sure, s.ranges[v]...)
		return
	}
	if a := t.aliases[name]; a != nil && a.Type != "port" {
		o.alias(name, v, e, map[string]bool{})
		return
	}
	switch n := t.byID[name]; {
	case n != nil:
		e.Sure = append(e.Sure, n.ranges(v)...)
	case t.ofFirewall(name):
	case own: // a list of OPNsense's own, such as the networks that nobody uses
		e.Places = append(e.Places, name)
	default:
		e.Any = true
	}
}

// alias adds what an alias holds, with the aliases in it.
func (o *opener) alias(name string, v int, e *rules.Extent, seen map[string]bool) {
	if seen[name] {
		return
	}
	seen[name] = true
	a := o.t.aliases[name]
	switch {
	case a == nil || !a.Enabled:
		e.Any = true
		return
	case a.Type == "geoip" && !a.silent:
		e.Places = append(e.Places, a.all...)
		return
	case slices.Contains([]string{"geoip", "asn", "url", "urltable", "urljson", "external"}, a.Type): // some sources, and nobody knows here which
		e.Places = append(e.Places, name)
		return
	case slices.Contains([]string{"mac", "dynipv6host", "authgroup", "internal"}, a.Type):
		e.Few = true
		return
	case a.silent || !slices.Contains([]string{"host", "network", "networkgroup"}, a.Type):
		e.Any = true
		return
	}
	e.Names[name] = true
	before := len(e.Sure)
	for _, entry := range a.all {
		s, ok := literal(entry)
		switch {
		case ok:
			e.Sure = append(e.Sure, s.ranges[v]...)
		case strings.HasPrefix(entry, "!"):
		case o.t.aliases[entry] != nil:
			o.alias(entry, v, e, seen)
		case strings.Contains(entry, "/"): // a network with a wildcard as its mask
			e.Any = true
		default: // the name of a computer
			e.Few = true
		}
	}
	if slices.ContainsFunc(a.all, func(entry string) bool { return strings.HasPrefix(entry, "!") }) { // nobody knows here what is left of the rest
		e.Sure, e.Most = e.Sure[:before:before], append(e.Most, e.Sure[before:]...)
	}
}

// ranges are the networks of an interface.
func (n *Network) ranges(v int) (out []rules.Range) {
	for _, text := range append([]string{n.Address, n.Address6}, n.Others...) {
		if p, err := netip.ParsePrefix(text); err == nil && p.Addr().Is6() == (v == 1) {
			out = append(out, rules.PrefixRange(p))
		}
	}
	return out
}

// opens adds what a rule or a port forward lets everybody on the internet reach. Only what is sure is added. what names it.
// blocks are the rules before it, and unsure says that something else can keep a part of the traffic away.
// named says that a finding names it.
func (o *opener) opens(rule *Rule, common *rules.Rule, what string, blocks *rules.Blocks, unsure, named bool) {
	if common.Allows == rules.No || common.FromInternet == rules.No {
		return
	}
	var sure, some []rules.Service
	own := o.t.services(rule)
	if own == nil {
		sure = common.Risky // every port
	}
	for _, name := range own {
		s := rules.Service{Name: name, Shown: checks.Name(name)}
		p := o.t.ports[name]
		switch {
		case slices.Contains(noServer, p.protocol):
			continue
		case p.protocol != "TCP" && p.protocol != "UDP": // nobody knows here what answers there
			some = append(some, s)
			continue
		case len(p.ranges) > 0:
			sure = append(sure, s)
		}
		if !p.exact {
			some = append(some, s)
		}
	}
	label := what + " " + common.Label
	if maybe, _, _ := common.LetsIn(slices.Concat(sure, some)); maybe == rules.No {
		return
	}
	places, unknown := o.reached(rule, common, sure)
	if places == nil && !unknown {
		return // it leads only to the firewall itself
	}
	reach, _, partly := common.LetsIn(sure)
	if common.FromInternet != rules.Yes || reach != rules.Yes || common.Limited || common.Period != "" {
		o.opened.Doubt(label)
		return
	}
	for i := range places {
		v := map[bool]int{true: 1}[places[i].Six]
		unsure = blocks.Fill(&places[i], func(member string) rules.Target { return o.machines(rule, member, v) }, "rule") || unsure
	}
	list := rules.InBoth(places)
	if other, _, _ := common.LetsIn(some); unknown || unsure || partly || other != rules.No {
		o.opened.Doubt(label)
	} else if len(list) == 0 && named {
		o.opened.Blocked()
	}
	for _, one := range list {
		one.OpenedBy = label
		o.opened.Add(one.Open, one.Risky)
	}
}

// service is a service of a rule in the list.
func (o *opener) service(name string) rules.OpenService {
	ports, shown := rules.EveryPort, "every port"
	if name != "any" {
		ports, _ = o.t.portsOf(name).line()
	}
	return rules.OpenService{Name: name, Ports: ports, Shown: func(left []rules.Ports) (string, bool) {
		risky, without := rules.RiskyAt(left), rules.Without(rules.MergedPorts(ports), left)
		if name == "any" {
			return rules.Described(shown, without), len(risky) > 0
		}
		return rules.Described(name, strings.Join(risky, ", "), without), len(risky) > 0
	}}
}

// target is where a rule leads with one of the names of its destination.
func (o *opener) target(rule *Rule, name string, six bool) rules.Target {
	v := 0
	if six {
		v = 1
	}
	e := o.extent(rule, []string{name}, false, v)
	return rules.Target{Name: name, To: slices.Concat(e.Sure, e.Most), Hidden: e.Any || e.Few || len(e.Places) > 0, In: o.t.fromInternet(rule), Out: []string{""}}
}

// machines is where a rule leads without the addresses of the firewall itself.
func (o *opener) machines(rule *Rule, name string, v int) rules.Target {
	one := o.target(rule, name, v == 1)
	own := slices.Clone(loopback[:])
	for _, n := range o.t.networks {
		for _, a := range n.own(v) {
			own = append(own, rules.Range{From: a, To: a})
		}
	}
	one.To = rules.RangesWithout(rules.Merged(one.To), own)
	return one
}

// fromInternet are the interfaces of a rule through which the internet surely comes in.
func (t *translator) fromInternet(r *Rule) (ids []string) {
	list, _ := t.interfaces(r)
	for _, n := range t.networks {
		if n.DefaultWay && slices.Contains(list.Names, n.ID) {
			ids = append(ids, n.ID)
		}
	}
	return ids
}

// reached is where a rule leads, once for each name and IP version, without the firewall itself. unknown says that nobody
// knows here what one of the names stands for.
func (o *opener) reached(rule *Rule, common *rules.Rule, services []rules.Service) (out []rules.Opening, unknown bool) {
	var shown []rules.OpenService
	for _, s := range services {
		shown = append(shown, o.service(s.Name))
	}
	for v := range common.Paths {
		one := *common
		one.Paths = common.Paths[v : v+1]
		to := one.Paths[0].To
		if open, _, _ := one.LetsIn(services); open == rules.No && len(services) > 0 || len(to.Names) == 0 {
			continue
		}
		if to.Everything() || to.Not {
			place := rules.Opening{Open: checks.Open{Machine: "everything behind the firewall"}, Services: shown, Six: v == 1}
			if !to.Everything() {
				place.Machine += " but " + strings.Join(checks.Few(rule.Destinations), ", ")
			}
			e := o.extent(rule, rule.Destinations, rule.NotDestinations, v)
			place.Target = rules.Target{To: slices.Concat(e.Sure, e.Most), Everything: true, In: o.t.fromInternet(rule), Out: []string{""}}
			if e.Any {
				place.Target.To = []rules.Range{rules.Everywhere(v == 1)}
			}
			out = append(out, place)
			continue
		}
		for _, name := range rule.Destinations {
			target := o.machines(rule, name, v)
			if s := o.t.sets[name]; s.exact && len(s.ranges[v]) == 0 || o.t.itself(name) || len(target.To) == 0 && !target.Hidden {
				continue
			}
			place, known := o.machine(o.t, name)
			if !known {
				unknown = true
				continue
			}
			out = append(out, rules.Opening{Open: place, Target: target, Services: shown, Each: o.t.each(name, v), Six: v == 1})
		}
	}
	return out, unknown
}

// each are the entries of an alias with addresses of this IP version, when there are several and the relay can read all.
func (t *translator) each(name string, v int) (out []string) {
	a := t.aliases[name]
	if a == nil || len(a.all) < 2 || !slices.Contains([]string{"host", "network", "networkgroup"}, a.Type) {
		return nil
	}
	for _, entry := range a.all {
		s, ok := literal(entry)
		if inner := t.aliases[entry]; !ok && inner != nil && inner.Type != "port" {
			s, ok = t.holdAlias(entry), true
		}
		if !ok {
			return nil
		}
		if (!s.exact || len(s.ranges[v]) > 0) && !t.onlyItself(entry, map[string]bool{}) {
			out = append(out, entry)
		}
	}
	return out
}

// itself reports whether a destination is the firewall, or the network on the side of the internet. Those are no machines inside.
func (t *translator) itself(name string) bool {
	if a, err := netip.ParseAddr(name); err == nil {
		return t.isOwn(a)
	}
	if a := t.aliases[name]; a != nil && a.Type != "port" { // an alias comes before an interface
		return false
	}
	if n := t.byID[name]; n != nil {
		return n.DefaultWay
	}
	return t.ofFirewall(name)
}

// own are the addresses of the firewall in the network of an interface.
func (n *Network) own(v int) (all []netip.Addr) {
	for _, text := range append([]string{n.Address, n.Address6}, n.Others...) {
		if p, err := netip.ParsePrefix(text); err == nil && p.Addr().Is6() == (v == 1) {
			all = append(all, p.Addr())
		}
	}
	return all
}

func (t *translator) isOwn(a netip.Addr) bool {
	return a.IsLoopback() || slices.ContainsFunc(t.networks, func(n Network) bool { return slices.Contains(slices.Concat(n.own(0), n.own(1)), a) })
}

// onlyItself reports whether an entry of an alias is an address of the firewall, or another alias with nothing else in it.
func (t *translator) onlyItself(entry string, seen map[string]bool) bool {
	if s, ok := literal(entry); ok {
		all := slices.Concat(s.ranges[0], s.ranges[1])
		return len(all) > 0 && !slices.ContainsFunc(all, func(r rules.Range) bool { return r.From != r.To || !t.isOwn(r.From) })
	}
	a := t.aliases[entry]
	if a == nil || !a.Enabled || a.silent || len(a.all) == 0 || !slices.Contains([]string{"host", "network", "networkgroup"}, a.Type) {
		return false
	}
	if seen[entry] {
		return true // it adds nothing
	}
	seen[entry] = true
	return !slices.ContainsFunc(a.all, func(e string) bool { return !t.onlyItself(e, seen) })
}

// ofFirewall reports whether a name that is no alias stands for addresses of the firewall itself.
func (t *translator) ofFirewall(name string) bool {
	return name == "(self)" || t.byID[strings.TrimSuffix(name, "ip")] != nil
}

// machine says what is known about the name of a destination.
func (r *Report) machine(t *translator, name string) (out checks.Open, known bool) {
	if _, ok := literal(name); ok {
		return checks.Open{Address: checks.Name(name)}, true
	}
	out.Machine = checks.Name(name)
	a := t.aliases[name]
	switch n := t.byID[name]; {
	case a != nil && a.Type == "port":
		return out, false
	case a != nil && a.Enabled && !a.silent:
	case a != nil:
		return out, false
	case n != nil:
		out.Machine, out.About = checks.Name(n.Name), "the whole network of this interface"
		return out, true
	default:
		out.About = "the relay could not read what this name stands for"
		return out, r.aliasesUnread
	}
	if slices.Contains([]string{"host", "network", "networkgroup"}, a.Type) { // others can come from a web page
		if len(a.all) == 1 {
			if _, ok := literal(a.all[0]); ok {
				out.Address = checks.Name(a.all[0])
				return out, true
			}
		}
		// The review shows no other content of an alias: somebody can have put anything there.
		var plain []string
		all := slices.DeleteFunc(slices.Clone(a.all), func(e string) bool { return t.onlyItself(e, map[string]bool{}) })
		for _, entry := range all {
			if _, ok := literal(entry); ok || t.aliases[entry] != nil {
				plain = append(plain, entry)
			}
		}
		if out.Members = checks.FewTexts(checks.Names(plain), len(all)); len(plain) == 0 {
			out.Members, out.About = nil, "list_address_objects has what is in this alias"
		}
	}
	return out, true
}

// openWords are what the list says about an OPNsense.
var openWords = checks.OpenWords{
	Rules:     "rules and port forwards",
	NotLooked: "An earlier rule can still block some sources, such as a country or a list from the internet. For a rule, the relay didn't look at how traffic gets there: it needs a route or a port forward, and that one can be off or let in only some sources and ports. list_nat_rules has it.",
	Scope:     "Only interfaces with the default route count as the internet, and the firewall itself is not in the list, so not its web interface and not its VPN.",
	Blocked:   "OPN-002 and OPN-007 also name a rule or port forward when earlier ones block all of its traffic. Such a rule or port forward is not in the list.",
}

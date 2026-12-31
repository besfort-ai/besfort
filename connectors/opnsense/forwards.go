// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/besfort-ai/besfort/internal/rules"
)

var forwardWords = rules.Words{Rule: "port forward", Everybody: "source any"}

// forwards looks for a port forward that lets everybody on the internet reach a risky service, without a rule that
// somebody made. When it needs such a rule, that rule is judged itself.
func (r *Report) forwards(ctx context.Context, all []NATRule, made []Rule, networks []Network, aliases []Alias) error {
	// Its own rule comes after all that somebody made, so one of those can stop it.
	list := slices.DeleteFunc(slices.Clone(made), func(rule Rule) bool { return rule.Automatic })
	before := len(list)
	ports := &translator{aliases: map[string]*Alias{}}
	for i := range aliases {
		ports.aliases[aliases[i].Name] = &aliases[i]
	}
	var used []*NATRule    // those in list, after the rules that somebody made
	last := map[int]bool{} // the places in list of the port forwards with a rule of their own
	for i := range all {
		f := &all[i]
		onlyRule := f.Inside == "" && f.LetsIn == ownRule // it forwards nothing, and its rule opens the address outside
		if !f.Enabled || f.LetsIn == "" || f.LetsIn == manual || f.NotApplied && !onlyRule {
			continue
		}
		one := Rule{
			Place: f.Place, Description: f.Description, Enabled: true, Action: "pass", Quick: true, Interfaces: f.Interfaces, Direction: "in", IPVersion: cmp.Or(f.IPVersion, "4 and 6"), Protocol: f.Protocol,
			Sources: f.Sources, NotSources: f.NotSources, SourcePort: f.SourcePort, Destinations: []string{f.Inside}, DestinationPort: f.reached(), Log: true,
		}
		if onlyRule {
			one.Destinations, one.NotDestinations, one.DestinationPort = f.Outside, f.NotOutside, f.OutsidePorts
		} else if f.InsidePorts != f.OutsidePorts && ports.manyPorts(f.InsidePorts) {
			one.OtherLimits = append(one.OtherLimits, "only the first port of an alias")
		}
		if f.Tagged != "" {
			one.OtherLimits = append(one.OtherLimits, "tagged")
		}
		if f.LetsIn == notKnown {
			one.OtherLimits = append(one.OtherLimits, notKnown)
		}
		last[len(list)] = f.LetsIn == ownRule
		list, used = append(list, one), append(used, f)
	}
	translated, from, t := translate(list, networks, aliases)
	o := r.opener(t, made)
	early, blocks := o.blocks.Copy(), map[int]*rules.Blocks{} // the rules before each port forward
	for _, i := range inOrder(list) {
		if i < before {
			o.next(&list[i])
		} else if blocks[i] = o.blocks.Copy(); !last[i] { // no rule is asked before it, but those on the way out are after it
			blocks[i] = early.Copy()
		}
	}
	gone, unsure := map[int]bool{}, map[int]bool{} // what the port forwards before it take
	others, next := r.opener(t, nil), before
	for i := range all {
		f := &all[i]
		if next < len(list) && used[next-before] == f {
			gone[next], unsure[next] = others.leave(f, blocks[next])
			next++
		}
		if f.Enabled && !f.NotApplied {
			others.blocks.Add(others.takes(f))
		}
	}
	let := map[int]bool{} // a rule before it lets the same in, and that one is in the list
	open := map[int]rules.Rule{}
	var common []rules.Rule // only the port forwards that one rule alone doesn't stop
	var places []int        // where they stand in list
	for i, rule := range translated {
		if from[i] < before {
			continue
		}
		open[from[i]] = rule
		if last[from[i]] {
			for k := range i {
				let[from[i]] = let[from[i]] || from[k] < before && !translated[k].Stops && rules.Hides(&translated[k], &rule) == rules.Yes
			}
			stopped := stops(translated[:i], &rule)
			if stopped == rules.Yes {
				continue
			}
			rule.Limited = rule.Limited || stopped == rules.CantTell
		}
		common, places = append(common, rule), append(places, from[i])
	}
	result, err := rules.Look(ctx, common, rules.Options{Checks: rules.Checks{OpensService: checkForward}, Words: forwardWords})
	if err != nil {
		return err
	}
	risky := map[int]bool{} // those that a finding names
	for _, f := range result.Findings {
		if place := places[f.Place]; r.looker != nil {
			r.looker.aboutForward(&f.Finding, used[place-before], &list[place])
		}
		r.Findings, risky[f.Place] = append(r.Findings, f.Finding), true
	}
	for k, i := range places {
		if one := open[i]; (gone[i] || let[i]) && risky[k] {
			o.opened.Blocked()
		} else if result.Active[k] && !gone[i] && !let[i] {
			o.opens(&list[i], &one, "port forward", blocks[i], unsure[i], risky[k])
		}
	}
	named := func(labels []string) string { return several("port forward", labels) }
	if limited := result.Limited[checkForward]; len(limited) > 0 {
		r.gap("Not judged: "+named(limited)+". How open it is depends on more than the relay knows: on a list from the internet, a very large or negated list, a tag, a port of the sender, the first port of an alias, on a rule before it that can stop it, or on whether OPNsense lets the traffic in without a rule.", checkForward)
	}
	if len(result.Unresolved) > 0 {
		r.gap("Not judged: which ports are open to the internet in "+named(result.Unresolved)+noPorts, checkForward)
	}
	if side, _ := maybeInternet(common, result, nil); len(side) > 0 {
		r.gap("Not judged: "+named(side)+noSide, checkForward)
	}
	return nil
}

// outside is a rule for the traffic of a port forward before it is forwarded.
func (f *NATRule) outside() *Rule {
	rule := &Rule{Enabled: true, Action: "block", Quick: true, Interfaces: f.Interfaces, Direction: "in", IPVersion: cmp.Or(f.IPVersion, "4 and 6"), Protocol: f.Protocol, Automatic: f.Automatic,
		Sources: f.Sources, NotSources: f.NotSources, SourcePort: f.SourcePort, Destinations: f.Outside, NotDestinations: f.NotOutside, DestinationPort: f.OutsidePorts}
	if f.Tagged != "" {
		rule.OtherLimits = []string{"tagged"}
	}
	return rule
}

// takes is the traffic that a port forward keeps from the later ones. An exception does that, too.
func (o *opener) takes(f *NATRule) rules.Block {
	one := o.block(f.outside())
	for v := range one.To {
		to := one.To[v]
		to.Sure, to.Names = slices.Clone(to.Sure), maps.Clone(to.Names)
		for _, name := range f.Outside {
			reached, others, ok := o.t.ownAddresses(name, v)
			switch {
			case !ok:
			case f.NotOutside:
				to = rules.Extent{Any: true}
			default:
				to.Sure, to.Few = slices.Concat(to.Sure, reached.all, others.all), to.Few || reached.unread || others.unread
				if to.Names == nil {
					to.Names = map[string]bool{}
				}
				to.Names[name] = true
			}
		}
		one.To[v] = to
	}
	return one
}

// addresses are some of the firewall itself. unread says that there are more, and nobody knows here which.
type addresses struct {
	all    []rules.Range
	unread bool
}

// ownAddresses are those that a name of the firewall itself stands for: those that somebody on the internet can ask for, and the
// others, such as the private one of the LAN.
func (t *translator) ownAddresses(name string, v int) (reached, others addresses, ok bool) {
	if a := t.aliases[name]; a != nil && a.Type != "port" || t.byID[name] != nil || !t.ofFirewall(name) {
		return reached, others, false
	}
	for _, n := range t.networks {
		if name != "(self)" && strings.TrimSuffix(name, "ip") != strings.ToLower(n.ID) {
			continue
		}
		if _, err := netip.ParsePrefix([]string{n.Address, n.Address6}[v]); err != nil && n.DefaultWay {
			reached.unread = true
		} else if err != nil {
			others.unread = true
		}
		for _, a := range n.own(v) {
			list := &reached
			if n.hides(a) {
				list = &others
			}
			list.all = append(list.all, rules.Range{From: a, To: a})
		}
	}
	return reached, others, true
}

// privateIn are the addresses of the firewall itself among these that hardly anybody on the internet can ask for.
func (t *translator) privateIn(all []rules.Range, v int) []rules.Range {
	private := []rules.Range{loopback[v]}
	for _, n := range t.networks {
		for _, a := range n.own(v) {
			if n.hides(a) {
				private = append(private, rules.Range{From: a, To: a})
			}
		}
	}
	return rules.RangesWithout(all, rules.RangesWithout(all, private))
}

// hides reports whether hardly anybody on the internet can ask for this address of the firewall, such as the private one of the LAN.
func (n *Network) hides(a netip.Addr) bool {
	return !n.DefaultWay && (a.IsPrivate() || a.IsLinkLocalUnicast())
}

// leave looks at what earlier port forwards leave of the traffic of this one, and adds what they take to the blocks, with the
// ports inside. gone says that nothing is left, and unsure that nobody can tell all of it.
func (o *opener) leave(f *NATRule, blocks *rules.Blocks) (gone, unsure bool) {
	rule := f.outside()
	services := o.t.services(rule)
	if services == nil {
		services = []string{"any"}
	}
	gone = true
	for v, version := range []string{"4", "6"} {
		if rule.IPVersion != "4 and 6" && rule.IPVersion != version {
			continue
		}
		var targets, inner []rules.Target // inner are addresses that hardly anybody on the internet can ask for
		for _, name := range f.Outside {
			one := o.target(rule, name, v == 1)
			reached, others, ok := o.t.ownAddresses(name, v)
			if ok && (len(others.all) > 0 || others.unread) {
				one.To, one.Hidden = others.all, others.unread
				inner = append(inner, one)
			}
			if ok {
				one.To, one.Hidden = reached.all, reached.unread
			}
			private := o.t.privateIn(one.To, v)
			if !ok && private != nil { // written out, or in an alias
				two := one
				two.To, two.Hidden = private, false
				inner, one.To = append(inner, two), rules.RangesWithout(one.To, private)
			}
			if len(one.To) > 0 || one.Hidden || !ok && private == nil {
				targets = append(targets, one)
			}
		}
		if f.NotOutside {
			targets = []rules.Target{{To: []rules.Range{rules.Everywhere(v == 1)}, Everything: true, In: o.t.fromInternet(rule), Out: []string{""}}}
		}
		var all, left []rules.Ports
		for _, name := range services {
			ports := o.service(name).Ports
			if ports == nil {
				gone = false // nobody knows here which ones it has
				continue
			}
			all = append(all, ports...)
			for _, one := range targets {
				one.Service, one.Ports = name, ports
				l := o.blocks.Leave(one, v == 1)
				if unsure = unsure || l.Open == rules.CantTell || l.Doubt; l.Open == rules.Yes {
					left = append(left, l.Ports...)
				}
			}
			for _, one := range inner { // what is left only there
				one.Service, one.Ports = name, ports
				l := o.blocks.Leave(one, v == 1)
				if l.Open == rules.CantTell {
					l.Ports = ports
				}
				unsure = unsure || l.Open != rules.No && len(rules.PortsWithout(l.Ports, left)) > 0
			}
		}
		gone = gone && left == nil && !unsure
		var lost []rules.Ports
		for _, p := range rules.PortsWithout(rules.MergedPorts(all), left) {
			if inside, ok := f.toInside(p, left); ok {
				lost = append(lost, inside)
			}
		}
		if lost != nil {
			block := rules.Block{Sure: true, Ports: lost, MostPorts: lost, In: always, Out: always}
			every := rules.Extent{Sure: []rules.Range{rules.Everywhere(v == 1)}}
			block.From[v], block.To[v] = every, every
			blocks.Add(block)
		}
	}
	return gone, unsure
}

// toInside are the ports inside that nobody reaches any more without these outside. When several lead to the same one, that
// is only so when none of them is left.
func (f *NATRule) toInside(p rules.Ports, left []rules.Ports) (inside rules.Ports, lost bool) {
	if f.InsidePorts == "" || f.InsidePorts == "any" || f.InsidePorts == f.OutsidePorts { // each port keeps its number, also those of an alias
		return p, true
	}
	first, _, one := portRange(f.InsidePorts)
	from, _, ranged := portRange(f.OutsidePorts)
	if one && ranged && strings.ContainsAny(f.OutsidePorts, ":-") {
		return rules.Ports{From: p.From + first - from, To: p.To + first - from}, true
	}
	protocol := func(p rules.Ports) int { return p.From / rules.UDP * rules.UDP }
	return rules.Ports{From: protocol(p), To: protocol(p) + 65535}, !slices.ContainsFunc(left, func(l rules.Ports) bool { return protocol(l) == protocol(p) })
}

// manyPorts reports whether an alias can hold more than one port, also through the aliases in it.
func (t *translator) manyPorts(port string) bool {
	s := t.holdPorts("TCP " + port)
	return t.aliases[port] != nil && (len(s.ranges) != 1 || s.ranges[0][0] != s.ranges[0][1] || !s.exact)
}

// stops says whether one of the earlier rules keeps out all that this one would let in.
func stops(earlier []rules.Rule, rule *rules.Rule) rules.Answer {
	answer := rules.No
	for i := range earlier {
		switch hides := rules.Hides(&earlier[i], rule); {
		case hides == rules.Yes && earlier[i].Stops:
			return rules.Yes
		case hides == rules.Yes:
			return answer // it lets the traffic in itself
		case hides == rules.CantTell && earlier[i].Stops:
			answer = rules.CantTell
		}
	}
	return answer
}

// reached is the port that somebody reaches inside. When a range is forwarded, inside_ports is only the first one.
// That goes for a range that is written out: all ports of an alias outside go to the one port inside.
// https://github.com/opnsense/core/blob/stable/26.7/src/opnsense/mvc/app/library/OPNsense/Firewall/ForwardRule.php
// OPNsense takes "any" there for the port that was asked for.
func (r *NATRule) reached() string {
	if r.InsidePorts == "" || r.InsidePorts == "any" {
		return r.OutsidePorts
	}
	if !strings.ContainsAny(r.OutsidePorts, ":-") {
		return r.InsidePorts
	}
	from, to, ok := portRange(r.OutsidePorts)
	first, _, one := portRange(r.InsidePorts)
	if !ok || !one {
		return r.InsidePorts
	}
	return fmt.Sprintf("%d-%d", first, min(first+to-from, 65535))
}

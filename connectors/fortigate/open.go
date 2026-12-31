// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"context"
	"net/netip"
	"slices"
	"strings"

	"github.com/besfort-ai/besfort/internal/checks"
	"github.com/besfort-ai/besfort/internal/rules"
)

// openWords are what the list says about a FortiGate.
var openWords = checks.OpenWords{
	Rules:     "policies",
	NotLooked: "The relay didn't look at what a virtual IP limits itself, and an earlier policy can still block some sources, such as a country.",
	Scope:     "Only interfaces with the role WAN and SD-WAN count, and the firewall itself is not in the list, so not its admin access and not its VPN.",
	Blocked:   "FGT-003 also names a policy when earlier ones block all of its traffic. Such a policy is not in the list.",
}

// opener collects what the policies let everybody on the internet reach.
type opener struct {
	ReviewInput
	outside, inside func([]string) answer
	services        openedBy
	books           [2]*addressBook
	blocks          rules.Blocks           // the earlier policies that keep traffic out
	isIn            map[[2]string]answer   // what isFor said before
	ways            [3]map[string][]string // what each said before
}

// openToInternet lists what the policies let everybody on the internet reach, whether something protects it or not.
// Only what is sure is in the list. It counts the same ports as FGT-003 and FGT-011. inside says whether traffic can go to a network
// of your own through one of the interfaces, and outside whether one leads to the internet.
func (in ReviewInput) openToInternet(ctx context.Context, all []rules.Rule, look *rules.Result, services openedBy, outside, inside func([]string) answer) (*checks.Opened, error) {
	open := &checks.Opened{}
	o := &opener{ReviewInput: in, outside: outside, inside: inside, services: services, isIn: map[[2]string]answer{}, ways: [3]map[string][]string{{}, {}, {}},
		books: [2]*addressBook{newAddressBook(in.Addresses, false, in.maxSteps), newAddressBook(in.Addresses6, true, in.maxSteps)}}
	named := map[int]bool{}  // by a finding about a risky service that is open
	hidden := map[int]bool{} // an earlier policy takes all of their traffic: it blocks it, or has let it in itself
	for _, f := range look.Findings {
		hidden[f.Place], named[f.Place] = hidden[f.Place] || f.HiddenBy > 0, named[f.Place] || f.Check == opensService
	}
	carries := map[bool]map[string]answer{true: {}, false: {}}
	for i, p := range in.Policies {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		rule := &all[i]
		if rule.Allows != yes && rule.On != no && rule.Over == "" && rule.FromInternet != no {
			o.block(ctx, p, rule)
		}
		if hidden[i] && named[i] {
			open.Blocked()
		}
		if !look.Active[i] || rule.Allows == no || hidden[i] || rule.FromInternet == no { // one that isn't judged at all stands under not checked
			continue
		}
		way, back := min(rule.FromInternet, inside(p.To)), outside(p.To) != no
		if way == no && back { // something of your own can be there, such as another office behind a second line
			way = rule.FromInternet
		}
		everywhere := toEverywhere(rule)
		var sure, some []rules.Service
		for _, name := range p.Services {
			s := rules.Service{Name: name, Shown: checks.Name(name)}
			switch is := services.carries(name, everywhere, carries[everywhere]); {
			case is == yes || slices.ContainsFunc(rule.Risky, func(r rules.Service) bool { return r.Name == name }):
				sure = append(sure, s)
			case is == cantTell:
				some = append(some, s)
			}
		}
		label := "policy " + rule.Label
		if maybe, _, _ := rule.LetsIn(slices.Concat(sure, some)); maybe == no {
			continue
		}
		reach, _, partly := rule.LetsIn(sure)
		if way != yes || reach != yes || rule.Allows != yes || rule.Limited || rule.Period != "" || rule.EndUnclear {
			open.Doubt(label)
			continue
		}
		free := func(name string) bool { return services.carries(name, false, carries[false]) == yes }
		list, doubt := []rules.Opening(nil), false
		to, second := o.each(p.To, toInside), o.each(p.To, toLine)
		if inside(p.To) != no {
			list, doubt = o.reached(ctx, p, rule, sure, free, to)
		}
		if back && !doubt && (list == nil || !o.blocks.Alike(slices.Concat(to, second))) { // what is left only behind the second line?
			behind, unsure := o.reached(ctx, p, rule, sure, free, second)
			doubt = rules.Beyond(list, behind) || list == nil && unsure
		}
		list = rules.InBoth(list)
		if len(list) == 0 && !doubt && named[i] {
			open.Blocked()
		}
		if other, _, _ := rule.LetsIn(some); partly || doubt || other != no {
			open.Doubt(label)
		}
		for _, one := range list {
			one.OpenedBy = label
			open.Add(one.Open, one.Risky)
		}
	}
	return open, nil
}

// block notes a policy that keeps traffic out for the later ones.
func (o *opener) block(ctx context.Context, p Policy, rule *rules.Rule) {
	one := rules.Block{Services: map[string]bool{},
		Sure: rule.Allows == no && rule.On == yes && rule.Unknown[rules.WhatComesFirst] == "" && !rule.Limited && !rule.Ends && !rule.EndUnclear && !rule.TimesUnread && rule.Period == "",
		In:   func(name string) answer { return o.isFor(p.From, name) }, Out: func(name string) answer { return o.isFor(p.To, name) }}
	for v, path := range rule.Paths {
		one.From[v], one.To[v] = o.books[v].extent(ctx, path.From), o.books[v].extent(ctx, path.To)
		if path.To.Makers {
			one.MostPorts = rules.EveryPort // it has ports of its own
		}
	}
	for _, name := range p.Services {
		s := o.services.partsOf(name, one.Services)
		one.Ports, one.MostPorts = append(one.Ports, s.free...), append(one.MostPorts, s.at()...)
		if s.unread {
			one.MostPorts = rules.EveryPort
		}
	}
	if rule.Services.Not || one.Ports != nil && one.MostPorts == nil {
		one.Ports, one.MostPorts, one.Services = nil, rules.EveryPort, nil
	}
	if rule.Unknown[rules.WhatComesFirst] != "" { // what is missing can be anything
		every := rules.Extent{Any: true}
		one.From, one.To, one.MostPorts = [2]rules.Extent{every, every}, [2]rules.Extent{every, every}, rules.EveryPort
		one.In, one.Out = func(string) answer { return cantTell }, func(string) answer { return cantTell }
	}
	o.blocks.Add(one)
}

// isFor reports whether a list of interfaces and zones has this one in it.
func (o *opener) isFor(list []string, name string) answer {
	result := no
	for _, n := range list {
		is, known := o.isIn[[2]string{n, name}]
		if !known {
			is = no
			members, zone := o.Zones[n]
			switch {
			case n == name || n == "any" || slices.Contains(members, name):
				is = yes
			case n == "" || slices.Contains(o.Zones[name], n) || !zone && !slices.ContainsFunc(o.Interfaces, func(i Interface) bool { return i.Name == n }):
				is = cantTell // a part of it, or a zone that nobody could read
			}
			o.isIn[[2]string{n, name}] = is
		}
		if result = max(result, is); result == yes {
			break
		}
	}
	return result
}

// The ways of each: surely to a network of your own, surely from the internet, and perhaps to a line to the internet.
const (
	toInside = iota
	fromLine
	toLine
)

// each are the single interfaces of a list that lead there, as far as somebody knows them.
func (o *opener) each(list []string, way int) (out []string) {
	key := strings.Join(list, "\x00")
	if known, ok := o.ways[way][key]; ok {
		return known
	}
	leads := func(names ...string) bool {
		if way == toInside {
			return o.inside(names) == yes
		}
		is := o.outside(names)
		return is == yes || way == toLine && is == cantTell
	}
	for _, n := range list {
		single := o.Zones[n]
		if n == "any" {
			for _, i := range o.Interfaces {
				single = append(single[:len(single):len(single)], i.Name)
			}
		}
		single = slices.DeleteFunc(slices.Clone(single), func(m string) bool { return !leads(m) })
		if len(single) == 0 && leads(n) {
			single = []string{n}
		}
		out = append(out, single...)
	}
	if out == nil {
		return []string{"any"}
	}
	o.ways[way][key] = out
	return out
}

// reached is where a policy leads with these services, without what earlier ones block. free says whether a service is open to
// every destination, and to are the ways out. doubt says that nobody can tell all of it.
func (o *opener) reached(ctx context.Context, p Policy, rule *rules.Rule, services []rules.Service, free func(string) bool, to []string) (out []rules.Opening, doubt bool) {
	behind := "everything behind " + strings.Join(checks.Few(p.To), ", ")
	if slices.Contains(p.To, "any") {
		behind = "everything behind any interface"
	}
	in := o.each(p.From, fromLine)
	var open []rules.OpenService
	for _, s := range services {
		if free(s.Name) || len(o.services.of(s.Name).risky) > 0 {
			open = append(open, o.service(s.Name))
		}
		// What it opens only for certain destinations is not in the entry then, and nobody looks whether they are these.
		doubt = doubt || !toEverywhere(rule) && len(o.services.partsOf(s.Name, map[string]bool{}).only) > 0
	}
	for v, objects := range []map[string]AddressObject{o.Addresses, o.Addresses6} { // the paths have the same order
		one := *rule
		one.Paths = rule.Paths[v : v+1]
		list := one.Paths[0].To
		if open, _, _ := one.LetsIn(services); open != yes {
			continue
		}
		holds := func(l rules.List) rules.Target {
			e := o.books[v].extent(ctx, l)
			return rules.Target{Name: l.Names[0], To: slices.Concat(e.Sure, e.Most), Hidden: e.Any || e.Few || len(e.Places) > 0, In: in, Out: to}
		}
		named := func(name string) rules.Target { return holds(rules.List{Names: []string{name}}) }
		var places []rules.Opening
		if list.Everything() || list.Not {
			all := rules.Opening{Open: checks.Open{Machine: behind}, Target: holds(list), Services: open}
			if list.Not {
				all.Machine += " but " + strings.Join(checks.Few(list.Names), ", ")
			}
			if all.Target.Everything = true; all.Target.Hidden { // what is left out is not known
				all.Target.To, all.Target.Hidden = []rules.Range{rules.Everywhere(v == 1)}, false
			}
			places = append(places, all)
			if toEverywhere(rule) && v == 0 {
				only, unread := o.onlyThere(services, in, to)
				places, doubt = append(places, only...), doubt || unread
			}
		} else {
			for _, name := range list.Names {
				if name == "none" { // FortiOS's own, and nothing is behind it
					continue
				}
				place := rules.Opening{Open: machine(name, objects), Target: named(name), Services: open, Key: strings.Join(objects[name].members, "\x00")}
				if place.About == "" { // else it leaves some out, or nobody could read it
					place.Each = objects[name].members
				}
				places = append(places, place)
			}
		}
		for _, place := range places {
			place.Six = v == 1
			doubt = o.blocks.Fill(&place, named, "policy") || doubt
			out = append(out, place)
		}
	}
	return out, doubt
}

// onlyThere are the destinations of services that are only for some, in a policy for all of them. unread says that nobody could
// read the ports of one.
func (o *opener) onlyThere(services []rules.Service, in, out []string) (all []rules.Opening, unread bool) {
	for _, s := range services {
		for _, only := range o.services.partsOf(s.Name, map[string]bool{}).only {
			ports := attackablePorts(only.ports)
			if unread = unread || len(only.ports) == 0; len(ports) == 0 {
				continue
			}
			service := rules.OpenService{Name: only.name, Ports: ports, Shown: func(left []rules.Ports) (string, bool) {
				risky := rules.RiskyAt(left)
				text := strings.Join(risky, ", ")
				if only.name != s.Name {
					text = strings.TrimPrefix(text+" in "+checks.Name(only.name), " in ")
				}
				return rules.Described(s.Name, text, rules.Without(ports, left)), len(risky) > 0
			}}
			for _, text := range only.to {
				if at := slices.IndexFunc(all, func(x rules.Opening) bool { return x.Key == text }); at >= 0 {
					all[at].Services = append(all[at].Services, service)
					continue
				}
				one := rules.Opening{Open: checks.Open{Machine: checks.Name(text), About: "the service is only for this destination"}, Key: text, Services: []rules.OpenService{service},
					Target: rules.Target{Name: text, Hidden: true, In: in, Out: out}}
				from, to, ranged := strings.Cut(text, "-")
				if !ranged {
					to = from
				}
				first, err1 := netip.ParseAddr(from)
				last, err2 := netip.ParseAddr(to)
				if r := (rules.Range{From: first, To: last}); err1 == nil && err2 == nil && first.Is4() && last.Is4() && !last.Less(first) {
					one.Machine, one.Address, one.Target.To, one.Target.Hidden = "", addressText(r), []rules.Range{r}, false
				}
				all = append(all, one)
			}
		}
	}
	return all, unread
}

// service is a service of a policy, without what is only for certain destinations.
func (o *opener) service(name string) rules.OpenService {
	p := o.services.partsOf(name, map[string]bool{})
	ports := attackablePorts(slices.Concat(p.free, p.rest))
	return rules.OpenService{Name: name, Ports: ports, Shown: func(left []rules.Ports) (string, bool) {
		var risky []string
		for _, r := range o.services.of(name).risky {
			if r == name || portsOf(r)&at(left) != 0 {
				risky = append(risky, r)
			}
		}
		text := strings.Join(risky, ", ")
		if text == name {
			text = ""
		}
		return rules.Described(name, text, rules.Without(ports, left)), len(risky) > 0
	}}
}

// attackablePorts leaves out port 0, which is none, and the two ports of IPsec, because nobody attacks a server through them.
func attackablePorts(all []rules.Ports) []rules.Ports {
	const udp = rules.UDP
	return rules.PortsWithout(rules.MergedPorts(all), []rules.Ports{{}, {From: udp, To: udp}, {From: udp + 500, To: udp + 500}, {From: udp + 4500, To: udp + 4500}})
}

// at are the entries of rules.RiskyPorts with one of these ports.
func at(ports []rules.Ports) (out openPorts) {
	for i, r := range rules.RiskyPorts {
		if n := r.Line(); slices.ContainsFunc(ports, func(p rules.Ports) bool { return p.From <= n && n <= p.To }) {
			out |= 1 << i
		}
	}
	return out
}

// machine says what is known about the name of a destination.
func machine(name string, objects map[string]AddressObject) checks.Open {
	out := checks.Open{Machine: checks.Name(name)}
	o, there := objects[name]
	_, nameless := objects[""] // it can be any of those that are missing
	switch {
	case objects == nil || !there && nameless || o.unclear:
		out.About = "the relay could not read what this name stands for"
	case !there:
		out.About = "the name of a virtual IP, not the address inside. The virtual IP itself can be off or let in only some sources and ports. The relay didn't look at that here: list_nat_rules has it"
	case o.members != nil:
		out.Members = checks.Few(o.members)
		if o.excludes {
			out.About = "a group that leaves some of its members out again"
		}
	case len(o.ranges) == 1:
		out.Address = addressText(o.ranges[0])
	}
	return out
}

func addressText(r rules.Range) string {
	if r.From == r.To {
		return r.From.String()
	}
	return r.From.String() + " to " + r.To.String()
}

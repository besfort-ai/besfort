// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/besfort-ai/besfort/internal/checks"
	"github.com/besfort-ai/besfort/internal/rules"
)

// translator brings the rules into the common form.
//
// In that form lists are compared by their names. So the names of a list are not only its own ones,
// but also those from other rules that hold a part of the same addresses or ports: a list with
// 10.0.0.0/8 has the name 10.1.2.3, too, when another rule has it. A list that is meant for more
// than somebody can know, such as "all interfaces", gets one more name that no other list has.
type translator struct {
	networks []Network
	tapped   []*vpnKind          // those with a connection in a bridge, also in one that nobody assigned
	byName   map[string]*Network // by its name, for the interfaces of a rule
	byID     map[string]*Network // by the short name that stands in addresses
	aliases  map[string]*Alias

	places   []string           // names that no interface has: groups, and "all but" one of them
	sets     map[string]held    // what an address or an alias in a rule holds
	single   [2][]namedRange    // those with one range, in order, for IPv4 and IPv6
	several  []string           // those with more
	ports    map[string]portSet // the same for ports, by "TCP 443"
	portSets []portSet
	inPort   map[string][]string
	lists    map[string]rules.List
	cut      bool // a list would have had more than maxNames, so some hidden rules can be missing
}

// held is what a name holds. exact says that this is all of it, and not only what is known.
type held struct {
	ranges  [2][]rules.Range // for IPv4 and IPv6
	exact   bool
	unclear bool // it may hold everything, or nearly
	less    bool // something is left out again, so the ranges are too much
}

type namedRange struct {
	rules.Range
	name string
}

type portSet struct {
	name     string
	protocol string
	ranges   [][2]int
	exact    bool
}

const (
	maxNames  = 2000 // of a list. With more, it keeps its own names, and hidden rules can be missed
	elsewhere = "any other interface"
)

func newTranslator(networks []Network, aliases []Alias) *translator {
	var tapped []*vpnKind
	for i := range vpnKinds {
		if slices.ContainsFunc(networks, func(n Network) bool { return vpnKinds[i].isIn(&n) }) {
			tapped = append(tapped, &vpnKinds[i])
		}
	}
	networks = slices.DeleteFunc(slices.Clone(networks), func(n Network) bool { return n.NotAssigned })
	t := &translator{networks: networks, tapped: tapped, byName: map[string]*Network{}, byID: map[string]*Network{}, aliases: map[string]*Alias{}, sets: map[string]held{}, ports: map[string]portSet{}, inPort: map[string][]string{}, lists: map[string]rules.List{}}
	for i := range networks {
		n := &networks[i]
		t.byName[strings.ToLower(n.Name)], t.byID[strings.ToLower(n.ID)] = n, n
	}
	for i := range aliases {
		t.aliases[aliases[i].Name] = &aliases[i]
	}
	return t
}

// translate returns the rules in the order in which they decide, and where each of them stands in all.
func translate(all []Rule, networks []Network, aliases []Alias) (common []rules.Rule, from []int, t *translator) {
	t = newTranslator(networks, aliases)
	for i := range all {
		t.learn(&all[i])
	}
	for v := range t.single {
		slices.SortFunc(t.single[v], func(a, b namedRange) int { return a.From.Compare(b.From) })
	}
	for _, i := range inOrder(all) {
		if takesPart(&all[i]) {
			common, from = append(common, t.rule(&all[i])), append(from, i)
		}
	}
	return common, from, t
}

// inOrder are the places of the rules in the order in which they decide: the first one with quick that fits does, and when
// there is none, the last one without.
func inOrder(all []Rule) (places []int) {
	for i := range all {
		if all[i].Quick {
			places = append(places, i)
		}
	}
	for i := len(all) - 1; i >= 0; i-- {
		if !all[i].Quick {
			places = append(places, i)
		}
	}
	return places
}

// takesPart reports whether the checks can judge the rule. One that is off is only named.
func takesPart(r *Rule) bool { return !r.Enabled || !r.NotApplied && knownAction(r) }

// onlyMatches is the action of a rule that neither lets traffic through nor blocks it, since OPNsense 27.1. With quick, the firewall
// still looks at no rule below it.
// https://github.com/opnsense/src/blob/stable/26.7/sys/netpfil/pf/pf.c (pf_match_rule, 27 December 2026)
const onlyMatches = "match"

// knownAction says whether the rule lets through or blocks.
func knownAction(r *Rule) bool { return slices.Contains([]string{"pass", "block", "reject"}, r.Action) }

// learn notes what the names of a rule hold.
func (t *translator) learn(r *Rule) {
	for _, name := range r.Interfaces {
		if t.network(name) == nil {
			t.places = append(t.places, name)
			if r.AllBut {
				t.places = append(t.places, allBut(r))
			}
		}
	}
	for _, name := range slices.Concat(r.Sources, r.Destinations) {
		if _, known := t.sets[name]; known || name == "any" {
			continue
		}
		s := t.hold(name)
		t.sets[name] = s
		if !s.exact {
			continue
		}
		if len(s.ranges[0])+len(s.ranges[1]) > 1 {
			t.several = append(t.several, name)
			continue
		}
		for v, ranges := range s.ranges {
			for _, one := range ranges {
				t.single[v] = append(t.single[v], namedRange{one, name})
			}
		}
	}
	for _, p := range t.services(r) {
		if _, known := t.ports[p]; !known {
			t.ports[p] = t.holdPorts(p)
			t.portSets = append(t.portSets, t.ports[p])
		}
	}
}

func (t *translator) rule(r *Rule) rules.Rule {
	out := rules.Rule{Label: ruleLabel(r), Given: r.Automatic, Action: r.Action, Period: r.Schedule, Skipped: r.Gateway != "", Stops: r.Action != "pass", Midway: r.midway, Marks: r.marks && !r.Quick}
	out.Limited = r.SourcePort != "" && !strings.EqualFold(r.SourcePort, "any") || len(r.OtherLimits) > 0
	// Out is the direction here, because a rule doesn't say through which interface its traffic leaves.
	out.Out = rules.List{Names: []string{"direction " + r.Direction}, All: r.Direction == "any", Shown: "any"}
	out.On, out.Allows, out.Logs = answer(r.Enabled), answer(r.Action == "pass"), answer(r.Log)
	out.ToInternet = rules.No  // a rule doesn't say where the traffic leaves the firewall, and no check here asks
	out.FromInside = rules.Yes // this only matters for traffic to the internet
	out.NoLog = "What it lets in leaves no entry in the firewall log, so it cannot be investigated later."
	if !r.Quick {
		out.Late = " A rule without quick decides only when no rule with quick fits, and of several without quick the last one does."
	}
	out.In, out.FromInternet = t.interfaces(r)
	for v, version := range []string{"4", "6"} {
		p := rules.Path{}
		if r.IPVersion != "4 and 6" && r.IPVersion != version {
			out.Paths = append(out.Paths, p)
			continue
		}
		p.From, p.To = t.side(r.Sources, r.NotSources, v), t.side(r.Destinations, r.NotDestinations, v)
		out.Paths = append(out.Paths, p)
	}
	t.openPorts(r, &out)
	var wide []string
	for _, name := range slices.Concat(r.Sources, r.Destinations) {
		if s := t.sets[name]; rules.EveryAddress(s.ranges[0]) || rules.EveryAddress(s.ranges[1]) {
			wide = append(wide, checks.Name(name))
		}
	}
	if slices.Sort(wide); len(wide) > 0 {
		out.More = " Every address is in: " + strings.Join(slices.Compact(wide), ", ") + "."
	}
	if r.Schedule != "" {
		out.More += " It applies only at the times of " + checks.Name(r.Schedule) + "."
	}
	return out
}

func answer(yes bool) rules.Answer {
	if yes {
		return rules.Yes
	}
	return rules.No
}

// interfaces says where the rule is for, and whether traffic from the internet comes in there. A
// rule only for traffic that leaves the firewall lets nobody in. Nobody knows here which interfaces
// are in a group, so a list with one is unclear.
func (t *translator) interfaces(r *Rule) (list rules.List, internet rules.Answer) {
	leads := func(n *Network) {
		switch {
		case r.Direction == "out":
		case n.DefaultWay:
			internet = rules.Yes
		case len(n.Gateways) > 0 || n.outside:
			internet = max(internet, rules.CantTell)
		}
	}
	internet = rules.No
	all := len(r.Interfaces) == 0
	if !all && !r.AllBut {
		for _, name := range r.Interfaces {
			n := t.network(name)
			if n == nil { // a group
				list.Names, list.Unclear = append(list.Names, name), true
				if r.Direction != "out" {
					internet = max(internet, rules.CantTell)
				}
				continue
			}
			list.Names = append(list.Names, n.ID)
			leads(n)
		}
		list.Shown = strings.Join(checks.Names(r.Interfaces), ", ")
		return list, internet
	}
	for i := range t.networks {
		n := &t.networks[i]
		if slices.ContainsFunc(r.Interfaces, func(name string) bool { return t.network(name) == n }) {
			continue
		}
		list.Names = append(list.Names, n.ID)
		leads(n)
	}
	list.Names = append(list.Names, elsewhere)
	if all {
		list.Names = append(list.Names, slices.Compact(slices.Sorted(slices.Values(t.places)))...)
		list.Shown = "all interfaces"
		return list, internet
	}
	if slices.ContainsFunc(r.Interfaces, func(name string) bool { return t.network(name) == nil }) {
		list.Names, list.Unclear, internet = []string{allBut(r)}, true, min(internet, rules.CantTell)
	}
	list.Shown = "all interfaces but " + strings.Join(checks.Names(r.Interfaces), ", ")
	return list, internet
}

// network is the interface with this name. The old form can have its short name.
func (t *translator) network(name string) *Network {
	if n := t.byName[strings.ToLower(name)]; n != nil {
		return n
	}
	return t.byID[strings.ToLower(name)]
}

func allBut(r *Rule) string { return "all but " + strings.Join(r.Interfaces, ",") }

// side is the sources or the destinations for one IP version.
func (t *translator) side(names []string, not bool, v int) rules.List {
	key := fmt.Sprint(v, not, "\x00", strings.Join(names, "\x00"))
	if l, known := t.lists[key]; known {
		return l
	}
	list := rules.List{Not: not, All: slices.Contains(names, "any"), Shown: strings.Join(checks.Names(names), ", ")}
	var ranges []rules.Range
	for _, name := range names {
		s := t.sets[name]
		if s.exact && len(s.ranges[v]) == 0 {
			continue // only for the other version
		}
		list.Names = append(list.Names, name)
		list.Unclear = list.Unclear || s.unclear
		ranges = append(ranges, s.ranges[v]...)
	}
	if len(ranges) > 0 {
		list.All = list.All || rules.EveryAddress(ranges)
		list.Unclear = list.Unclear || !list.All && rules.Size(ranges, v == 1) >= rules.Many(v == 1)
	}
	switch {
	case not && len(list.Names) == 0: // nothing of this version is left out
		list = rules.List{Names: []string{"any"}, All: true, Shown: "all but " + list.Shown}
	case list.All:
	case not && len(list.Names) > 1:
		// OPNsense could mean "not one of them" or "not the first, or not the second".
		list.Names = []string{"all but " + key}
	default:
		list.Names = t.withParts(list.Names, rules.Merged(ranges), v)
	}
	t.lists[key] = list
	return list
}

// withParts adds the names from other rules that lie in these ranges.
func (t *translator) withParts(names []string, ranges []rules.Range, v int) []string {
	own := len(names)
	inside := func(one rules.Range) bool {
		i, found := slices.BinarySearchFunc(ranges, one.From, func(r rules.Range, a netip.Addr) int { return r.From.Compare(a) })
		if !found {
			i--
		}
		return i >= 0 && !ranges[i].To.Less(one.To)
	}
	add := func(name string) bool {
		if !slices.Contains(names[:own], name) {
			names = append(names, name)
		}
		t.cut = t.cut || len(names) > maxNames
		return len(names) <= maxNames
	}
	for _, r := range ranges {
		i, _ := slices.BinarySearchFunc(t.single[v], r.From, func(n namedRange, a netip.Addr) int { return n.From.Compare(a) })
		for ; i < len(t.single[v]) && !r.To.Less(t.single[v][i].From); i++ {
			if n := t.single[v][i]; !r.To.Less(n.To) && !add(n.name) {
				return names[:own]
			}
		}
	}
	for _, name := range t.several {
		if len(t.sets[name].ranges[v]) > 0 && !slices.ContainsFunc(t.sets[name].ranges[v], func(one rules.Range) bool { return !inside(one) }) && !add(name) {
			return names[:own]
		}
	}
	return names
}

// hold works out which addresses a name in a rule stands for. As in OPNsense, an alias comes before an
// interface, and an interface counts only in small letters.
func (t *translator) hold(name string) held {
	if s, ok := literal(name); ok {
		return s
	}
	if a := t.aliases[name]; a != nil && a.Type != "port" {
		return t.holdAlias(name)
	}
	if n := t.byID[name]; n != nil { // the network of an interface. It can have more than one address
		s := held{}
		for v, a := range []string{n.Address, n.Address6} {
			if p, err := netip.ParsePrefix(a); err == nil {
				s.ranges[v] = []rules.Range{rules.PrefixRange(p)}
			}
		}
		return s
	}
	if name == "(self)" || t.byID[strings.TrimSuffix(name, "ip")] != nil {
		return held{} // the firewall itself
	}
	return t.holdAlias(name)
}

func (t *translator) holdAlias(name string) held {
	s := held{exact: true}
	t.collect(name, &s, map[string]bool{})
	if s.less {
		return held{unclear: true}
	}
	return s
}

// collect adds what an alias holds, with the aliases in it.
func (t *translator) collect(name string, s *held, seen map[string]bool) {
	if seen[name] {
		return
	}
	seen[name] = true
	a := t.aliases[name]
	if a == nil || !a.Enabled {
		s.exact, s.unclear = false, s.unclear || a == nil
		return
	}
	if a.silent {
		s.exact, s.unclear = false, true
		return
	}
	switch a.Type {
	case "host", "network", "networkgroup":
	case "mac", "dynipv6host", "authgroup", "internal", "port": // never everybody
		s.exact = false
		return
	default: // a list from elsewhere, or a kind that is newer than the relay
		s.exact, s.unclear = false, true
		return
	}
	for _, entry := range a.all {
		one, ok := literal(entry)
		switch {
		case ok:
			s.ranges[0], s.ranges[1] = append(s.ranges[0], one.ranges[0]...), append(s.ranges[1], one.ranges[1]...)
		case strings.HasPrefix(entry, "!"): // it leaves something out again
			s.less = true
		case t.aliases[entry] != nil:
			t.collect(entry, s, seen)
		default: // the name of a computer, or a network with a wildcard as its mask, which can hold everything
			s.exact, s.unclear = false, s.unclear || strings.Contains(entry, "/")
		}
	}
}

// literal reads an address, a network or a range.
func literal(text string) (s held, ok bool) {
	var r rules.Range
	if low, high, ranged := strings.Cut(text, "-"); ranged {
		from, err1 := netip.ParseAddr(low)
		to, err2 := netip.ParseAddr(high)
		if err1 != nil || err2 != nil || from.BitLen() != to.BitLen() || to.Less(from) {
			return s, false
		}
		r = rules.Range{From: from, To: to}
	} else if a, err := netip.ParseAddr(text); err == nil {
		r = rules.Range{From: a, To: a}
	} else if p, err := netip.ParsePrefix(text); err == nil {
		r = rules.PrefixRange(p)
	} else {
		return s, false
	}
	v := 0
	if r.From.Is6() {
		v = 1
	}
	s.ranges[v], s.exact = []rules.Range{r}, true
	return s, true
}

// services are the names for the ports of a rule, one for each protocol, such as "TCP 443".
func (t *translator) services(r *Rule) (names []string) {
	protocol := strings.ToUpper(r.Protocol)
	if protocol == "ANY" {
		return nil
	}
	protocols := []string{protocol}
	if protocol == "TCP/UDP" {
		protocols = []string{"TCP", "UDP"}
	}
	for _, p := range protocols {
		if r.DestinationPort == "" || strings.EqualFold(r.DestinationPort, "any") {
			names = append(names, p)
			continue
		}
		for port := range strings.SplitSeq(r.DestinationPort, ",") {
			names = append(names, p+" "+strings.TrimSpace(port))
		}
	}
	return names
}

// openPorts sets the services of the rule, and which of them should not be open to the internet.
func (t *translator) openPorts(r *Rule, out *rules.Rule) {
	own := t.services(r)
	if own == nil {
		out.Services = rules.List{Names: []string{"any"}, All: true, Shown: "every port"}
		out.Risky = []rules.Service{{Name: "any", Shown: "every port"}}
		return
	}
	out.Services = rules.List{Names: slices.Clone(own), Shown: strings.Join(checks.Names(own), ", ")}
	out.EveryPort = slices.Contains(own, "TCP") && slices.Contains(own, "UDP")
	for _, name := range own {
		p := t.ports[name]
		var risky []string
		for _, part := range p.ranges {
			for _, n := range rules.RiskyIn(p.protocol, part[0], part[1]) {
				if !slices.Contains(risky, n) {
					risky = append(risky, n)
				}
			}
		}
		if len(risky) > 0 {
			out.Risky = append(out.Risky, rules.Service{Name: name, Shown: checks.Name(name) + " (" + strings.Join(risky, ", ") + ")"})
		}
		if !p.exact {
			out.Unresolved = append(out.Unresolved, rules.Service{Name: name, Shown: checks.Name(name)})
		}
		out.Services.Names = append(out.Services.Names, t.portsIn(name)...)
	}
}

// portsIn has the names from other rules whose ports all lie in this one.
func (t *translator) portsIn(name string) []string {
	if in, known := t.inPort[name]; known {
		return in
	}
	in, p := []string{}, t.ports[name]
	for _, q := range t.portSets {
		if q.name != name && q.protocol == p.protocol && q.exact && len(q.ranges) > 0 && p.holds(q) {
			in = append(in, q.name)
		}
	}
	t.inPort[name] = in
	return in
}

// holds reports whether each range of q lies in one of p.
func (p portSet) holds(q portSet) bool {
	return !slices.ContainsFunc(q.ranges, func(part [2]int) bool {
		return !slices.ContainsFunc(p.ranges, func(r [2]int) bool { return r[0] <= part[0] && part[1] <= r[1] })
	})
}

// holdPorts works out which ports a name such as "TCP Web_ports" stands for.
func (t *translator) holdPorts(name string) portSet {
	protocol, port, some := strings.Cut(name, " ")
	s := portSet{name: name, protocol: protocol, exact: true}
	if !some {
		s.ranges = [][2]int{{0, 65535}}
		return s
	}
	t.collectPorts(port, &s, map[string]bool{})
	return s
}

func (t *translator) collectPorts(port string, s *portSet, seen map[string]bool) {
	a := t.aliases[port]
	from, to, ok := portRange(port)
	switch {
	case a == nil && ok:
		s.ranges = append(s.ranges, [2]int{from, to})
	case seen[port]:
	case a == nil || !a.Enabled || a.silent:
		s.exact = false
	default:
		seen[port] = true
		for _, entry := range a.all {
			t.collectPorts(entry, s, seen)
		}
	}
}

// wellKnown are the ports that OPNsense also takes by their name, from its own list.
var wellKnown = map[string]int{
	"afs3-fileserver": 7000, "aol": 5190, "auth": 113, "avt-profile-1": 5004, "cvsup": 5999, "domain": 53, "domain-s": 853, "ftp": 21,
	"hbci": 3000, "http": 80, "https": 443, "igmpv3lite": 465, "imap": 143, "imaps": 993, "ipsec-msft": 10000, "ipsec-nat-t": 4500,
	"isakmp": 500, "l2f": 1701, "ldap": 389, "ldaps": 636, "microsoft-ds": 445, "ms-streaming": 1755, "ms-wbt-server": 3389, "msnp": 1863,
	"nat-stun-port": 3478, "netbios-dgm": 138, "netbios-ns": 137, "netbios-ssn": 139, "nntp": 119, "ntp": 123, "openvpn": 1194, "pop3": 110,
	"pop3s": 995, "pptp": 1723, "radius": 1812, "radius-acct": 1813, "rfb": 5900, "sip": 5060, "sip-tls": 5061, "smtp": 25,
	"snmp": 161, "snmptrap": 162, "ssh": 22, "submission": 587, "submissions": 465, "telnet": 23, "teredo": 3544, "tftp": 69,
	"urd": 465, "wins": 1512,
}

// portRange reads "443", "8000-8010", "8000:8010" and "8000-any".
func portRange(s string) (from, to int, ok bool) {
	if n, known := wellKnown[s]; known {
		return n, n, true
	}
	low, high, ranged := strings.Cut(strings.Replace(s, ":", "-", 1), "-")
	if ranged && low == "any" {
		low = "1"
	}
	if ranged && high == "any" {
		high = "65535"
	}
	from, err := strconv.Atoi(low)
	if err != nil || !ranged {
		return from, from, err == nil
	}
	to, err = strconv.Atoi(high)
	return from, to, err == nil && from <= to
}

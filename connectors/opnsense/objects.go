// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"unicode"

	"github.com/besfort-ai/besfort/internal/checks"
)

// WithoutObjects is the same page without them, for when it gets too large.
func (r *Report) WithoutObjects() any {
	page := *r
	page.Findings = checks.WithoutObjects(r.Findings)
	return &page
}

// looker says what the checks looked at in a rule, so that somebody can accept a finding until that changes. A rule is
// known by the id that OPNsense gives it, because its place changes with every rule before it. For a rule in the old form,
// OPNsense makes the id from its settings, so there it changes with each of them.
// https://github.com/opnsense/core/blob/stable/26.7/src/opnsense/mvc/app/library/OPNsense/Firewall/Util.php
type looker struct {
	*translator
	unread bool // the aliases could not be read
	means  map[string]meaning
}

// meaning is what a name in a rule stands for, as a hash. It is not ok when a change could stay unseen.
type meaning struct {
	sum string
	ok  bool
}

func newLooker(networks []Network, aliases []Alias, unread bool) *looker {
	return &looker{newTranslator(networks, aliases), unread, map[string]meaning{}}
}

// about says what a finding about a rule is about. earlier is the rule that hides it, or nil.
func (l *looker) about(f *checks.Finding, r, earlier *Rule) {
	name := acceptedAs("rule", r.ID, r.Description)
	switch f.ID {
	case checkOff.ID:
		f.About(name, r.ID, r.Action)
		return
	case checkGone.ID:
		f.About(name, r.ID, r.Action, sorted(r.Interfaces))
		return
	}
	traffic, ok := l.traffic(r)
	values := []any{traffic}
	if earlier != nil { // whether one of the two is there for nothing depends on what else they do
		other, known := l.traffic(earlier)
		values, ok = append(values, r.Log, earlier.ID, other, earlier.Log), ok && known && earlier.ID != ""
	}
	f.About(name, r.ID, values...).Unclear(!ok)
}

// acceptedAs is the name under which somebody accepts a rule. It has the start of the id and not the place: with the place, the
// next rule there would get the same name, and Besfort keeps one accepted finding for a name.
func acceptedAs(what, id, description string) string {
	name := what + " " + string([]rune(id)[:min(8, len([]rune(id)))])
	if description != "" {
		name += " " + checks.Bracketed(description)
	}
	return name
}

// aboutForward is the same for a port forward. rule is the one that lets its traffic in.
func (l *looker) aboutForward(f *checks.Finding, n *NATRule, rule *Rule) {
	traffic, ok := l.traffic(rule)
	outside, known := l.all(n.Outside, l.address)
	ports, clear := l.ports(n.OutsidePorts)
	inside, sure := l.ports(n.InsidePorts)
	f.About(acceptedAs("port forward", n.ID, n.Description), n.ID, traffic, n.Kind, n.LetsIn, outside, n.NotOutside, ports, inside, n.tag).Unclear(!ok || !known || !clear || !sure || n.Automatic)
}

// traffic is all in a rule that says which traffic it is for and what happens to it, with what the names in it stand for.
func (l *looker) traffic(r *Rule) (says []any, ok bool) {
	interfaces, ok1 := l.all(r.Interfaces, l.port)
	sources, ok2 := l.all(r.Sources, l.address)
	destinations, ok3 := l.all(r.Destinations, l.address)
	from, ok4 := l.ports(r.SourcePort)
	to, ok5 := l.ports(r.DestinationPort)
	received, ok6 := l.all(r.receivedOn, l.port)
	var ways []string // to the internet, for a rule that doesn't name each of its interfaces
	if len(r.Interfaces) == 0 || r.AllBut {
		for i := range l.networks {
			if n := &l.networks[i]; n.mayLeadOut() && !n.NotAssigned {
				ways = append(ways, n.ID)
			}
		}
	}
	return []any{
		r.Action, r.Quick, interfaces, r.AllBut, sorted(ways), received, r.Direction, r.IPVersion, strings.ToLower(r.Protocol), sources, r.NotSources, from, destinations, r.NotDestinations, to,
		r.Gateway, r.DivertTo, sorted(r.OtherLimits), r.midway, r.rest,
	}, ok1 && ok2 && ok3 && ok4 && ok5 && ok6 && r.Schedule == "" // the relay doesn't read the times of a schedule
}

// once remembers what a name stands for, because many rules can have the same long list. A name that is asked for while it
// is worked out holds itself, and then nobody knows what it is.
func (l *looker) once(key string, of func() (says any, ok bool)) meaning {
	if m, there := l.means[key]; there {
		return m
	}
	l.means[key] = meaning{}
	says, ok := of()
	raw, err := json.Marshal(says)
	if err != nil || !ok {
		return meaning{}
	}
	sum := sha256.Sum256(raw)
	l.means[key] = meaning{hex.EncodeToString(sum[:]), true}
	return l.means[key]
}

// all is what the names stand for, whatever their order.
func (l *looker) all(names []string, of func(string) meaning) (sums []string, ok bool) {
	ok = true
	for _, n := range names {
		m := of(n)
		sums, ok = append(sums, m.sum), ok && m.ok
	}
	return sorted(sums), ok
}

// port is an interface. OPNsense doesn't say here which ones are in a group.
func (l *looker) port(name string) meaning {
	return l.once("interface "+name, func() (any, bool) {
		n := l.network(name)
		if n == nil {
			return nil, false
		}
		// A new interface can get the id of one that is gone, and a quiet one can become a second way to the internet.
		return []any{n.ID, n.Name, n.mayLeadOut(), n.fixed()}, true
	})
}

// address is where traffic comes from or goes to. The names are looked up as in hold.
func (l *looker) address(name string) meaning {
	return l.once("address "+name, func() (any, bool) {
		if _, ok := literal(name); ok || name == "any" || name == "(self)" {
			return name, true
		}
		if l.unread {
			return nil, false
		}
		if a := l.aliases[name]; a != nil && a.Type != "port" {
			return l.alias(a)
		}
		if n := l.byID[name]; n != nil {
			return []any{n.ID, n.Name, n.fixed()}, true
		}
		if n := l.byID[strings.TrimSuffix(name, "ip")]; n != nil {
			return []any{name, n.Name}, true
		}
		return nil, false
	})
}

// mayLeadOut reports whether the internet can be behind it, now or when another line is down.
func (n *Network) mayLeadOut() bool {
	return n.DefaultWay || len(n.Gateways) > 0 || n.outside || n.addressless()
}

// addressless reports whether OPNsense gives the interface no address of its own. For a VPN, the address, the gateway and
// the route are there only while it runs. So they don't count, or an accepted finding would open again when it is down.
func (n *Network) addressless() bool { return none(n.links[0]) && none(n.links[1]) }

// fixed are the addresses that somebody gave to an interface. One from a provider can change every day, so there only the
// way in which it gets it counts.
func (n *Network) fixed() (all []string) {
	if n.addressless() {
		return nil
	}
	for v, link := range n.links {
		if !none(link) && link != "static" {
			all = append(all, string(link))
			continue
		}
		for _, one := range slices.Concat([]string{n.Address, n.Address6}, n.Others) {
			if p, err := netip.ParsePrefix(one); err == nil && p.Addr().Is6() == (v == 1) {
				all = append(all, p.String())
			}
		}
	}
	return sorted(all)
}

// ports are the ports of a rule, separated by commas.
func (l *looker) ports(ports string) (sums []string, ok bool) {
	if strings.EqualFold(ports, "any") {
		ports = ""
	}
	return l.all(split(text(ports)), func(name string) meaning {
		return l.once("port "+name, func() (any, bool) {
			if a := l.aliases[name]; a != nil {
				return l.alias(a)
			}
			_, _, ok := portRange(name) // it also knows names, and an alias can have the same one
			return name, ok && (!l.unread || !strings.ContainsFunc(name, unicode.IsLetter))
		})
	})
}

// alias is what is in an alias. It isn't known for one that is filled from elsewhere, and for the name of a computer: there
// the content can change without anybody saving something.
func (l *looker) alias(a *Alias) (says any, ok bool) {
	var plain, inner []string
	ok = !a.silent
	for _, entry := range a.all {
		name, _ := strings.CutPrefix(entry, "!")
		if other := l.aliases[name]; other != nil {
			m := l.once("alias "+name, func() (any, bool) { return l.alias(other) })
			inner, ok = append(inner, entry[:len(entry)-len(name)]+m.sum), ok && m.ok
			continue
		}
		known := false
		switch a.Type {
		case "host", "network", "networkgroup":
			_, known = literal(name)
			known = known || isNetwork(name)
		case "port":
			_, _, known = portRange(name)
		case "mac":
			known = true
		}
		plain, ok = append(plain, entry), ok && known
	}
	return []any{a.Type, a.Enabled, sorted(plain), sorted(inner)}, ok && slices.Contains([]string{"host", "network", "networkgroup", "port", "mac"}, a.Type)
}

// sorted is the same list for the same names in another order.
func sorted(names []string) []string { return slices.Sorted(slices.Values(names)) }

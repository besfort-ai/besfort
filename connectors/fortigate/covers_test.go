// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"context"
	"errors"
	"math/rand/v2"
	"slices"
	"strconv"
	"testing"

	"github.com/besfort-ai/besfort/internal/rules"
)

// A packet in a small world, where no two names mean the same addresses or ports.
type packet struct {
	six              bool
	from, to         string // LAN, DMZ, Tor, Mail or some other address
	port             string // HTTPS, DNS, SMTP or some other service
	user, tag        string
	fromPort, toPort string // the interfaces
}

// form is the policy in the common form of a rule.
func form(p Policy) *rules.Rule { r := p.lists(); return &r }

// lets says whether a policy is for the packet, the way FortiOS decides it.
func lets(p Policy, x packet) bool {
	has := func(names []string, word, name string, negated bool) bool {
		return (slices.Contains(names, word) || slices.Contains(names, name)) != negated
	}
	in := func(addresses, services []string, field, internet, name, port string) bool {
		if len(services) > 0 { // an internet service is an address together with some ports
			return (slices.Contains(services, name) && port != "DNS" && port != "other") != p.negates(internet)
		}
		return len(addresses) > 0 && has(addresses, "all", name, p.negates(field))
	}
	if !has(p.From, "any", x.fromPort, false) || !has(p.To, "any", x.toPort, false) ||
		len(p.Users) > 0 && !slices.Contains(p.Users, x.user) || len(p.OtherLimits) > 0 && p.OtherLimits[0] != "ztna-ems-tag: "+x.tag {
		return false
	}
	services, to := p.InternetServices, in(p.Destinations, p.InternetServices, "dstaddr", "internet-service", x.to, x.port)
	from := in(p.Sources, p.SourceServices, "srcaddr", "internet-service-src", x.from, "")
	if x.six {
		services, to = p.to6, in(p.Destinations6, p.to6, "dstaddr6", "internet-service6", x.to, x.port)
		from = in(p.Sources6, p.from6, "srcaddr6", "internet-service6-src", x.from, "")
	}
	return from && to && (len(services) > 0 || has(p.Services, "ALL", x.port, p.negates("service")))
}

// "Hidden" is only said when it is so for every packet. And a policy that is hidden in this world
// is never passed over in silence: the answer is yes, or can't tell.
func TestHidesAgainstEveryPacket(t *testing.T) {
	t.Parallel()
	r := rand.New(rand.NewPCG(1, 2)) // the same pairs every time
	pick := func(all ...string) []string {
		return slices.DeleteFunc(all, func(string) bool { return r.IntN(3) > 0 })
	}
	addresses := func() []string {
		if r.IntN(2) == 0 {
			return []string{"all"}
		}
		return pick("LAN", "DMZ")
	}
	policy := func() Policy {
		p := Policy{Enabled: true, From: []string{"any"}, To: []string{"any"}, Sources: addresses(), Destinations: addresses(), Sources6: addresses(), Destinations6: addresses(), Services: []string{"ALL"}}
		if r.IntN(3) == 0 {
			p.Services = [][]string{{"HTTPS"}, {"DNS"}, {"HTTPS", "SMTP"}}[r.IntN(3)]
		}
		if r.IntN(4) == 0 {
			p.From = []string{"port1"}
		}
		for _, list := range []*[]string{&p.SourceServices, &p.InternetServices, &p.from6, &p.to6} {
			if r.IntN(5) == 0 {
				*list = pick("Tor", "Mail")
			}
		}
		p.negatedLists = []string{}
		for _, f := range []string{"srcaddr", "dstaddr", "srcaddr6", "dstaddr6", "service", "internet-service", "internet-service-src", "internet-service6", "internet-service6-src"} {
			if r.IntN(8) == 0 {
				p.Negated, p.negatedLists = true, append(p.negatedLists, f)
			}
		}
		if r.IntN(8) == 0 {
			p.Users = []string{"IT"}
		}
		if r.IntN(8) == 0 {
			p.OtherLimits = []string{"ztna-ems-tag: managed"}
		}
		return p
	}
	var world []packet
	for _, six := range []bool{false, true} {
		for _, from := range []string{"LAN", "DMZ", "Tor", "Mail", "other"} {
			for _, to := range []string{"LAN", "DMZ", "Tor", "Mail", "other"} {
				for _, port := range []string{"HTTPS", "DNS", "SMTP", "other"} {
					for i := range 8 {
						world = append(world, packet{six, from, to, port, []string{"", "IT"}[i&1], []string{"", "managed"}[i>>1&1], []string{"port1", "port2"}[i>>2], "port3"})
					}
				}
			}
		}
	}
	// "Open to everybody" is judged the same way: what lets strangers in is never passed over.
	for range 20000 {
		p := policy()
		p.Users, p.OtherLimits = nil, nil
		strangers, all := false, false
		for _, six := range []bool{false, true} {
			strangers = strangers || lets(p, packet{six: six, from: "other", to: "other", port: "other", fromPort: "port1"})
			family := true
			for _, x := range world {
				family = family && (x.six != six || x.fromPort != "port1" || lets(p, x))
			}
			all = all || family
		}
		got, some := form(p).Open()
		if got == no && strangers || got == yes && !all || got != no && !strangers {
			t.Fatalf("open to strangers is %t, to all %t, but the answer is %d\n%+v", strangers, all, got, p)
		}
		somebody := false // one source that reaches everything
		for _, six := range []bool{false, true} {
			for _, from := range []string{"LAN", "DMZ", "Tor", "Mail", "other"} {
				somebody = somebody || !slices.ContainsFunc(world, func(x packet) bool {
					return x.six == six && x.from == from && x.fromPort == "port1" && !lets(p, x)
				})
			}
		}
		if some == no && somebody || some == yes && !somebody {
			t.Fatalf("somebody reaches everything: %t, but the answer is %d\n%+v", somebody, some, p)
		}
		reached := slices.ContainsFunc(world, func(x packet) bool { return x.from == "other" && x.port == "HTTPS" && lets(p, x) })
		unknown := slices.Contains(p.negatedLists, "service") || len(p.InternetServices)+len(p.to6) > 0
		if got, where, _ := form(p).LetsIn([]rules.Service{{Name: "HTTPS"}, {Name: "ALL"}}); got == no && reached || got == yes && !reached || got == cantTell && !reached && !unknown || got != no && len(where) == 0 {
			t.Fatalf("a service open to strangers is %t, but the answer is %d, to %v\n%+v", reached, got, where, p)
		} else if got == yes {
			for _, to := range where {
				for _, name := range to.Names {
					open := slices.ContainsFunc(world, func(x packet) bool {
						return x.from == "other" && x.port == "HTTPS" && x.to == name && lets(p, x)
					})
					if name != "all" && !to.Not && !open {
						t.Fatalf("%s is named, but nobody reaches it\n%+v", name, p)
					}
				}
			}
		}
	}
	seen := map[answer]int{}
	for range 40000 {
		a, b := policy(), policy()
		hidden, applies := true, false
		for _, x := range world {
			if lets(b, x) {
				applies, hidden = true, hidden && lets(a, x)
			}
		}
		got := rules.Hides(form(a), form(b))
		if !applies { // nothing could hide a policy that matches nothing at all
			if got != no {
				t.Fatalf("b matches nothing, but the answer is %d\n%+v\n%+v", got, a, b)
			}
			continue
		}
		seen[got]++
		if got == yes && !hidden || got == no && hidden {
			t.Fatalf("hidden is %t, but the answer is %d\n%+v\n%+v", hidden, got, a, b)
		}
	}
	if seen[no] < 1000 || seen[cantTell] < 100 || seen[yes] < 500 {
		t.Errorf("too few of one kind: %v", seen)
	}
}

// endsAfter is over once somebody asked it that often.
type endsAfter struct {
	context.Context
	left int
}

func (c *endsAfter) Err() error {
	if c.left--; c.left < 0 {
		return context.Canceled
	}
	return nil
}

// The review looks whether the call is over at each policy, and also while it compares one policy
// with many earlier ones.
func TestTheEndOfACallStopsTheComparison(t *testing.T) {
	t.Parallel()
	in := ReviewInput{Policies: make([]Policy, 2000)}
	for i := range in.Policies {
		name := []string{strconv.Itoa(i)}
		in.Policies[i] = Policy{ID: i + 1, Enabled: true, Action: "deny", Schedule: "always", Logging: "all", From: name, To: name, Sources: name, Destinations: name, Services: name}
	}
	if _, err := review(&endsAfter{t.Context(), 1_000_000}, in); err != nil {
		t.Fatal(err)
	}
	// Each policy asks once, and the few sentences of the report some hundred times. The comparison
	// asks 20,000 times.
	if _, err := review(&endsAfter{t.Context(), 10_000}, in); !errors.Is(err, context.Canceled) {
		t.Errorf("the comparison goes on after the end of the call: %v", err)
	}
}

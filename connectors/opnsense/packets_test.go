// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense_test

import (
	"context"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/connectors/opnsense"
	"github.com/besfort-ai/besfort/internal/checks"
)

// packet is one packet for the referee below.
type packet struct {
	at, direction, protocol string
	from, to                netip.Addr
	port                    int
}

// fits says whether the rule is for this packet, straight from its fields.
func fits(r *opnsense.Rule, p packet, contents map[string][]string) bool {
	at := len(r.Interfaces) == 0 || slices.Contains(r.Interfaces, p.at) != r.AllBut
	version := r.IPVersion == "4 and 6" || r.IPVersion == "6" == p.from.Is6()
	var in func(names []string, a netip.Addr) bool
	in = func(names []string, a netip.Addr) bool {
		return slices.ContainsFunc(names, func(n string) bool {
			if n == "any" {
				return true
			}
			if list, alias := contents[n]; alias {
				return in(list, a)
			}
			if one, err := netip.ParseAddr(n); err == nil {
				return one == a
			}
			return netip.MustParsePrefix(n).Contains(a)
		})
	}
	var on func(port string) bool
	on = func(port string) bool {
		if list, alias := contents[port]; alias {
			return slices.ContainsFunc(list, on)
		}
		low, high, ranged := strings.Cut(strings.Replace(port, ":", "-", 1), "-")
		if !ranged {
			high = low
		}
		from, _ := strconv.Atoi(low)
		to, _ := strconv.Atoi(high)
		return port == "" || from <= p.port && p.port <= to
	}
	protocol := r.Protocol == "any" || slices.Contains(strings.Split(r.Protocol, "/"), p.protocol)
	return r.Enabled && at && version && protocol && (r.Direction == "any" || r.Direction == p.direction) &&
		in(r.Sources, p.from) != r.NotSources && in(r.Destinations, p.to) != r.NotDestinations && on(r.DestinationPort)
}

// decides returns the place of the rule that decides about the packet, or 0.
func decides(all []opnsense.Rule, p packet, contents map[string][]string) (place int) {
	for i := range all {
		if fits(&all[i], p, contents) {
			if place = all[i].Place; all[i].Quick {
				return place
			}
		}
	}
	return place
}

// A rule that is called hidden must never decide about a packet, and one that allows everything has
// to fit each. A referee plays many packets through random rules. It knows nothing of the review.
func TestReviewAgainstPackets(t *testing.T) {
	contents := map[string][]string{
		"A": {"10.0.0.0/8"}, "B": {"10.1.0.0/16", "10.2.0.0/16"}, "C": {"B", "2001:db8::/32"}, "D": {"0.0.0.0/1", "128.0.0.0/1"}, "E": {},
		"P": {"80", "443"}, "Q": {"1:1024"}, "R": {"P", "3389"},
	}
	var aliases []opnsense.Alias
	for name := range contents {
		kind := "networkgroup"
		if name >= "P" {
			kind = "port"
		}
		aliases = append(aliases, opnsense.Alias{Name: name, Type: kind, Enabled: true})
	}
	networks := []opnsense.Network{{Name: "WAN", ID: "wan", DefaultWay: true}, {Name: "LAN", ID: "lan"}, {Name: "DMZ", ID: "opt1"}}
	addresses := []string{"any", "any", "A", "B", "C", "D", "E", "10.1.0.0/17", "10.1.2.3", "10.2.0.0/16", "10.0.0.0/8", "192.0.2.0/24", "2001:db8::1", "::/0", "0.0.0.0/0"}
	points := []netip.Addr{}
	for _, a := range []string{"10.1.2.3", "10.1.200.1", "10.2.0.1", "10.9.0.1", "192.0.2.1", "203.0.113.1", "2001:db8::1", "2001:db8::2", "2620:fe::fe"} {
		points = append(points, netip.MustParseAddr(a))
	}
	sets := 2000
	if n, err := strconv.Atoi(os.Getenv("BESFORT_RULE_SETS")); err == nil { // for a long run by hand
		sets = n
	}
	hidden, open := 0, 0
	for seed := range sets {
		rnd := rand.New(rand.NewPCG(uint64(seed), 7))
		pick := func(list ...string) string { return list[rnd.IntN(len(list))] }
		some := func(list ...string) []string {
			out := []string{pick(list...)}
			if rnd.IntN(4) == 0 {
				if more := pick(list...); more != "any" && out[0] != "any" && more != out[0] {
					out = append(out, more)
				}
			}
			return out
		}
		all := make([]opnsense.Rule, 2+rnd.IntN(5))
		for i := range all {
			r := opnsense.Rule{
				Place: i + 1, Enabled: rnd.IntN(10) > 0, Action: pick("pass", "block"), Quick: rnd.IntN(3) > 0, Direction: pick("in", "in", "out", "any"), IPVersion: pick("4", "4", "6", "4 and 6"),
				Protocol: pick("any", "TCP", "UDP", "TCP/UDP", "ICMP"), Sources: some(addresses...), Destinations: some(addresses...), Log: true, Automatic: rnd.IntN(8) == 0,
			}
			if rnd.IntN(4) > 0 {
				r.Interfaces, r.AllBut = some("WAN", "LAN", "DMZ", "Group"), rnd.IntN(5) == 0
			}
			if strings.HasSuffix(r.Protocol, "P") && r.Protocol != "ICMP" {
				r.DestinationPort = pick("", "", "80", "443", "3389", "P", "Q", "R", "1-1024")
			}
			if r.Sources[0] != "any" && rnd.IntN(6) == 0 {
				r.NotSources = true
			}
			if r.Destinations[0] != "any" && rnd.IntN(6) == 0 {
				r.NotDestinations = true
			}
			if i > 0 && rnd.IntN(2) == 0 { // like another rule, but for one thing
				like := all[rnd.IntN(i)]
				like.Place, like.Automatic, like.Action = r.Place, r.Automatic, r.Action
				switch rnd.IntN(6) {
				case 0:
					like.Interfaces, like.AllBut = r.Interfaces, r.AllBut
				case 1:
					like.Protocol, like.DestinationPort = r.Protocol, r.DestinationPort
				case 2:
					like.Sources, like.NotSources = r.Sources, r.NotSources
				case 3:
					like.Destinations, like.NotDestinations = r.Destinations, r.NotDestinations
				case 4:
					like.IPVersion, like.Direction = r.IPVersion, r.Direction
				case 5:
					like.Quick = r.Quick
				}
				r = like
			}
			all[i] = r
		}
		report, err := opnsense.LookForTest(t.Context(), all, networks, aliases, contents)
		if err != nil {
			t.Fatal(err)
		}
		never, everything := map[int]bool{}, map[int]bool{}
		for _, f := range report.Findings {
			place, _ := strconv.Atoi(strings.TrimPrefix(f.Object, "rule "))
			switch f.ID {
			case "OPN-004":
				never[place] = true
				hidden++
			case "OPN-001":
				everything[place] = true
				open++
			}
		}
		if len(never)+len(everything) == 0 {
			continue
		}
		for _, at := range []string{"WAN", "LAN", "DMZ", "Group", "Other"} {
			for _, direction := range []string{"in", "out"} {
				for _, protocol := range []string{"TCP", "UDP", "ICMP"} {
					for _, port := range []int{80, 443, 3389, 22, 5000} {
						for _, from := range points {
							for _, to := range points {
								if from.Is6() != to.Is6() {
									continue
								}
								p := packet{at, direction, protocol, from, to, port}
								if place := decides(all, p, contents); never[place] {
									t.Fatalf("set %d: rule %d is called hidden, but it decides about %+v\n%+v", seed, place, p, all)
								}
							}
						}
					}
				}
			}
		}
		for place := range everything {
			r := all[place-1]
			r.Interfaces, r.Direction = nil, "any"
			missed, protocol := map[bool]bool{}, "ICMP"
			if r.Protocol != "any" { // every port of TCP and UDP
				protocol = "UDP"
			}
			for _, from := range points {
				for _, to := range points {
					if from.Is6() == to.Is6() && !fits(&r, packet{"LAN", "in", protocol, from, to, 0}, contents) {
						missed[from.Is6()] = true
					}
				}
			}
			if missed[true] && missed[false] {
				t.Fatalf("set %d: rule %d is said to allow everything\n%+v", seed, place, r)
			}
		}
	}
	t.Logf("%d rules hidden and %d open in %d sets", hidden, open, sets)
	if hidden < sets/20 || open < sets/100 {
		t.Errorf("too few to say anything: %d hidden, %d open", hidden, open)
	}
}

// Names in the thousands must not take minutes.
func TestReviewOfManyRules(t *testing.T) {
	var all []opnsense.Rule
	for i := range 2000 {
		all = append(all, opnsense.Rule{Place: i + 1, Enabled: true, Action: "pass", Quick: true, Direction: "in", IPVersion: "4 and 6", Protocol: "TCP", Log: true, Interfaces: []string{"LAN"},
			Sources: []string{netip.AddrFrom4([4]byte{10, byte(i % 7), byte(i >> 8), byte(i)}).String()}, Destinations: []string{fmt.Sprintf("10.%d.0.0/16", i%50)}, DestinationPort: strconv.Itoa(1000 + i)})
	}
	all = append(all, opnsense.Rule{Place: 2001, Enabled: true, Action: "block", Quick: true, Direction: "in", IPVersion: "4", Protocol: "TCP", Interfaces: []string{"LAN"}, Sources: []string{"10.0.0.0/8"}, Destinations: []string{"10.0.0.0/8"}})
	begin := time.Now()
	r, err := opnsense.LookForTest(t.Context(), all, []opnsense.Network{{Name: "LAN", ID: "lan"}}, nil, nil)
	if took := time.Since(begin); err != nil || len(r.Findings) != 0 || took > time.Minute || !slices.ContainsFunc(r.NotChecked, func(g checks.Gap) bool {
		return g.ID == "OPN-004" && strings.HasPrefix(g.Reason, "Only in part: more than 2000 addresses")
	}) {
		t.Errorf("%v %d %s", err, len(r.Findings), took)
	}
	ctx, stop := context.WithCancel(t.Context())
	stop()
	if _, err := opnsense.LookForTest(ctx, all, nil, nil, nil); err == nil {
		t.Error("goes on after a stop")
	}
}

// A finding says what somebody can't see in the rule itself.
func TestReviewDetails(t *testing.T) {
	everything := func(from, version string) opnsense.Rule {
		return opnsense.Rule{Place: 1, Enabled: true, Action: "pass", Quick: true, Direction: "in", IPVersion: version, Protocol: "any", Log: true, Interfaces: []string{"LAN"}, Sources: []string{from}, Destinations: []string{"any"}}
	}
	first, last := everything("any", "4"), everything("any", "4")
	first.Quick, last.Quick, last.Place = false, false, 2
	timed := everything("any", "4")
	timed.Schedule = "Office hours"
	contents := map[string][]string{"Halves": {"0.0.0.0/1", "128.0.0.0/1"}, "Six": {"::/0"}}
	aliases := []opnsense.Alias{{Name: "Halves", Type: "network", Enabled: true}, {Name: "Six", Type: "network", Enabled: true}}
	for want, all := range map[string][]opnsense.Rule{
		" Every address is in: Halves.":                  {everything("Halves", "4")},
		" Every address is in: Six.":                     {everything("Six", "6")},
		" It applies only at the times of Office hours.": {timed},
		"so this one never applies. A rule without quick decides only when no rule with quick fits, and of several without quick the last one does.": {first, last},
	} {
		r, err := opnsense.LookForTest(t.Context(), all, []opnsense.Network{{Name: "LAN", ID: "lan"}}, aliases, contents)
		if err != nil || !slices.ContainsFunc(r.Findings, func(f checks.Finding) bool { return strings.HasSuffix(checks.Sentence(t.Context(), f.Detail), want) }) {
			t.Errorf("without %q: %+v %v", want, r.Findings, err)
		}
	}
	// The findings come in the order of the firewall's own page, also when the last rule decides.
	last.Interfaces = []string{"DMZ"}
	r, err := opnsense.LookForTest(t.Context(), []opnsense.Rule{first, last}, []opnsense.Network{{Name: "LAN", ID: "lan"}, {Name: "DMZ", ID: "opt1"}}, nil, nil)
	if err != nil || len(r.Findings) != 2 || r.Findings[0].Object != "rule 1" || r.Findings[1].Object != "rule 2" {
		t.Errorf("%+v %v", r, err)
	}
}

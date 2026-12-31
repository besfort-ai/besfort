// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package azure

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/internal/rules"
	mock "github.com/besfort-ai/besfort/mock/azure"
	"github.com/besfort-ai/besfort/mock/entra"
)

var servers = mock.NetworkID(1, "applicationSecurityGroups/servers")

// inCommon reads a group with these rules as Azure sends it, without its default rules at the end.
func inCommon(t *testing.T, direction string, all ...entra.Object) []rules.Rule {
	t.Helper()
	b, err := json.Marshal(mock.SecurityGroup(1, "web", func() (list entra.List) {
		for _, one := range all {
			list = append(list, one)
		}
		return list
	}()))
	if err != nil {
		t.Fatal(err)
	}
	var sent securityGroup
	if err := json.Unmarshal(b, &sent); err != nil {
		t.Fatal(err)
	}
	g, wrong := sent.read(map[string]bool{strings.ToLower(servers): true})
	if wrong != "" {
		t.Fatal(wrong)
	}
	out, cut := g.common(direction)
	if cut || len(out) != len(all)+3 {
		t.Fatalf("%d rules, cut %v", len(out), cut)
	}
	for i, r := range out {
		if r.Given != (i >= len(all)) {
			t.Errorf("rule %d is from Azure: %v", i, r.Given)
		}
	}
	return out[:len(all)]
}

func inbound(priority int, changes ...any) entra.Object {
	return mock.SecurityRule("r", priority, "Inbound", changes...)
}

func TestCommonForm(t *testing.T) {
	const from, to, port, protocol = "sourceAddressPrefix", "destinationAddressPrefix", "destinationPortRange", "protocol"
	rdp := []rules.Service{{Name: "TCP 3389"}}
	for name, c := range map[string]struct {
		changes []any
		open    rules.Answer // to everybody, everywhere, on every port
		some    rules.Answer // to somebody, everywhere, on every port
		rdp     rules.Answer // TCP 3389 to everybody
	}{
		"everything":                {[]any{protocol, "*"}, rules.Yes, rules.Yes, rules.No}, // its only service is every port
		"everything but port 0":     {[]any{protocol, "*", port, "1-65535"}, rules.Yes, rules.Yes, rules.No},
		"everything, source from 1": {[]any{protocol, "*", "sourcePortRange", "1-65535"}, rules.Yes, rules.Yes, rules.No},
		"everything on TCP":         {[]any{protocol, "Tcp"}, rules.No, rules.No, rules.No},
		"RDP":                       {[]any{protocol, "Tcp", port, "3389"}, rules.No, rules.No, rules.Yes},
		"from the internet":         {[]any{protocol, "Tcp", port, "3389", from, "INTERNET"}, rules.No, rules.No, rules.Yes},
		"from any":                  {[]any{protocol, "Tcp", port, "3389", from, "Any"}, rules.No, rules.No, rules.Yes},
		"from all of IPv4":          {[]any{protocol, "Tcp", port, "3389", from, "0.0.0.0/0"}, rules.No, rules.No, rules.Yes},
		"from all of IPv6":          {[]any{protocol, "Tcp", port, "3389", from, "::/0"}, rules.No, rules.No, rules.Yes},
		"from both halves":          {[]any{protocol, "Tcp", port, "3389", from, nil, "sourceAddressPrefixes", entra.List{"0.0.0.0/1", "128.0.0.0/1"}}, rules.No, rules.No, rules.Yes},
		"from one half":             {[]any{protocol, "Tcp", port, "3389", from, "0.0.0.0/1"}, rules.No, rules.No, rules.CantTell},
		"from one network":          {[]any{protocol, "Tcp", port, "3389", from, "192.0.2.0/24"}, rules.No, rules.No, rules.No},
		"from the own network":      {[]any{protocol, "Tcp", port, "3389", from, "VirtualNetwork"}, rules.No, rules.No, rules.CantTell},
		"from the load balancer":    {[]any{protocol, "Tcp", port, "3389", from, "AzureLoadBalancer"}, rules.No, rules.No, rules.No},
		"from a word":               {[]any{protocol, "Tcp", port, "3389", from, "Made-up"}, rules.No, rules.No, rules.CantTell},
		"to the own network":        {[]any{protocol, "*", to, "VirtualNetwork"}, rules.CantTell, rules.CantTell, rules.No},
		"one computer everything":   {[]any{protocol, "*", from, "192.0.2.7"}, rules.No, rules.Yes, rules.No},
		"no source":                 {[]any{protocol, "Tcp", port, "3389", from, nil}, rules.CantTell, rules.CantTell, rules.CantTell},
	} {
		r := inCommon(t, "Inbound", inbound(100, c.changes...))[0]
		open, some := r.Open()
		in, _, _ := r.LetsIn(rdp)
		if open != c.open || some != c.some || in != c.rdp {
			t.Errorf("%s: open %v, some %v, RDP %v: %+v", name, open, some, in, r)
		}
	}

	r := inCommon(t, "Inbound", inbound(100, "name", "web in", "access", "Deny", protocol, "*", port, "3380-3390", "sourcePortRange", "1024-65535", from, nil, "sourceApplicationSecurityGroups", entra.List{entra.Object{"id": servers}}))[0]
	if r.Action != "Deny" || !r.Stops || r.Allows != rules.No || !r.Limited || r.FromInternet != rules.Yes || r.ToInternet != rules.No || r.In.Shown != "anywhere" || len(r.Risky) != 1 || !strings.Contains(r.Risky[0].Shown, "any protocol 3380-3390 (RDP") || r.Paths[0].From.Shown != `"servers"` && !strings.Contains(r.Paths[0].From.Shown, "servers") {
		t.Errorf("%+v", r)
	}
	for _, cloud := range []string{"AzureCloud", "AzureCloud.eastus2"} { // Microsoft's guide: it has no IPv6
		r := inCommon(t, "Inbound", inbound(100, from, cloud))[0]
		for i, want := range []int{1, 0, 1, 0} {
			if n := len(r.Paths[i].From.Names); n != want {
				t.Errorf("%s, path %d: %d names, want %d", cloud, i, n, want)
			}
		}
	}
	r = inCommon(t, "Outbound", mock.SecurityRule("out", 100, "outbound", protocol, "Icmp"))[0]
	if r.FromInternet != rules.No || r.ToInternet != rules.Yes || r.Out.Shown != "anywhere" || r.Allows != rules.Yes || r.Limited || len(r.Risky) != 0 || r.Services.All || !slices.Equal(r.Services.Names[:1], []string{"ICMP"}) {
		t.Errorf("%+v", r)
	}
	r = inCommon(t, "Inbound", inbound(100, "access", "quoted", port, "http"))[0]
	if r.Allows != rules.CantTell || r.Unknown[rules.WhoGoesWhere] != "access" || r.Unknown[rules.WhatComesFirst] != "access" || !r.MayBeEveryPort || len(r.Unresolved) != 1 || !r.Services.Unclear {
		t.Errorf("%+v", r)
	}
	for _, r := range inCommon(t, "Inbound", inbound(100, "name", "a"), inbound(100, "name", "b")) {
		if r.Unknown[rules.WhatComesFirst] != "the place" || r.Unknown[rules.WhoGoesWhere] != "" {
			t.Errorf("%+v", r)
		}
	}
	if r := inCommon(t, "Inbound", inbound(100, "sourcePortRange", "ssh"))[0]; r.Unknown[rules.WhoGoesWhere] != "source_ports" {
		t.Errorf("%+v", r)
	}
}

func TestHides(t *testing.T) {
	const from, port, protocol = "sourceAddressPrefix", "destinationPortRange", "protocol"
	halves := []any{from, nil, "sourceAddressPrefixes", entra.List{"10.0.0.0/9", "10.128.0.0/9"}}
	for name, c := range map[string]struct {
		first, then []any
		want        rules.Answer
	}{
		"everything":                    {[]any{protocol, "*"}, []any{protocol, "Icmp", from, "Internet"}, rules.Yes},
		"a network in another":          {[]any{from, "10.0.0.0/8"}, []any{from, "10.1.0.0/16"}, rules.Yes},
		"a network in two together":     {halves, []any{from, "10.0.0.0/8"}, rules.Yes},
		"a larger network":              {[]any{from, "10.1.0.0/16"}, []any{from, "10.0.0.0/8"}, rules.No},
		"a port in a range":             {[]any{protocol, "Tcp", port, "80-90"}, []any{protocol, "Tcp", port, "85"}, rules.Yes},
		"a port on every protocol":      {[]any{protocol, "*", port, "80-90"}, []any{protocol, "Udp", port, "85"}, rules.Yes},
		"a protocol without ports":      {[]any{protocol, "*", port, "80"}, []any{protocol, "Icmp", port, "80"}, rules.No},
		"ICMP in every protocol":        {[]any{protocol, "*"}, []any{protocol, "Icmp"}, rules.Yes},
		"ESP in every protocol":         {[]any{protocol, "*"}, []any{protocol, "Esp"}, rules.CantTell}, // the guide names TCP, UDP and ICMP
		"AH in every protocol":          {[]any{protocol, "*"}, []any{protocol, "Ah"}, rules.CantTell},
		"every protocol twice":          {[]any{protocol, "*"}, []any{protocol, "*"}, rules.Yes},
		"a port in every protocol":      {[]any{protocol, "*"}, []any{protocol, "Tcp", port, "22"}, rules.Yes},
		"ICMP and the ports from 1":     {[]any{protocol, "*", port, "1-65535"}, []any{protocol, "Icmp"}, rules.CantTell},
		"every protocol and from 1":     {[]any{protocol, "*", port, "1-65535"}, []any{protocol, "*"}, rules.CantTell},
		"TCP and the ports from 1":      {[]any{protocol, "*", port, "1-65535"}, []any{protocol, "Tcp", port, "22"}, rules.Yes},
		"ICMP, source ports from 1":     {[]any{protocol, "*", "sourcePortRange", "1-65535"}, []any{protocol, "Icmp"}, rules.CantTell},
		"only ICMP, source from 1":      {[]any{protocol, "Icmp", "sourcePortRange", "1-65535"}, []any{protocol, "Icmp"}, rules.CantTell},
		"every one, source from 1":      {[]any{protocol, "*", "sourcePortRange", "1-65535"}, []any{protocol, "*"}, rules.CantTell},
		"TCP, source ports from 1":      {[]any{protocol, "*", "sourcePortRange", "1-65535"}, []any{protocol, "Tcp"}, rules.Yes},
		"only TCP, source ports from 1": {[]any{protocol, "Tcp", "sourcePortRange", "1-65535"}, []any{protocol, "Tcp"}, rules.Yes},
		"source from 1 in every one":    {[]any{protocol, "*"}, []any{protocol, "*", "sourcePortRange", "1-65535"}, rules.Yes},
		"source from 1 twice":           {[]any{protocol, "*", "sourcePortRange", "1-65535"}, []any{protocol, "*", "sourcePortRange", "1-65535"}, rules.Yes},
		"another protocol":              {[]any{protocol, "Tcp", port, "80"}, []any{protocol, "Udp", port, "80"}, rules.No},
		"one protocol of all":           {[]any{protocol, "Tcp"}, []any{protocol, "*"}, rules.No},
		"the internet in everything":    {[]any{from, "0.0.0.0/0"}, []any{from, "192.0.2.0/24"}, rules.Yes},
		"not all of the internet":       {[]any{from, "192.0.2.0/24"}, []any{from, "Internet"}, rules.No},
		"everybody isn't the internet":  {[]any{from, "Internet"}, []any{from, "*"}, rules.No},
		"maybe the own network":         {[]any{from, "VirtualNetwork"}, []any{from, "10.1.0.0/16"}, rules.CantTell},
		"the same word":                 {[]any{from, "VirtualNetwork"}, []any{from, "virtualnetwork"}, rules.Yes},
		"only some source ports":        {[]any{from, "*", "sourcePortRange", "1024-65535"}, []any{from, "*"}, rules.CantTell},
		"unknown access":                {[]any{"access", "quoted"}, nil, rules.CantTell},
	} {
		all := inCommon(t, "Inbound", inbound(100, c.first...), inbound(200, c.then...))
		if got := rules.Hides(&all[0], &all[1]); got != c.want {
			t.Errorf("%s: %v, want %v:\n%+v\n%+v", name, got, c.want, all[0], all[1])
		}
	}
}

// A group with very many different names stays quick, and says that it didn't look at all pairs.
func TestVeryManyNames(t *testing.T) {
	g := &group{}
	for i := range 2300 {
		a := readAddress(netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)}).String())
		g.rules = append(g.rules, &rule{Rule: Rule{Name: "r", Direction: "Inbound", Priority: 100 + i, Access: "Allow", Protocol: "Tcp"}, from: []address{a}, to: []address{readAddress(every)}, toPorts: []rules.Ports{{From: i, To: i}}})
	}
	all, cut := g.common("Inbound")
	if !cut || len(all) != 2300 || !slices.Contains(all[7].Paths[0].From.Names, "10.0.0.7/32") {
		t.Errorf("%v, %d rules", cut, len(all))
	}
	if all, cut := (&group{rules: g.rules[:100]}).common("Inbound"); cut || len(all) != 100 {
		t.Errorf("%v, %d rules", cut, len(all))
	}
}

// packet is one, with what the words of Azure say about its two ends.
type packet struct {
	from, to       end
	protocol       string
	source, port   int
	inAny, inRange bool // * is this protocol, too, and a range of ports is for one without ports
}

type end struct {
	ip                               netip.Addr
	internet, nearby, balancer, asIs bool // asIs: 0.0.0.0/0 means IPv6 here, too
	servers                          bool
}

func (e end) in(all []address) bool {
	return slices.ContainsFunc(all, func(a address) bool {
		switch a.name {
		case every:
			return true
		case internet:
			return e.internet
		case nearby:
			return e.nearby
		case "azureloadbalancer":
			return e.balancer
		case strings.ToLower(servers):
			return e.servers
		case "0.0.0.0/0":
			return e.ip.Is4() || e.asIs
		}
		return a.net.Contains(e.ip)
	})
}

func (p packet) matches(r *rule) bool {
	protocol := strings.EqualFold(r.Protocol, p.protocol) || r.Protocol == every && (p.protocol != "ESP" && p.protocol != "AH" || p.inAny)
	fits := func(all []rules.Ports, n int) bool {
		if !slices.Contains(withPorts, p.protocol) {
			return allPorts(all) || p.inRange && everyPort(all)
		}
		return slices.ContainsFunc(all, func(ports rules.Ports) bool { return ports.From <= n && n <= ports.To })
	}
	return protocol && p.from.in(r.from) && p.to.in(r.to) && fits(r.fromPorts, p.source) && fits(r.toPorts, p.port)
}

// When the relay says that one rule hides another, no packet of the other gets past it.
func TestHiddenRulesAgainstPackets(t *testing.T) {
	words := []string{every, "Internet", "VirtualNetwork", "AzureLoadBalancer", "0.0.0.0/0", "0.0.0.0/1", "128.0.0.0/1", "::/0", "10.0.0.0/8", "10.0.0.0/9", "10.128.0.0/9", "10.1.0.0/16", "10.1.2.3", "198.51.100.0/24", "2001:db8::/32", "2001:db8::7", servers}
	ips := []string{"10.1.2.3", "10.1.9.9", "10.200.0.1", "198.51.100.9", "203.0.113.1", "9.9.9.9", "2001:db8::7", "2001:db8::8", "2001:db9::1"}
	ports := []string{"*", "80", "443", "80-443", "1-65535", "0-79", "3389"}
	some := func(n int, from []string) (out []string) {
		for range 1 + rand.IntN(n) {
			out = append(out, from[rand.IntN(len(from))])
		}
		return out
	}
	one := func(id string) address {
		if id == servers {
			return address{name: strings.ToLower(id), shown: "servers", known: true}
		}
		return readAddress(id)
	}
	hidden := 0
	for range 16000 {
		g := &group{}
		for i := range 6 {
			r := &rule{Rule: Rule{Name: fmt.Sprint(i), Direction: "Inbound", Priority: 100 + i, Access: "Allow", Protocol: []string{every, every, "Tcp", "Udp", "Icmp", "Esp", "Ah"}[rand.IntN(7)]}}
			for _, id := range some(3, words) {
				r.from = append(r.from, one(id))
			}
			for _, id := range some(2, words) {
				r.to = append(r.to, one(id))
			}
			for _, text := range some(2, ports) {
				p, ok := readPorts(text)
				if !ok {
					t.Fatal(text)
				}
				r.toPorts = append(r.toPorts, p)
			}
			r.fromPorts = []rules.Ports{{From: rand.IntN(5) / 4, To: 65535}}
			if rand.IntN(10) == 0 {
				r.fromPorts[0].From = 1024
			}
			g.rules = append(g.rules, r)
		}
		all, _ := g.common("Inbound")
		for b := range all {
			for a := range b {
				if rules.Hides(&all[a], &all[b]) != rules.Yes {
					continue
				}
				hidden++
				for range 200 {
					six := rand.IntN(2) == 0
					side := func() end {
						for {
							if ip := netip.MustParseAddr(ips[rand.IntN(len(ips))]); ip.Is6() == six {
								return end{ip, rand.IntN(2) == 0, rand.IntN(2) == 0, rand.IntN(2) == 0, rand.IntN(2) == 0, rand.IntN(2) == 0}
							}
						}
					}
					n := []int{1, 79, 80, 100, 443, 444, 3389, 65535}
					p := packet{side(), side(), []string{"TCP", "UDP", "ICMP", "ESP", "AH"}[rand.IntN(5)], n[rand.IntN(8)], n[rand.IntN(8)], rand.IntN(2) == 0, rand.IntN(2) == 0}
					if p.matches(g.rules[b]) && !p.matches(g.rules[a]) {
						t.Fatalf("%+v gets past\n%+v\nto\n%+v", p, g.rules[a], g.rules[b])
					}
				}
			}
		}
	}
	if hidden < 1000 {
		t.Errorf("only %d hidden rules", hidden)
	}
}

// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense_test

import (
	"encoding/json"
	"maps"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/connectors/opnsense"
	mock "github.com/besfort-ai/besfort/mock/opnsense"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

// firewall is a simulated one with few rules, for what a server gets to accept.
type firewall struct{ rules, forwards, networks, aliases []any }

// change returns the same firewall with other values in one entry.
func change(list []any, i int, fields object) []any {
	out := append([]any{}, list...)
	entry := maps.Clone(out[i].(object))
	maps.Copy(entry, fields)
	out[i] = entry
	return out
}

func smallFirewall() firewall {
	ifc := func(id, name, address, link string, routes ...any) object {
		return object{"identifier": id, "description": name, "device": "dev-" + id, "enabled": true, "status": "up", "addr4": address, "addr6": "", "link_type": link, "link_typev6": "none", "gateways": []any{}, "routes": routes}
	}
	alias := func(name, kind, content string) object {
		return object{"name": name, "type": kind, "enabled": "1", "content": content}
	}
	return firewall{
		[]any{
			mock.Rule(1, "400000", object{"interface": "wan", "%interface": "WAN", "protocol": "TCP", "destination_net": "Servers", "destination_port": "Remote", "log": "1", "description": "Help"}),
			ownRule,
		},
		[]any{mock.Forward(5, object{"destination.port": "3389", "target": "192.0.2.80", "local-port": "3389", "pass": "pass", "descr": "Desk"})},
		[]any{ifc("wan", "WAN", "203.0.113.2/24", "dhcp", "default"), ifc("lan", "LAN", "192.0.2.1/24", "static"), ifc("opt1", "DMZ", "198.18.0.1/24", "static")},
		[]any{alias("Servers", "host", "192.0.2.10\n192.0.2.11\nMore"), alias("More", "host", "192.0.2.12"), alias("Remote", "port", "3389"), alias("Named", "host", "server.example"),
			alias("Countries", "geoip", "CH"), alias("Mask", "network", "192.0.2.0/0.0.0.255"), alias("Ring", "networkgroup", "Ring2"), alias("Ring2", "networkgroup", "Ring"), alias("Not_one", "network", "192.0.2.0/24\n!192.0.2.7")},
	}
}

// accepted is what a server gets to accept of one check: the fingerprints with the names, and how many findings have none.
func (f firewall) accepted(t *testing.T, check string) (all map[string]string, none int) {
	t.Helper()
	sim, c, _, _ := start(t, 0, nil)
	sim.Answers[rulesAt], sim.Answers[forwardsAt], sim.Answers[networksAt] = f.rules, f.forwards, f.networks
	if sim.Answers[aliasesAt] = f.aliases; f.aliases == nil {
		delete(sim.Answers, aliasesAt)
	}
	var r opnsense.Report
	for _, tool := range c.Tools() {
		if tool.Name != "review_firewall" {
			continue
		}
		page, err := tool.Call(sdk.WithFingerprint(t.Context(), []byte("secret of the relay")), json.RawMessage(`{}`))
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(page)
		if err := json.Unmarshal(raw, &r); err != nil {
			t.Fatal(err)
		}
	}
	all = map[string]string{}
	for _, finding := range r.Findings {
		if finding.ID != check {
			continue
		}
		if len(finding.Objects) == 0 {
			none++
		}
		for object, print := range finding.Objects {
			all[print] = object
		}
	}
	return all, none
}

// What somebody accepted stays accepted as long as the check would say the same about the same rule.
func TestWhatOpensAnAcceptedFindingAgain(t *testing.T) {
	t.Parallel()
	const service, everything, silent, hidden, off, gone, forward = "OPN-002", "OPN-001", "OPN-003", "OPN-004", "OPN-005", "OPN-006", "OPN-007"
	rule := func(fields object) func(*firewall) {
		return func(f *firewall) { f.rules = change(f.rules, 0, fields) }
	}
	alias := func(i int, fields object) func(*firewall) {
		return func(f *firewall) { f.aliases = change(f.aliases, i, fields) }
	}
	ifc := func(i int, fields object) func(*firewall) {
		return func(f *firewall) { f.networks = change(f.networks, i, fields) }
	}
	nat := func(fields object) func(*firewall) {
		return func(f *firewall) { f.forwards = change(f.forwards, 0, fields) }
	}
	before := func(n int, fields object) func(*firewall) { // one more rule in front
		return func(f *firewall) {
			f.rules = append([]any{mock.Rule(n, "300000", fields)}, f.rules...)
		}
	}
	second := func(fields object) func(*firewall) {
		return func(f *firewall) { f.rules = change(f.rules, 1, fields) }
	}
	all := func(steps ...func(*firewall)) func(*firewall) {
		return func(f *firewall) {
			for _, step := range steps {
				step(f)
			}
		}
	}
	tunnel := object{"link_type": "none", "gateways": []any{"198.51.100.1"}}
	down := object{"addr4": "", "gateways": []any{}}
	open := object{"interface": "lan", "%interface": "LAN", "protocol": "any", "destination_net": "any", "destination_port": ""}
	allButWAN := object{"interfacenot": "1", "interface": "wan", "%interface": "WAN"}
	anywhere := object{"interface": "", "%interface": ""}
	narrow := object{"interface": "lan", "%interface": "LAN", "protocol": "TCP", "source_net": "lan", "destination_net": "192.0.2.10", "destination_port": "443", "log": "1"}
	wide := before(9, object{"interface": "lan", "%interface": "LAN", "protocol": "TCP", "source_net": "lan", "destination_port": "443", "log": "1"})
	for _, c := range []struct {
		what, check string
		first, then func(*firewall)
		open        bool
	}{
		{"nothing changed", service, nil, nil, false},
		{"another description", service, nil, rule(object{"description": "Other"}), false},
		{"another place, by a rule before it", service, nil, before(9, object{"protocol": "TCP", "destination_net": "192.0.2.99", "destination_port": "25"}), false},
		{"more packets", service, nil, rule(object{"packets": 99999, "bytes": 1}), false},
		{"a new rule with the same settings", service, nil, rule(object{"uuid": "00000000-0000-4000-8000-000000000077"}), true},
		{"one more address in an alias", service, nil, alias(0, object{"content": "192.0.2.10\n192.0.2.11\n192.0.2.13\nMore"}), true},
		{"the same alias in another order", service, nil, alias(0, object{"content": "More\n192.0.2.11\n192.0.2.10"}), false},
		{"one more address in the alias in an alias", service, nil, alias(1, object{"content": "192.0.2.12\n192.0.2.14"}), true},
		{"an alias off", service, nil, alias(1, object{"enabled": "0"}), true},
		{"one more port in an alias", service, nil, alias(2, object{"content": "3389\n22"}), true},
		{"one more interface", service, nil, rule(object{"interface": "wan,opt1", "%interface": "WAN, DMZ"}), true},
		{"another interface with the name of one", service, nil, ifc(0, object{"description": "Line"}), true},
		{"without quick", service, nil, rule(object{"quick": "0"}), true},
		{"also IPv6", service, nil, rule(object{"ipprotocol": "inet46"}), true},
		{"another gateway", service, nil, rule(object{"gateway": "WAN2"}), true},
		{"to a program", service, nil, rule(object{"divert-to": "8000"}), true},
		{"also UDP", service, nil, rule(object{"protocol": "TCP/UDP"}), true},
		{"in both directions", service, nil, rule(object{"direction": "any"}), true},
		{"everything, for all interfaces but this one", everything, rule(open), rule(object{"interfacenot": "1"}), true},
		{"it sets a tag", service, nil, rule(object{"tag": "helpdesk"}), true},
		{"it sets another tag", service, rule(object{"tag": "helpdesk"}), rule(object{"tag": "guests"}), true},
		{"other states", service, nil, rule(object{"statetype": "sloppy"}), true},
		{"the usual states, not written down", service, nil, rule(object{"statetype": ""}), false},
		{"states for all interfaces", service, nil, rule(object{"state-policy": "floating"}), true},
		{"another list for those with too many connections", service, nil, rule(object{"overload": "More"}), true},
		{"with IP options", service, nil, rule(object{"allowopts": "1"}), true},
		{"answers to another gateway", service, nil, rule(object{"replyto": "WAN2"}), true},
		{"the same in the old form", service, nil, rule(object{"reply-to": "WAN2"}), true},
		{"answers by the routes", service, nil, rule(object{"disablereplyto": "1"}), true},
		{"received on an interface", silent, rule(object{"log": "0"}), rule(object{"received-on": "opt1", "%received-on": "DMZ"}), true},
		{"received on the same ones in another order", silent, rule(object{"log": "0", "received-on": "lan,opt1", "%received-on": "LAN, DMZ"}), rule(object{"received-on": "opt1,lan", "%received-on": "DMZ, LAN"}), false},
		{"received on one that changed", silent, rule(object{"log": "0", "received-on": "opt1", "%received-on": "DMZ"}), ifc(2, object{"addr4": "198.18.0.1/16"}), true},
		{"the same interfaces in another order", service, rule(object{"interface": "wan,opt1", "%interface": "WAN, DMZ"}), rule(object{"interface": "opt1,wan", "%interface": "DMZ, WAN"}), false},
		{"everything, its interface is a second way to the internet", everything, rule(open), ifc(1, object{"gateways": []any{"198.51.100.1"}}), true},
		{"everything, its interface gets its address from outside", everything, rule(open), ifc(1, object{"link_type": "dhcp"}), true},
		{"everything, its interface is a larger network", everything, rule(open), ifc(1, object{"addr4": "10.0.0.1/8"}), true},
		{"everything, its interface is a VPN that went down", everything, all(rule(open), ifc(1, tunnel)), ifc(1, down), false},
		{"everything, its interface is a VPN without a gateway that went down", everything, all(rule(open), ifc(1, object{"link_type": "none"})), ifc(1, down), false},
		{"everything, all interfaces, and a VPN without a gateway went down", everything, all(rule(open), rule(anywhere), ifc(2, object{"link_type": "none"})), ifc(2, down), false},
		{"everything, all interfaces, and a VPN went down", everything, all(rule(open), rule(anywhere), ifc(2, tunnel)), ifc(2, down), false},
		{"everything, its interface is a VPN with a fixed address now", everything, all(rule(open), ifc(1, tunnel)), ifc(1, object{"link_type": "static"}), true},
		{"to the network of a VPN that went down", service, all(rule(object{"destination_net": "lan"}), ifc(1, tunnel)), ifc(1, down), false},
		{"everything, a second way to the internet elsewhere", everything, rule(open), ifc(2, object{"gateways": []any{"198.51.100.1"}, "link_type": "dhcp"}), false},
		{"everything, another interface is a larger network", everything, rule(open), ifc(2, object{"addr4": "10.0.0.1/8"}), false},
		{"everything, all interfaces but one, and a second way", everything, all(rule(open), rule(allButWAN)), ifc(2, object{"gateways": []any{"198.51.100.1"}}), true},
		{"everything, all interfaces but one, which changed", everything, all(rule(open), rule(allButWAN)), ifc(0, object{"link_type": "pppoe"}), true},
		{"everything, all interfaces, and a second way", everything, all(rule(open), rule(anywhere)), ifc(2, object{"gateways": []any{"198.51.100.1"}}), true},
		{"everything, all interfaces, and one gets its address from outside", everything, all(rule(open), rule(anywhere)), ifc(2, object{"link_type": "dhcp"}), true},
		{"everything, all interfaces, and one more for computers", everything, all(rule(open), rule(anywhere)), ifc(2, object{"addr4": "10.0.0.1/8"}), false},
		{"an IPv6 network", service, rule(object{"destination_net": "lan"}), ifc(1, object{"addr6": "2001:db8::1/64", "link_typev6": "static"}), true},
		{"one more address of an interface", service, rule(object{"destination_net": "lan"}), ifc(1, object{"ipv4": []any{object{"ipaddr": "192.0.2.1/24"}, object{"ipaddr": "198.51.100.1/24"}}}), true},
		{"another kind of alias", service, nil, alias(1, object{"type": "network"}), true},
		{"all but the alias in an alias", service, nil, alias(0, object{"content": "192.0.2.10\n192.0.2.11\n!More"}), true},
		{"TCP packets with any flags", service, nil, rule(object{"tcpflags_any": "1"}), true},
		{"packets in the middle of a connection", service, nil, rule(object{"statetype": "none"}), true},
		{"no log, another source", silent, rule(object{"log": "0", "source_net": "198.51.100.7"}), rule(object{"source_net": "198.51.100.8"}), true},
		{"no log, all but this source", silent, rule(object{"log": "0", "source_net": "198.51.100.7"}), rule(object{"source_not": "1"}), true},
		{"no log, all but this destination", silent, rule(object{"log": "0"}), rule(object{"destination_not": "1"}), true},
		{"no log, from one port", silent, rule(object{"log": "0"}), rule(object{"source_port": "500"}), true},
		{"no log, another limit", silent, rule(object{"log": "0"}), rule(object{"max-src-conn": "5"}), true},
		{"another address from the provider", service, rule(object{"destination_net": "wan"}), ifc(0, object{"addr4": "203.0.113.200/24"}), false},
		{"a larger network", service, rule(object{"destination_net": "lan"}), ifc(1, object{"addr4": "192.0.2.1/16"}), true},
		{"another network of a name with a mask", service, rule(object{"destination_net": "Mask"}), alias(5, object{"content": "192.0.2.0/0.0.255.255"}), true},
		{"one more left out", service, rule(object{"destination_net": "Not_one"}), alias(8, object{"content": "192.0.2.0/24\n!192.0.2.8"}), true},
		{"everything, now with a gateway", everything, rule(open), rule(object{"gateway": "WAN2"}), true},
		{"everything, now with a log", everything, rule(open), rule(object{"log": "0"}), false},
		{"no log, another port", silent, rule(object{"log": "0", "destination_port": "443"}), rule(object{"destination_port": "444"}), true},
		{"hidden, nothing changed", hidden, all(rule(narrow), wide), nil, false},
		{"hidden, the first one does more", hidden, all(rule(narrow), wide), rule(object{"destination_port": ""}), true},
		{"hidden, the first one is a new one", hidden, all(rule(narrow), wide), rule(object{"uuid": "00000000-0000-4000-8000-000000000078"}), true},
		{"hidden, the first one logs no more", hidden, all(rule(narrow), wide), rule(object{"log": "0"}), true},
		{"hidden, this one logs no more", hidden, all(rule(narrow), wide), second(object{"log": "0"}), true},
		{"hidden, this one for less", hidden, all(rule(narrow), wide), second(object{"destination_net": "192.0.2.11"}), true},
		{"off, other settings", off, rule(object{"enabled": "0"}), rule(object{"destination_port": "443"}), false},
		{"off, now it would block", off, rule(object{"enabled": "0"}), rule(object{"action": "block"}), true},
		{"gone, other settings", gone, rule(object{"sort_order": "600000.0000001", "interface": "opt9", "%interface": "opt9"}), rule(object{"destination_port": "443"}), false},
		{"gone, another interface", gone, rule(object{"sort_order": "600000.0000001", "interface": "opt9", "%interface": "opt9"}), rule(object{"interface": "opt8", "%interface": "opt8"}), true},
		{"a port forward, nothing changed", forward, nil, nat(object{"descr": "Other", "sequence": "7", "sort_order": "400000.0000007"}), false},
		{"a port forward to another computer", forward, nil, nat(object{"target": "192.0.2.81"}), true},
		{"a port forward to an alias that changed", forward, nat(object{"target": "More"}), alias(1, object{"content": "192.0.2.13"}), true},
		{"a port forward to another port", forward, nil, nat(object{"local-port": "22"}), true},
		{"a port forward from another port", forward, nil, nat(object{"destination.port": "3390"}), true},
		{"a port forward for another address outside", forward, nil, nat(object{"destination.network": "203.0.113.9"}), true},
		{"a port forward for all but this address", forward, nil, nat(object{"destination.not": "1"}), true},
		{"a port forward, now with its own rule", forward, nil, nat(object{"pass": "rule"}), true},
		{"a port forward sets another tag", forward, nat(object{"tag": "helpdesk"}), nat(object{"tag": "guests"}), true},
		{"a new port forward", forward, nil, nat(object{"uuid": "00000000-0000-4000-8000-000000000079"}), true},
	} {
		f := smallFirewall()
		if c.first != nil {
			c.first(&f)
		}
		accepted, none := f.accepted(t, c.check)
		if len(accepted) != 1 || none > 0 {
			t.Errorf("%s: %d to accept, %d not", c.what, len(accepted), none)
			continue
		}
		if c.then != nil {
			c.then(&f)
		}
		now, none := f.accepted(t, c.check)
		if len(now) != 1 || none > 0 {
			t.Errorf("%s: then %d to accept, %d not", c.what, len(now), none)
		}
		for print, name := range now {
			if _, same := accepted[print]; same == c.open {
				t.Errorf("%s: %s is open: %v", c.what, name, !same)
			}
		}
	}
}

// Where a change could stay unseen, nobody can accept the finding.
func TestFindingsThatNobodyCanAccept(t *testing.T) {
	t.Parallel()
	forward := func(fields object) func(*firewall) {
		return func(f *firewall) { f.forwards = change(f.forwards, 0, fields) }
	}
	rule := func(fields object) func(*firewall) {
		return func(f *firewall) { f.rules = change(f.rules, 0, fields) }
	}
	for what, c := range map[string]struct {
		check string
		first func(*firewall)
	}{
		"a schedule":                    {"OPN-002", rule(object{"sched": "Office_hours"})},
		"the name of a computer":        {"OPN-002", rule(object{"destination_net": "Named"})},
		"a list of countries":           {"OPN-002", rule(object{"destination_net": "Countries"})},
		"aliases that hold each other":  {"OPN-003", rule(object{"destination_net": "Ring", "log": "0"})},
		"an alias that doesn't exist":   {"OPN-003", rule(object{"destination_net": "Nobody", "log": "0"})},
		"a rule without an id":          {"OPN-002", rule(object{"uuid": ""})},
		"a group of interfaces":         {"OPN-001", rule(object{"interface": "Inside", "%interface": "Inside,WAN", "protocol": "any", "destination_net": "any", "destination_port": ""})},
		"a port forward to a named one": {"OPN-007", forward(object{"target": "Named"})},
		"received on a group":           {"OPN-003", rule(object{"log": "0", "received-on": "Inside", "%received-on": "Inside"})},
		"an alias without its content": {"OPN-003", func(f *firewall) {
			rule(object{"log": "0"})(f)
			f.aliases = append([]any{}, f.aliases...)
			f.aliases[1] = object{"name": "More", "type": "host", "enabled": "1"}
		}},
		"hidden by a rule without an id": {"OPN-004", func(f *firewall) {
			rule(object{"protocol": "TCP", "source_net": "192.0.2.0/24", "destination_net": "192.0.2.10", "destination_port": "443", "log": "1"})(f)
			f.rules = append([]any{mock.Rule(9, "300000", object{"uuid": "", "interface": "wan", "%interface": "WAN", "protocol": "TCP", "source_net": "192.0.2.0/24", "destination_port": "443", "log": "1"})}, f.rules...)
		}},
		"a port forward without an id":   {"OPN-007", forward(object{"uuid": ""})},
		"a port forward for a named one": {"OPN-007", forward(object{"destination.network": "Named"})},
		"aliases that nobody could read": {"OPN-003", func(f *firewall) {
			rule(object{"destination_net": "lan", "destination_port": "443", "log": "0"})(f)
			f.aliases = nil
		}},
		"ports without the aliases": {"OPN-003", func(f *firewall) {
			rule(object{"destination_net": "192.0.2.10", "destination_port": "https", "log": "0"})(f)
			f.aliases = nil
		}},
	} {
		f := smallFirewall()
		c.first(&f)
		if all, none := f.accepted(t, c.check); len(all) > 0 || none != 1 {
			t.Errorf("%s: %v, %d without", what, all, none)
		}
	}
	f := smallFirewall() // one that names no alias doesn't need them
	rule(object{"destination_net": "192.0.2.10", "destination_port": "443", "log": "0"})(&f)
	f.aliases = nil
	if all, none := f.accepted(t, "OPN-003"); len(all) != 1 || none != 0 {
		t.Errorf("without a name: %v, %d without", all, none)
	}
}

// Besfort keeps one accepted finding for a name. A place goes to the next rule when one comes before it.
func TestTwoRulesNeverShareAName(t *testing.T) {
	t.Parallel()
	plain := func(id string, port string) object {
		return mock.Rule(1, "400000", object{"uuid": id, "interface": "wan", "%interface": "WAN", "protocol": "TCP", "destination_net": "192.0.2.10", "destination_port": port, "log": "1"})
	}
	desk := func(id, port string) object {
		return mock.Forward(5, object{"uuid": id, "destination.port": port, "target": "192.0.2.80", "local-port": "3389", "pass": "pass"})
	}
	f := smallFirewall()
	f.rules, f.forwards = []any{plain("1a2b3c4d-0000-4000-8000-000000000001", "3389"), ownRule}, []any{desk("5e6f7a8b-0000-4000-8000-000000000001", "3389")}
	rule, _ := f.accepted(t, "OPN-002")
	forward, _ := f.accepted(t, "OPN-007")
	f.rules = append([]any{plain("9c0d1e2f-0000-4000-8000-000000000001", "22")}, f.rules...)
	f.forwards = append([]any{desk("7a8b9c0d-0000-4000-8000-000000000001", "3390")}, f.forwards...)
	rules, _ := f.accepted(t, "OPN-002")
	forwards, _ := f.accepted(t, "OPN-007")
	for _, c := range []struct {
		before, after map[string]string
		name          string
	}{{rule, rules, "rule 1a2b3c4d"}, {forward, forwards, "port forward 5e6f7a8b"}} {
		if len(c.before) != 1 || len(c.after) != 2 {
			t.Fatalf("%v, then %v", c.before, c.after)
		}
		for print, name := range c.after {
			if old, same := c.before[print]; same && old != name || same != (name == c.name) {
				t.Errorf("%s: %v, then %v", c.name, c.before, c.after)
			}
		}
	}
}

// An alias without its content isn't an empty one, which would let nobody in.
func TestAnAliasWithoutItsContentIsUnclear(t *testing.T) {
	t.Parallel()
	for what, c := range map[string]struct {
		number int
		alias  object
		source string
		want   bool
	}{
		"nothing said":             {0, object{"name": "Servers", "type": "host", "enabled": "1"}, "Servers", true},
		"empty":                    {0, object{"name": "Servers", "type": "host", "enabled": "1", "content": ""}, "Servers", false},
		"nothing said about ports": {2, object{"name": "Remote", "type": "port", "enabled": "1"}, "any", true},
		"no ports":                 {2, object{"name": "Remote", "type": "port", "enabled": "1", "content": ""}, "any", false},
	} {
		f := smallFirewall()
		sim, conn, _, _ := start(t, 0, nil)
		f.aliases[c.number], f.rules = c.alias, change(f.rules, 0, object{"source_net": c.source})
		sim.Answers[rulesAt], sim.Answers[forwardsAt], sim.Answers[networksAt], sim.Answers[aliasesAt] = f.rules, []any{}, f.networks, f.aliases
		if got, err := call(t, conn, "review_firewall", `{}`); err != nil || (strings.Contains(got, "Not judged: ") && strings.Contains(got, "rule 1 (Help)")) != c.want {
			t.Errorf("%s: %s, %v", what, got, err)
		}
	}
}

func TestObjectsOnlyForAServer(t *testing.T) {
	t.Parallel()
	f := smallFirewall()
	sim, c, _, _ := start(t, 0, nil)
	sim.Answers[rulesAt], sim.Answers[forwardsAt], sim.Answers[networksAt], sim.Answers[aliasesAt] = f.rules, f.forwards, f.networks, f.aliases
	if got, err := call(t, c, "review_firewall", `{}`); err != nil || strings.Contains(got, `"objects"`) || strings.Count(got, `"detail"`) != 2 {
		t.Errorf("an AI client gets %s, %v", got, err)
	}
	for _, tool := range c.Tools() {
		if tool.Name != "review_firewall" {
			continue
		}
		page, err := tool.Call(sdk.WithFingerprint(t.Context(), []byte("s")), json.RawMessage(`{}`))
		if err != nil {
			t.Fatal(err)
		}
		without, _ := json.Marshal(page.(sdk.Marked).WithoutObjects())
		if strings.Contains(string(without), `"objects"`) || strings.Count(string(without), `"detail"`) != 2 {
			t.Errorf("without them: %s", without)
		}
		if raw, _ := json.Marshal(page); strings.Count(string(raw), `"objects"`) != 2 || !strings.Contains(string(raw), `"rule 00000000 (Help)":"`) || !strings.Contains(string(raw), `"port forward 00000000 (Desk)":"`) {
			t.Errorf("%s", raw)
		}
	}
}

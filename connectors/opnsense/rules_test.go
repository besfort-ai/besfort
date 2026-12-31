// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense_test

import (
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/connectors/opnsense"
	mock "github.com/besfort-ai/besfort/mock/opnsense"
)

func TestRules(t *testing.T) {
	sim, c, _, _ := start(t, 0, nil)
	expect(t, sim, c, []question{
		{"list_firewall_rules", `{}`, []string{
			`"total":10,`, `"notes":["` + opnsense.OldRules + `","` + opnsense.Forwards + `","Rules in this list for a group of interfaces: at least 1. OPNsense does not say here which interfaces are in a group.","3 rules that OPNsense makes itself are left out, also those for port forwards. Pass with_automatic to see them."]`,
			`"place":3,"id":"00000000-0000-4000-8000-000000000010","description":"Ping from everywhere","enabled":true,"action":"pass","quick":true,"direction":"in","ip_version":"4 and 6","protocol":"ICMP","sources":["any"],"destinations":["any"],"log":false,"other_limits":["ICMP type echoreq"],"packets":420,"bytes":65536}`,
			`"action":"block","quick":false,"interfaces":["WAN","DMZ"],"all_interfaces_but_these":true,`,
			`"interfaces":["WAN"],"direction":"in","ip_version":"4","protocol":"TCP","sources":["any"],"destinations":["Web_servers"],"destination_port":"Web_ports","gateway":"WAN_GW","schedule":"Office_hours","log":false,"packets":0,"bytes":0}`,
			`"description":"Old remote access","enabled":false,`, `"sources":["192.0.2.10","192.0.2.11"],"all_sources_but_these":true,`, `"other_limits":["tagged helpdesk","at most this many connections for each source 5"]`,
			`"description":"Mail in the old form","enabled":true,"old_form":true,"action":"pass","quick":true,"interfaces":["LAN"],"direction":"in","ip_version":"4","protocol":"tcp","sources":["any"],"destinations":["198.51.100.7"],"all_destinations_but_these":true,"destination_port":"25","log":false,"packets":7,"bytes":900}`,
			`"description":"Floating in the old form","enabled":true,"old_form":true,"action":"pass","quick":false,"interfaces":["LAN","DMZ"],`,
			`"description":"Old, and never changed since","enabled":true,"old_form":true,`,
			`"description":"Guest net that is gone","enabled":true,"not_applied":true,`,
		}},
		{"list_firewall_rules", `{"with_automatic":true,"limit":2}`, []string{
			`"total":13,`, `"more":true`, `"description":"Default deny / state violation rule","enabled":true,"automatic":true,"action":"block","quick":false,"direction":"in","ip_version":"4 and 6","protocol":"any","sources":["any"],"destinations":["any"],"log":true,"packets":12,"bytes":800}`,
			`"destinations":["(self)"],"destination_port":"443","log":false}`, // no counter is not a counter of 0
			`"notes":["` + opnsense.OldRules + `","` + opnsense.Forwards + `","Rules in this list for a group of interfaces: at least 1. OPNsense does not say here which interfaces are in a group."]`,
		}},
		{"list_firewall_rules", `{"interface":"lan"}`, []string{`"total":8,`, `"Rules in this list for a group of interfaces, or for one that OPNsense does not list now: 1.`, `"Names"`, `Ping from everywhere`, `No way to bad hosts`, `Default allow LAN`, `Old remote`, `Mail in the old form`}},
		{"list_firewall_rules", `{"with_automatic":true}`, []string{`"description":"For a port forward","enabled":true,"automatic":true,"action":"pass","quick":true,"interfaces":["LAN"],"direction":"in","ip_version":"4","protocol":"tcp","sources":["any"],"destinations":["192.0.2.80"],"destination_port":"80","log":false}`}},
		{"list_firewall_rules", `{"interface":"DMZ"}`, []string{`"total":3,`, `Ping from everywhere`, `Floating in the old form`, `"Names"`}},
	})
	// One answer has at most 500 rules.
	_, c, _, _ = start(t, 600, nil)
	if got, err := call(t, c, "list_firewall_rules", `{"limit":600}`); err != nil || strings.Count(got, `"place"`) != 500 || !strings.Contains(got, `"more":true`) {
		t.Errorf("%v, %d rules", err, strings.Count(got, `"place"`))
	}
	sim, c, _, _ = start(t, 0, nil)
	sim.Refused["firewall/filter/search_rule"] = http.StatusForbidden
	if _, err := call(t, c, "list_firewall_rules", `{}`); err == nil || !strings.Contains(err.Error(), `needs the right "Firewall: Rules", called "Firewall: Rules [new]" before 26.7.11`) {
		t.Errorf("without the right: %v", err)
	}
}

// A rule that leaves out something is an error, never a shorter list.
func TestRulesWithGaps(t *testing.T) {
	without := func(field string) func(*mock.Server) {
		return func(s *mock.Server) {
			rows := s.Answers["firewall/filter/search_rule"].([]any)
			r := maps.Clone(rows[5].(map[string]any))
			delete(r, field)
			rows[5] = r
		}
	}
	for name, q := range map[string]struct {
		want   string
		change func(*mock.Server)
	}{
		"a rule without on or off":   {"rule 6 does not say whether it is on", without("enabled")},
		"a rule without action":      {"rule 6 does not say what it does", without("action")},
		"a rule without quick":       {"rule 6 does not say whether it decides at once", without("quick")},
		"a rule without direction":   {"rule 6 does not say its direction", without("direction")},
		"a rule without place":       {"rule 6 does not say its place", without("sort_order")},
		"a rule without source":      {"rule 6 does not say where it is for", without("source_net")},
		"a rule without destination": {"rule 6 does not say where it is for", without("destination_net")},
		"only rules in the new form": {"the rules that OPNsense makes itself are missing", func(s *mock.Server) {
			s.Answers["firewall/filter/search_rule"] = []any{mock.Rule(1, "400000", nil)}
		}},
	} {
		sim, c, _, _ := start(t, 0, nil)
		q.change(sim)
		if got, err := call(t, c, "list_firewall_rules", `{}`); err == nil || !strings.Contains(err.Error(), q.want) {
			t.Errorf("%s: %v %.200s", name, err, got)
		}
	}
}

// What limits a rule further is named, and what the firewall itself pays no attention to is not.
func TestLimits(t *testing.T) {
	for _, q := range []struct {
		old    bool
		fields map[string]any
		want   string
	}{
		{false, map[string]any{"received-on": "opt1", "%received-on": "Guest"}, `"other_limits":["received on Guest"]`},
		{false, map[string]any{"received-on": "opt1", "%received-on": "Guest", "received-on-not": "1"}, `"other_limits":["not received on Guest"]`},
		{true, map[string]any{"received-on": "opt1", "received-on-not": true, "os": "Windows"}, `"other_limits":["not received on opt1","sent by Windows"]`},
		{true, map[string]any{"icmp6-type": "1,2", "tos": "lowdelay"}, `"other_limits":["ICMPv6 type 1,2","TOS lowdelay"]`},
		{false, map[string]any{"icmp6type": "echoreq"}, `"other_limits":["ICMPv6 type echoreq"]`},
		{false, map[string]any{"protocol": "TCP", "tcpflags1": "syn", "tcpflags2": "syn,ack"}, `"other_limits":["TCP flags syn out of syn,ack"]`},
		{false, map[string]any{"protocol": "TCP", "tcpflags2": "syn"}, `"other_limits":["TCP flags none out of syn"]`},
		{true, map[string]any{"protocol": "TCP/UDP", "tcpflags1": "syn", "tcpflags2": "syn"}, ``},
		{true, map[string]any{"protocol": "udp", "tcpflags1": "syn", "tcpflags2": "syn"}, ``},
		{false, map[string]any{"tcpflags1": "syn"}, ``},
		{true, map[string]any{"protocol": "tcp", "tcpflags1": "syn", "tcpflags2": "syn", "tcpflags_any": "1"}, ``},
		{false, map[string]any{"prio": "3"}, `"other_limits":["priority 3"]`},
		{false, map[string]any{"max-pkt-rate-number": "10", "max-pkt-rate-seconds": "5"}, `"other_limits":["at most 10 packets in 5 seconds"]`},
		{false, map[string]any{"max-src-conn-rate": "6", "max-src-conn-rates": "7"}, `"other_limits":["at most 6 new connections in 7 seconds for each source"]`},
		{false, map[string]any{"max-src-conn-rate": "6"}, ``},
		{false, map[string]any{"max": "1", "max-src-states": "2", "max-src-nodes": "3"}, `"other_limits":["at most this many states 1","at most this many states for each source 2","at most this many sources 3"]`},
		{false, map[string]any{"max": "1", "statetype": "none"}, ``},
		{true, map[string]any{"max": "1", "action": "pass"}, ``},
		{false, map[string]any{"divert-to": "3128"}, `"divert_to":"3128"`},
		{false, map[string]any{"max": "1", "action": "block"}, ``},
		{false, map[string]any{"source_port": "1024", "ipprotocol": "inet6"}, `"ip_version":"6","protocol":"any","sources":["lan"],"source_port":"1024"`},
		{false, map[string]any{"source_net": "any", "source_not": "1", "destination_net": "any", "destination_not": "1"}, `"sources":["any"],"destinations":["any"],"log"`},
		{true, map[string]any{"floating": "yes", "quick": "yes", "log": "yes"}, `"quick":true`}, // saved by a very old version
		{true, map[string]any{"floating": "yes", "quick": ""}, `"quick":false`},
	} {
		sim, c, _, _ := start(t, 0, nil)
		rows := sim.Answers["firewall/filter/search_rule"].([]any)
		at := 5
		if q.old {
			at = 9
		}
		r := maps.Clone(rows[at].(map[string]any))
		maps.Copy(r, q.fields)
		rows[at] = r
		got, err := call(t, c, "list_firewall_rules", fmt.Sprintf(`{"with_automatic":true,"offset":%d,"limit":1}`, at))
		if err != nil || !strings.Contains(got, q.want) || strings.Contains(got, "other_limits") != strings.Contains(q.want, "other_limits") {
			t.Errorf("%v: %v %s\nwant %s", q.fields, err, got, q.want)
		}
	}
}

// A wrong name is an error, and not a short list.
func TestWrongInterface(t *testing.T) {
	_, c, _, _ := start(t, 0, nil)
	for _, name := range []string{"LAN2", "Unassigned Interface"} {
		if _, err := call(t, c, "list_firewall_rules", `{"interface":"`+name+`"}`); err == nil || !strings.Contains(err.Error(), "no interface has this name; there are: WAN, LAN, DMZ") || strings.Contains(err.Error(), "Unassigned") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Rules for a VPN without an interface of its own, by the names that a question can have.
func TestRulesOfAVPN(t *testing.T) {
	sim, c, _, _ := start(t, 0, nil)
	sim.Answers["firewall/filter/search_rule"] = []any{
		mock.Own(9, "000001", true, map[string]any{"description": "rest"}),
		mock.Rule(1, "300000", map[string]any{"interface": "enc0", "%interface": "IPsec encapsulation", "description": "one"}),
		mock.Rule(2, "400000", map[string]any{"interface": "lan", "%interface": "LAN", "description": "two"}),
		mock.Rule(3, "200000", map[string]any{"interface": "wan,enc0", "%interface": "WAN,IPsec encapsulation", "description": "three"}),
		mock.Rule(4, "200000", map[string]any{"interface": "enc0", "%interface": "IPsec encapsulation", "interfacenot": "1", "description": "four"}),
		mock.Rule(5, "200000", map[string]any{"interface": "", "%interface": "", "description": "five"}),
		mock.Rule(6, "200000", map[string]any{"interface": "wan", "%interface": "WAN,IPsec encapsulation", "description": "six"}), // one interface with a comma in its name
	}
	setInterface(sim, "opt1", "device", "ipsec1")
	for name, want := range map[string]string{"IPsec": "one three five", "enc0": "one three five", "all ipsec": "one three five", "LAN": "two four five", "OpenVPN": "four five", "DMZ": "one three four five"} {
		got, err := call(t, c, "list_firewall_rules", fmt.Sprintf(`{"interface":%q}`, name))
		for _, one := range []string{"one", "two", "three", "four", "five", "six"} {
			if err != nil || strings.Contains(got, `"`+one+`"`) != strings.Contains(" "+want+" ", " "+one+" ") {
				t.Errorf("%s, %s: %v %s", name, one, err, got)
			}
		}
		tunnel := strings.Contains(got, "Rules in this list for an interface that belongs together with this one, as in a VPN or a bridge: 3.") && strings.Contains(got, "OPNsense looks at what comes in there with the rules for IPsec")
		if tunnel != (name == "DMZ") || strings.Contains(got, "for a group of interfaces") {
			t.Errorf("%s: %s", name, got)
		}
	}
}

// Somebody can ask only for a name that the relay shows.
func TestAsksOnlyForShownNames(t *testing.T) {
	const hidden = "password=Ahorn77xQ"
	sim, c, _, _ := start(t, 0, nil)
	sim.Answers["firewall/alias/search_item"] = []any{map[string]any{"name": "Web", "type": "host", "enabled": "1", "content": ""}, map[string]any{"name": hidden, "type": "host", "enabled": "1", "content": ""}}
	for name, want := range map[string]int{"": 2, "WEB": 1, "ahorn": 0, "password": 0, "Q": 0, "removed": 0, hidden: 0} {
		if got, err := call(t, c, "list_address_objects", fmt.Sprintf(`{"name":%q}`, name)); err != nil || !strings.Contains(got, fmt.Sprintf(`"total":%d,`, want)) {
			t.Errorf("aliases with %q: %v %s", name, err, got)
		}
	}
	networks := sim.Answers["interfaces/overview/interfaces_info"].([]any)
	i := slices.IndexFunc(networks, func(n any) bool { return n.(map[string]any)["description"] == "DMZ" })
	networks[i].(map[string]any)["description"] = hidden
	if got, err := call(t, c, "list_firewall_rules", fmt.Sprintf(`{"interface":%q}`, hidden)); err == nil || err.Error() != "no interface has this name; there are: WAN, LAN; for a VPN without an interface of its own, name IPsec, OpenVPN or WireGuard" {
		t.Errorf("rules of an interface with a hidden name: %v %s", err, got)
	}
}

// Rules for a group count only when they are in the answer.
func TestRulesOfAGroup(t *testing.T) {
	sim, c, _, _ := start(t, 0, nil)
	rows := sim.Answers["firewall/filter/search_rule"].([]any)
	r := maps.Clone(rows[1].(map[string]any))
	r["interface"] = "openvpn"
	sim.Answers["firewall/filter/search_rule"] = append(rows, r)
	for args, want := range map[string]string{`{"interface":"LAN"}`: `"Rules in this list for a group of interfaces, or for one that OPNsense does not list now: 1.`, `{"interface":"LAN","with_automatic":true}`: `"Rules in this list for a group of interfaces, or for one that OPNsense does not list now: 2.`, `{}`: `"Rules in this list for a group of interfaces: at least 1.`} {
		if got, err := call(t, c, "list_firewall_rules", args); err != nil || !strings.Contains(got, want) {
			t.Errorf("%s: %v %s", args, err, got)
		} else if strings.Count(got, "for a group") != 1 {
			t.Errorf("%s: more than one note about groups: %s", args, got)
		}
	}
	sim.Answers["firewall/filter/search_rule"] = rows[1:2]
	if got, err := call(t, c, "list_firewall_rules", `{"with_automatic":true}`); err != nil || strings.Contains(got, "for a group") {
		t.Errorf("without a rule for a group: %v %s", err, got)
	}
}

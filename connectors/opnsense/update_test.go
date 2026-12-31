// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/internal/connectortest"
	mock "github.com/besfort-ai/besfort/mock/opnsense"
)

// onlyLeftOut are the fields without which an answer has less in it, but nothing wrong: a text for people, a counter,
// an ID, or something that only some entries have.
var onlyLeftOut = strings.Fields(`.name [].current_items [].description [].last_updated [].uuid [].%interface [].bytes [].packets
	[].gateways [].ipv4 [].ipv6 [].ipv4[].subnetbits [].vlan_tag [].floating`)

// An update of OPNsense takes one field after another away, or gives it another name. Every tool must then say what is
// missing, or give the same answer as before.
func TestEachFieldMissing(t *testing.T) {
	sim, c, _, _ := start(t, 0, nil)
	sim.Exact = true
	// What the firewall of the other tests doesn't have.
	for path, more := range map[string]object{
		"firewall/filter/search_rule": mock.Rule(77, "400000", object{"received-on": "opt1", "received-on-not": "1", "max-pkt-rate-number": "100", "max-pkt-rate-seconds": "5"}),
		"firewall/d_nat/search_rule":  mock.Forward(77, object{"source.network": "198.51.100.7", "source.not": "1"}),
	} {
		rows, ok := sim.Answers[path].([]any)
		if !ok {
			t.Fatalf("%s is no list", path)
		}
		sim.Answers[path] = append(slices.Clone(rows), more)
	}
	ask := func() map[string]string {
		all := map[string]string{}
		for _, tool := range c.Tools() {
			text, err := call(t, c, tool.Name, `{}`)
			if err != nil {
				text = "error: " + err.Error()
			}
			all[tool.Name] = text
		}
		return all
	}
	says := func(text string) bool {
		return strings.HasPrefix(text, "error: ") || strings.Contains(text, "is not complete") || strings.Contains(text, "did not say") || strings.Contains(text, "doesn't know this version")
	}
	before, tried := ask(), 0
	for path, answer := range sim.Answers {
		connectortest.EachField(t, answer, func(entry map[string]any, field string) { delete(entry, field) }, func(field string, changed any) {
			sim.Answers[path] = changed
			for tool, text := range ask() {
				if tool == "review_firewall" { // its time is another one each time, and it says more. See below.
					continue
				}
				if text != before[tool] && !says(text) && !slices.Contains(onlyLeftOut, field) {
					t.Errorf("%s without %s of %s: %s", tool, field, path, text)
				}
			}
			tried++
		})
		sim.Answers[path] = answer
	}
	if tried < 200 {
		t.Errorf("only %d fields were tried", tried)
	}
}

// A finding never goes or comes only because a field has another name or another kind of value.
func TestReviewAfterAnUpdate(t *testing.T) {
	sim, c, _, _ := start(t, 0, nil)
	sim.Exact = true
	before, found := review(t, c, `{}`)
	for name, change := range map[string]func(entry map[string]any, field string){
		"missing": func(e map[string]any, f string) { delete(e, f) },
		"missing in the old form": func(e map[string]any, f string) {
			if e["legacy"] == true {
				delete(e, f)
			}
		},
		"null":   func(e map[string]any, f string) { e[f] = nil },
		"a word": func(e map[string]any, f string) { e[f] = "a-new-word" },
		"a list": func(e map[string]any, f string) { e[f] = []any{e[f]} },
		"nested": func(e map[string]any, f string) { e[f] = map[string]any{"value": e[f]} },
	} {
		for path, answer := range sim.Answers {
			connectortest.EachField(t, answer, change, func(field string, changed any) {
				sim.Answers[path] = changed
				if _, err := call(t, c, "review_firewall", `{}`); err != nil {
					return
				}
				r, now := review(t, c, `{}`)
				if name == "a word" && slices.Contains([]string{"[].%interface", "[].protocol", "[].interfacenot"}, field) {
					return // that is another interface, a protocol of its own, and a yes in the old form
				}
				same := slices.Equal(r.Notes, before.Notes) && len(r.NotChecked) == len(before.NotChecked)
				if same && !slices.Equal(now, found) {
					t.Errorf("%s of %s, %s: found %q", field, path, name, now)
				}
			})
			sim.Answers[path] = answer
		}
	}
}

// The relay knows these fields in every entry, also when only one entry lacks one and when it has a real value there.
func TestFieldThatOnlyOneEntryLacks(t *testing.T) {
	const rules, forwards, interfaces, wireguard = "firewall/filter/search_rule", "firewall/d_nat/search_rule", "interfaces/overview/interfaces_info", "wireguard/service/show"
	for name, c := range map[string]struct {
		tool, path string
		row        object
		fields     string
	}{
		"a rule": {"list_firewall_rules", rules, mock.Rule(77, "400000", object{
			"received-on": "opt1", "received-on-not": "1", "max-pkt-rate-number": "100", "max-pkt-rate-seconds": "5", "source_port": "1024-2000", "icmp6type": "128", "icmptype": "echoreq", "tos": "lowdelay",
			"tcpflags1": "syn", "tcpflags2": "syn,ack", "tcpflags_any": "1", "divert-to": "127.0.0.1", "tag": "a", "tagged": "b", "prio": "3", "statetype": "sloppy", "state-policy": "if-bound",
			"overload": "virusprot", "allowopts": "1", "replyto": "WAN_GW", "disablereplyto": "1", "max": "9", "max-src-states": "8", "max-src-nodes": "7", "max-src-conn": "6", "max-src-conn-rate": "5", "max-src-conn-rates": "4",
		}), `ipprotocol protocol source_port destination_port description interface interfacenot source_not destination_not gateway divert-to sched log icmptype icmp6type tag tagged tos tcpflags1 tcpflags2 tcpflags_any
			prio statetype state-policy overload allowopts replyto disablereplyto max max-src-states max-src-nodes max-src-conn max-src-conn-rate max-src-conn-rates received-on received-on-not max-pkt-rate-number max-pkt-rate-seconds`},
		"a rule in the old form":     {"list_firewall_rules", rules, mock.Own(77, "400000", false, object{"interface": "LAN", "source_not": "1"}), "ipprotocol protocol source_port destination_port description interface source_not destination_not"},
		"one for a group":            {"list_firewall_rules", rules, mock.Own(77, "300010", false, object{"interface": "Inside"}), "interface source_not destination_not"},
		"a floating one":             {"list_firewall_rules", rules, mock.Own(77, "200000", true, object{"interface": "LAN", "floating": "yes"}), "source_not destination_not"},
		"a port forward":             {"list_nat_rules", forwards, mock.Forward(77, object{"source.port": "5000", "destination.not": "1", "natreflection": "enable", "tag": "a", "tagged": "b"}), "nordr interface ipprotocol protocol source.not source.port destination.not destination.port local-port natreflection descr tag tagged"},
		"an interface":               {"list_interfaces", interfaces, object{"identifier": "opt7", "description": "Lab", "device": "igb7", "status": "up", "enabled": true, "addr4": "", "addr6": "", "link_type": "dhcp", "link_typev6": "dhcp6"}, "description status enabled addr4 addr6 link_type link_typev6"},
		"an instance of WireGuard":   {"list_vpn_tunnels", wireguard, object{"type": "interface", "name": "Lab", "ifname": "Lab", "status": "down"}, "type name ifname status"},
		"one computer for WireGuard": {"list_vpn_tunnels", wireguard, object{"type": "peer", "name": "kim", "ifname": "Lab", "peer-status": "online", "latest-handshake-epoch": "x", "endpoint": "(none)", "transfer-rx": 1, "transfer-tx": 2}, "type name ifname peer-status latest-handshake-epoch endpoint transfer-rx transfer-tx"},
	} {
		sim, c2, _, _ := start(t, 0, nil)
		sim.Exact = true
		rows, _ := sim.Answers[c.path].([]any)
		sim.Answers[c.path] = append(slices.Clone(rows), c.row)
		if got, err := call(t, c2, c.tool, `{}`); err != nil || strings.Contains(got, "could not be read") {
			t.Fatalf("%s: %v %s", name, err, got)
		}
		for _, field := range strings.Fields(c.fields) {
			v, there := c.row[field]
			if !there {
				t.Fatalf("%s has no %s", name, field)
			}
			delete(c.row, field)
			if got, err := call(t, c2, c.tool, `{}`); !strings.Contains(fmt.Sprint(got, err), "without") || !strings.Contains(strings.ReplaceAll(fmt.Sprint(got, err), `\"`, `"`), `"`+field+`"`) {
				t.Errorf("%s without %s: %v %s", name, field, err, got)
			}
			c.row[field] = v
		}
	}
}

// A field that came with a later version is missing on an older one, and that is right there. No version has only one of two.
func TestFieldOfALaterVersion(t *testing.T) {
	for name, c := range map[string]struct {
		path, field, first, before string
		more                       []string
	}{
		"received on": {"firewall/filter/search_rule", "received-on", "26.7.3", "26.7.2_4", []string{"received-on-not"}},
		"packets":     {"firewall/filter/search_rule", "max-pkt-rate-number", "26.7.2", "26.7.1", []string{"max-pkt-rate-seconds"}},
		"IPv6":        {"interfaces/overview/interfaces_info", "link_typev6", "26.7.2", "26.7", nil},
	} {
		for version, missing := range map[string]bool{c.first: true, c.first + "p1": true, "26.7.11p3": true, "26.10": true, "27.1.1": true, c.before: false} {
			sim, conn, _, _ := start(t, 0, nil)
			sim.Exact = true
			sim.Answers["diagnostics/system/system_information"] = object{"name": "fw", "versions": []any{"OPNsense " + version + "-amd64"}}
			for _, row := range sim.Answers[c.path].([]any) {
				for _, f := range append([]string{c.field}, c.more...) {
					delete(row.(object), f)
				}
			}
			tool := map[string]string{"IPv6": "list_interfaces"}[name]
			if tool == "" {
				tool = "list_firewall_rules"
			}
			if got, err := call(t, conn, tool, `{}`); (err != nil) != missing || missing && !strings.Contains(err.Error(), c.field) {
				t.Errorf("%s on %s: %v %.200s", name, version, err, got)
			}
		}
	}
}

// What the rules in the old form say about all of them together, and words that nobody knows.
func TestOldFormAfterAnUpdate(t *testing.T) {
	const rules = "firewall/filter/search_rule"
	last := func(quick any) object {
		r := mock.Own(1, "000001", true, object{"action": "block", "source_net": "", "destination_net": "", "ipprotocol": "inet46"})
		if quick != nil {
			r["quick"] = quick
		}
		return r
	}
	floating := func(more object) object {
		r := mock.Own(9, "200000", false, object{"floating": "yes"})
		for k, v := range more {
			r[k] = v
		}
		return r
	}
	inside := mock.Own(2, "000005", true, object{"interface": "LAN"})
	for name, c := range map[string]struct {
		rows []any
		want string
	}{
		"as it is":                         {[]any{last(false), inside, floating(nil)}, ""},
		"no word about quick":              {[]any{last(nil), inside}, "decides at once"},
		"no interface anywhere":            {[]any{last(false), floating(nil)}, "says its interface"},
		"an empty one":                     {[]any{last(false), floating(object{"interface": ""})}, ""},
		"a new word for the version of IP": {[]any{last(false), inside, floating(object{"ipprotocol": "ip6"})}, "version of IP"},
	} {
		sim, conn, _, _ := start(t, 0, nil)
		sim.Exact = true
		sim.Answers[rules] = c.rows
		if got, err := call(t, conn, "list_firewall_rules", `{}`); (err != nil) != (c.want != "") || err != nil && !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v %s", name, err, got)
		}
	}
	sim, conn, _, _ := start(t, 0, nil)
	sim.Answers["firewall/d_nat/search_rule"] = []any{mock.Forward(1, object{"ipprotocol": "ip6"})}
	if got, err := call(t, conn, "list_nat_rules", `{}`); !strings.Contains(fmt.Sprint(got, err), "version of IP") {
		t.Errorf("a port forward: %v %s", err, got)
	}
}

// A list of WireGuard with a word that the relay doesn't know, and an OpenVPN where nothing runs: then OPNsense sends no
// status at all, and that is no missing field.
func TestStatesAfterAnUpdate(t *testing.T) {
	sim, c, _, _ := start(t, 0, nil)
	sim.Answers["wireguard/service/show"] = []any{object{"type": "peer", "name": "kim", "ifname": "Phones", "peer-status": "asleep"},
		object{"type": "client", "name": "sam", "ifname": "Phones"}, object{"type": "interface", "name": "Lab", "ifname": "Lab", "status": "degraded"}}
	sim.Answers["openvpn/service/search_sessions"] = []any{object{"id": "1", "service_id": "openvpn/1", "type": "server", "description": "Home"}, object{"id": "2", "type": "client", "description": "Branch", "status": "established"},
		object{"id": "3", "type": "instance", "description": "New kind", "status": "ok"}, object{"id": "4", "type": "client", "description": "Waits", "status": "auth_pending"}}
	got, err := call(t, c, "list_vpn_tunnels", `{}`)
	for _, want := range []string{`{"name":"Phones / kim","kind":"wireguard","status":"unknown","detail":"State: asleep"`, `{"name":"Home","kind":"openvpn","status":"down"`,
		`{"name":"Phones / sam","kind":"wireguard","status":"unknown"`, `{"name":"Lab","kind":"wireguard","status":"unknown"`, `{"name":"Branch","kind":"openvpn","status":"unknown"`,
		`{"name":"New kind","kind":"openvpn","status":"unknown"`, `{"name":"Waits","kind":"openvpn","status":"down"`} {
		if err != nil || !strings.Contains(got, want) {
			t.Errorf("without %s: %s %v", want, got, err)
		}
	}
}

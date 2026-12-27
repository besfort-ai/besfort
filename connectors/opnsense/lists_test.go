// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense_test

import (
	"encoding/json"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
)

func TestAliasesAndTunnels(t *testing.T) {
	sim, c, _, _ := start(t, 0, nil)
	expect(t, sim, c, []question{
		{"list_address_objects", `{}`, []string{
			`"total":4,`, `{"name":"Web_ports","type":"port","enabled":true,"description":"for the shop","content":["80","443"],"addresses_now":"1"}`,
			`"content":["198.51.100.10","198.51.100.11"],"addresses_now":"2","updated":"2026-12-24T09:00:00"`, `"content":["https://lists.example.com/ (the rest is not shown)"],"addresses_now":"5120"`, `{"name":"Off","type":"network","enabled":false,"content":[]}`,
		}},
		{"list_address_objects", `{"name":"WEB"}`, []string{`"total":2,`}},
		{"list_vpn_tunnels", `{}`, []string{
			`"total":13,`, `{"name":"from-a-file","kind":"ipsec","status":"up","remote":"203.0.113.53","received_bytes":5000,"sent_bytes":0}`,
			`{"name":"Home office","kind":"openvpn","status":"unknown","remote":"192.0.2.200:40000","detail":"Somebody is connecting and may not be signed in, or is connected without an address in the VPN."`, `{"name":"Branch","kind":"ipsec","status":"up","remote":"203.0.113.50","received_bytes":5000,"sent_bytes":7000}`,
			`{"name":"Nobody there","kind":"ipsec","status":"down","remote":"203.0.113.51","detail":"OPNsense tries to connect, but no tunnel for traffic is there.","received_bytes":0,"sent_bytes":0}`,
			`{"name":"con3","kind":"ipsec","status":"down",`, `{"name":"Home office","kind":"openvpn","status":"up","remote":"198.51.100.77:1194","detail":"pat is connected since 2026-12-24 08:00:00","received_bytes":1200,"sent_bytes":3400}`,
			`{"name":"Suppliers","kind":"openvpn","status":"waiting","detail":"The server runs, and nobody is connected."}`, `"name":"To the hoster","kind":"openvpn","status":"up"`,
			`{"name":"Old line","kind":"openvpn","status":"down","detail":"It is switched on, but doesn't run."}`, `"detail":"State: reconnecting"`,
			`{"name":"Phones / alex","kind":"wireguard","status":"up"`, `"name":"Phones / kim","kind":"wireguard","status":"down","detail"`, `"name":"Phones / sam","kind":"wireguard","status":"quiet"`,
		}},
	})
}

func TestAliasWithGaps(t *testing.T) {
	for want, row := range map[string]map[string]any{
		"an entry has no name":          {"type": "host", "enabled": "1"},
		"does not say whether it is on": {"name": "a", "type": "host"},
	} {
		sim, c, _, _ := start(t, 0, nil)
		sim.Answers["firewall/alias/search_item"] = []any{row}
		if got, err := call(t, c, "list_address_objects", `{}`); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want %q: %v %.200s", want, err, got)
		}
	}
}

// A missing right is named. For the VPNs the other kinds still come.
func TestMissingRightForLists(t *testing.T) {
	sim, c, _, _ := start(t, 0, nil)
	sim.Refused["firewall/alias/search_item"] = http.StatusForbidden
	if _, err := call(t, c, "list_address_objects", `{}`); err == nil || !strings.Contains(err.Error(), `HTTP 403: the user of the key needs the right "Firewall: Aliases"`) {
		t.Errorf("aliases: %v", err)
	}
	delete(sim.Refused, "firewall/alias/search_item")
	kinds := map[string]string{"ipsec/sessions/search_phase1": "Status: IPsec", "openvpn/service/search_sessions": "Status: OpenVPN", "wireguard/service/show": "VPN: WireGuard: Status"}
	for _, path := range slices.Sorted(maps.Keys(kinds)) {
		sim.Refused[path] = http.StatusForbidden
		got, err := call(t, c, "list_vpn_tunnels", `{}`)
		if len(sim.Refused) == 3 {
			if err == nil {
				t.Errorf("nothing could be read: %s", got)
			}
			break
		}
		if err != nil || !strings.Contains(got, kinds[path]) || !strings.Contains(got, "Phones / alex") {
			t.Errorf("%s: %s %v", path, got, err)
		}
	}
}

// Of a web address only the server is shown. The rest can hold a password or a key, however it is written.
func TestAliasFromTheWeb(t *testing.T) {
	const hidden, server = "(an entry that is not shown, because it can hold a password)", "https://lists.example.com/ (the rest is not shown)"
	for content, want := range map[string]string{
		"https://lists.example.com": "https://lists.example.com", "https://lists.example.com/": "https://lists.example.com",
		"https://lists.example.com/get?cat=1,2&key=canary": server, "https://bob:can,ary@lists.example.com/x": server, "https://bob:canary@lists.example.com/x": server,
		"https://lists.example.com/get;key=canary": server, "https://lists.example.com/get%3Fcode=canary": server, "https://lists.example.com/canary/list.txt": server, "https://lists.example.com/x#canary": server,
		"lists.example.com/get?key=canary": hidden, "bob:canary@lists.example.com/get": hidden, "https:/lists.example.com/get?id=canary": hidden, "ftp://lists.example.com/canary": hidden,
		"lists.example.com/canary,1": hidden, "lists.example.com/canary/list.txt": hidden, "lists.example.com/get;key=canary": hidden, "bob:can,ary@lists.example.com/x": hidden, "https://a b/canary": hidden, "bob:canary@lists.example.com": hidden, "bob:canary%40lists.example.com": hidden,
		"https://bob:4711/canary@lists.example.com/x": hidden, "https://bob:4711?canary@lists.example.com/x": hidden, "https://bob:4711#canary@lists.example.com/x": hidden, "https://canary1/canary2@lists.example.com/x": hidden, "https://canary1/canary2%40lists.example.com/x": hidden,
		"https://lists.example.com,canary/x": hidden, "https://[fe80::1%25canary]/x": hidden, "fe80::1%canary": hidden, "10.0.0.0/canary": hidden, "http://[2001:db8::1]:8080/canary": "http://[2001:db8::1]:8080/ (the rest is not shown)",
	} {
		for _, kind := range []string{"urltable", "url", "urljson", "external", "internal", "feed", "URL", "host", "network"} {
			sim, c, _, _ := start(t, 0, nil)
			sim.Answers["firewall/alias/search_item"] = []any{map[string]any{"name": "Web", "type": kind, "enabled": "1", "content": content}}
			got, err := call(t, c, "list_address_objects", `{}`)
			var page struct{ Items []struct{ Content []string } }
			if err != nil || json.Unmarshal([]byte(got), &page) != nil || !slices.Equal(page.Items[0].Content, []string{want}) {
				t.Errorf("%s %s: %v %s, want %q", kind, content, err, got, want)
			}
		}
	}
	// What OPNsense checks itself is shown as it is, and so is an address in every type.
	for _, q := range []struct {
		kind, content string
		want          []string
	}{
		{"authgroup", "staff,night shift", []string{"staff", "night shift"}},
		{"network", "2001:db8::/32\n!fe80::/10\n10.0.0.0/8\n2001:db8::1/ffff::ff\n10.0.0.1/0.0.255.255\n10.0.0.1-10.0.0.9\n__lan_network", []string{"2001:db8::/32", "!fe80::/10", "10.0.0.0/8", "2001:db8::1/ffff::ff", "10.0.0.1/0.0.255.255", "10.0.0.1-10.0.0.9", "__lan_network"}},
		{"host", "www.example.com\n!192.0.2.1\nbücher.example", []string{"www.example.com", "!192.0.2.1", "bücher.example"}},
		{"port", "80\n8000:8010\nWeb_ports", []string{"80", "8000:8010", "Web_ports"}}, {"mac", "00:53:00", []string{"00:53:00"}}, {"geoip", "CH\nAL", []string{"CH", "AL"}},
		{"asn", "64496", []string{"64496"}}, {"dynipv6host", "::1000", []string{"::1000"}}, {"networkgroup", "Servers", []string{"Servers"}},
		{"external", "192.0.2.1\n2001:db8::/32\ncanary", []string{"192.0.2.1", "2001:db8::/32", hidden}},
		// One entry that is no clean web address, and all web addresses of the alias are hidden.
		{"urltable", "https://bob:4711\ncanary@lists.example.com/x", []string{hidden, hidden}}, {"external", "https://canary1\n192.0.2.1\ncanary2@lists.example.com/x", []string{hidden, "192.0.2.1", hidden}},
		{"urltable", "https://bob:4711\ncanary%40lists.example.com", []string{hidden, hidden}}, {"url", "https://canary1\nhttps://lists.example.com/x@y", []string{hidden, hidden}},
		{"host", "https://lists.example.com/get?key=ab\ncanary\n192.0.2.1", []string{hidden, hidden, "192.0.2.1"}}, {"host", "www.example.com\nbob@example.com", []string{hidden, hidden}}, {"host", "192.0.2.1?1\ncanary", []string{hidden, hidden}}, {"host", "canary\n1#2", []string{hidden, hidden}}, {"host", "canary\n1%2", []string{hidden, hidden}}, {"host", "canary\n1=2", []string{hidden, hidden}}, {"host", "canary\n1&2", []string{hidden, hidden}}, {"host", "www.example.com\na;b", []string{"www.example.com", hidden}}, {"host", "canary\nlists.example.com/x", []string{hidden, hidden}},
		{"urltable", "https://a.example/x\nhttps://b.example", []string{"https://a.example/ (the rest is not shown)", "https://b.example"}}, {"external", "192.0.2.1\nhttps://b.example", []string{"192.0.2.1", "https://b.example"}},
		{"port", "80\nwhois++\nhttps", []string{"80", hidden, "https"}}, {"network", "Servers\n10.0.0.0/08", []string{"Servers", hidden}},
	} {
		sim, c, _, _ := start(t, 0, nil)
		sim.Answers["firewall/alias/search_item"] = []any{map[string]any{"name": "A", "type": q.kind, "enabled": "1", "content": q.content}}
		got, err := call(t, c, "list_address_objects", `{}`)
		var page struct{ Items []struct{ Content []string } }
		if err != nil || json.Unmarshal([]byte(got), &page) != nil || !slices.Equal(page.Items[0].Content, q.want) {
			t.Errorf("%s: %v %s, want %q", q.kind, err, got, q.want)
		}
	}
}

// OPNsense says nothing about a service that doesn't run. The answer does.
func TestStoppedVPN(t *testing.T) {
	const note = "It lists them only while the service runs, so there may be some that are stopped."
	for kinds, empty := range map[string][]string{"": nil, "for IPsec. ": {"ipsec/sessions/search_phase1"}, "for WireGuard. ": {"wireguard/service/show"}, "for IPsec and WireGuard. ": {"ipsec/sessions/search_phase1", "wireguard/service/show"}} {
		sim, c, _, _ := start(t, 0, nil)
		for _, path := range empty {
			sim.Answers[path] = []any{}
		}
		if got, err := call(t, c, "list_vpn_tunnels", `{}`); err != nil || strings.Contains(got, note) != (kinds != "") || !strings.Contains(got, kinds) {
			t.Errorf("%q: %v %s", kinds, err, got)
		}
	}
	// Somebody may have only an IPv6 address in the VPN. And a client whose connection OPNsense can't
	// ask about has no name.
	sim, c, _, _ := start(t, 0, nil)
	sim.Answers["openvpn/service/search_sessions"] = []any{map[string]any{"id": "7", "type": "server", "description": "", "status": "failed"},
		map[string]any{"id": "8_x", "type": "server", "description": "Six", "status": "ok", "is_client": true, "common_name": "kim", "virtual_address": "", "virtual_ipv6_address": "fd00::6",
			"real_address": "198.51.100.78:1194", "connected_since": "2026-12-24 08:00:00", "bytes_received": "1", "bytes_sent": "2"}}
	if got, err := call(t, c, "list_vpn_tunnels", `{}`); err != nil || !strings.Contains(got, `{"name":"OpenVPN 7","kind":"openvpn","status":"down"`) || !strings.Contains(got, `{"name":"Six","kind":"openvpn","status":"up"`) {
		t.Errorf("without a name: %v %s", err, got)
	}
}

// An instance of WireGuard shows when it is down, and when it has no peer.
func TestInstanceOfWireGuard(t *testing.T) {
	instance := func(name, state string) any {
		return map[string]any{"type": "interface", "name": name, "ifname": name, "status": state, "peer-status": "offline"}
	}
	sim, c, _, _ := start(t, 0, nil)
	sim.Answers["wireguard/service/show"] = []any{map[string]any{"type": "peer", "name": "kim", "ifname": "Phones", "peer-status": "online"}, instance("Phones", "up"), instance("Old", "down"), instance("New", "up"), instance("Off", "down"),
		map[string]any{"type": "peer", "name": "sam", "ifname": "Off", "peer-status": "offline"}}
	got, err := call(t, c, "list_vpn_tunnels", `{}`)
	for _, want := range []string{`{"name":"Old","kind":"wireguard","status":"down"`, `{"name":"New","kind":"wireguard","status":"waiting"`, `{"name":"Off","kind":"wireguard","status":"down"`, `{"name":"Off / sam","kind":"wireguard","status":"down"`, `{"name":"Phones / kim","kind":"wireguard","status":"up"`} {
		if err != nil || !strings.Contains(got, want) {
			t.Errorf("%s is missing: %v %s", want, err, got)
		}
	}
	if strings.Contains(got, `"name":"Phones"`) {
		t.Errorf("an instance with a peer stands there twice: %s", got)
	}
}

// Also an entry that is not shown any more says something about the others.
func TestLongAliasFromTheWeb(t *testing.T) {
	sim, c, _, _ := start(t, 0, nil)
	sim.Answers["firewall/alias/search_item"] = []any{map[string]any{"name": "Long", "type": "urltable", "enabled": "1", "content": "https://canary\n" + strings.Repeat("192.0.2.1\n", 250) + "x@lists.example.com"}}
	if got, err := call(t, c, "list_address_objects", `{}`); err != nil || strings.Contains(got, "canary") || !strings.Contains(got, `"more_content":52`) {
		t.Errorf("%v %s", err, got)
	}
	sim.Answers["firewall/alias/search_item"] = []any{map[string]any{"name": "Long", "type": "host", "enabled": "1", "content": "canary\n" + strings.Repeat("192.0.2.1\n", 250) + "x@lists.example.com"}}
	if got, err := call(t, c, "list_address_objects", `{}`); err != nil || strings.Contains(got, "canary") || !strings.Contains(got, `"more_content":52`) {
		t.Errorf("names: %v %s", err, got)
	}
}

func TestLongAlias(t *testing.T) {
	sim, c, _, _ := start(t, 0, nil)
	sim.Answers["firewall/alias/search_item"] = []any{map[string]any{"name": "Long", "type": "host", "enabled": "1", "content": strings.Repeat("192.0.2.1\n", 250) + "https://a b"}}
	got, err := call(t, c, "list_address_objects", `{}`)
	if err != nil || strings.Count(got, "192.0.2.1") != 200 || !strings.Contains(got, `"more_content":51`) {
		t.Errorf("%v %s", err, got)
	}
}

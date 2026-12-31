// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package unifi_test

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/connectors/unifi"
	mock "github.com/besfort-ai/besfort/mock/unifi"
)

func TestClientsAndWiFis(t *testing.T) {
	sim, c, _, _ := start(t, nil)
	// UniFi doesn't send a password in this list. If it ever does, it stays in the relay.
	sim.Answers[office+"wifi/broadcasts"].(list)[0].(object)["securityConfiguration"].(object)["passphrase"] = "not-asked-for-2"
	for _, q := range []struct{ tool, args, want string }{
		{"list_connected_clients", `{"site":"Office"}`, `"items":[{"name":"printer-1","site":"Office","connection":"wired","address":"10.10.0.20","mac_address":"00:53:00:00:02:01","connected_to":"Switch cellar","connected_since":"2026-12-20T07:30:00Z"},` +
			`{"name":"Anna's phone","site":"Office","connection":"wireless","address":"10.10.0.21","mac_address":"00:53:00:00:02:02","connected_to":"AP meeting room","connected_since":"2026-12-25T09:00:00Z"},` +
			`{"name":"ben","site":"Office","connection":"vpn","address":"10.99.0.2","connected_since":"2026-12-25T09:30:00Z"}],"more":false}`},
		{"list_connected_clients", `{"search":"PRINTER"}`, `"total":1,"offset":0,"items":[{"name":"printer-1",`},
		{"list_connected_clients", `{"search":"10.99.0"}`, `"total":1,"offset":0,"items":[{"name":"ben",`},
		{"list_connected_clients", `{"search":"02:02"}`, `"total":1,"offset":0,"items":[{"name":"Anna's phone",`},
		{"list_connected_clients", `{"search":"meeting ROOM"}`, `"total":1,"offset":0,"items":[{"name":"Anna's phone",`},
		{"list_connected_clients", `{"search":"nobody"}`, `"total":0,"offset":0,"items":[],"more":false,"notes":["Clients that don't fit`},
		{"list_wifi_networks", `{}`, `"items":[{"name":"Office","site":"Office","enabled":true,"protection":"WPA2 or WPA3 with a password","network_of_the_access_point":true,"bands":["2.4 GHz","5 GHz"]},` +
			`{"name":"Guests","site":"Office","enabled":true,"protection":"none: no password is needed","networks":["Guests"],"hotspot":"captive portal","bands":["2.4 GHz","5 GHz"]},` +
			`{"name":"Shop","site":"Shop","enabled":true,"protection":"WPA2 with a password","networks":["Default"],"network_of_the_access_point":true,"only_some_access_points":true,"bands":["2.4 GHz","5 GHz"]}]`},
	} {
		got, err := call(t, c, q.tool, q.args)
		if err != nil || !strings.Contains(got, q.want) || strings.Contains(got, "not-asked-for") {
			t.Errorf("%s %s: %v\n%s\nwant %s", q.tool, q.args, err, got, q.want)
		}
	}
	// Nobody finds a name that the relay hides, so nobody can guess it either.
	sim.Answers[shop+"clients"] = list{object{"id": mock.ID(24), "name": "password=Hunter2-zebra", "type": "WIRED", "uplinkDeviceId": mock.ID(14)}}
	if got, err := call(t, c, "list_connected_clients", `{"search":"zebra"}`); err != nil || !strings.Contains(got, `"total":0,`) {
		t.Errorf("a hidden name: %v %s", err, got)
	}
	sim.Answers[shop+"clients"].(list)[0].(object)["type"], sim.Answers[shop+"clients"].(list)[0].(object)["uplinkDeviceId"] = "BLUETOOTH_5", mock.ID(999)
	if got, err := call(t, c, "list_connected_clients", `{"site":"Shop"}`); err != nil || !strings.Contains(got, `"connection":"bluetooth 5","connected_to_not_known":true}`) {
		t.Errorf("a new kind, and a switch that isn't there: %v %s", err, got)
	}
}

// The devices of guests are in the list, so the answer says which ones they are.
func TestGuests(t *testing.T) {
	sim, c, _, _ := start(t, nil)
	sim.Answers[shop+"clients"] = list{object{"id": mock.ID(24), "name": "visitor", "type": "WIRELESS", "access": object{"type": "GUEST"}}, object{"id": mock.ID(25), "name": "till", "type": "WIRED", "access": object{"type": "DEFAULT"}}}
	if got, err := call(t, c, "list_connected_clients", `{"site":"Shop"}`); err != nil || !strings.Contains(got, `{"name":"visitor","site":"Shop","connection":"wireless","guest":true}`) || !strings.Contains(got, `{"name":"till","site":"Shop","connection":"wired"}`) {
		t.Errorf("%v %s", err, got)
	}
}

// Two switches with one name are told apart, and a search says when it can't know what is behind a switch.
func TestSwitchesWithOneName(t *testing.T) {
	sim, c, _, _ := start(t, nil)
	sim.Answers["sites"] = sim.Answers["sites"].(list)[:1]
	var devices, clients list
	for n, name := range []string{"Floor", "Floor", "", "Cellar", "Floor"} {
		one := object{"id": mock.ID(50 + n), "name": name, "model": "USW", "state": "ONLINE", "firmwareUpdatable": false, "supported": true, "features": list{"switching"}}
		if n != 2 {
			one["ipAddress"] = fmt.Sprintf("192.0.2.%d", n)
		}
		if n < 2 {
			one["macAddress"] = fmt.Sprintf("00:53:00:00:00:%02x", n)
		}
		devices = append(devices, one)
	}
	for n := range 6 { // nobody lists the switch of the last one
		clients = append(clients, object{"id": mock.ID(60 + n), "name": fmt.Sprintf("pc%d", n), "type": "WIRED", "uplinkDeviceId": mock.ID(50 + n)})
	}
	sim.Answers[office+"devices"], sim.Answers[office+"clients"] = devices, append(clients, object{"id": mock.ID(66), "name": "pc6", "type": "VPN"})
	const hint = `"notes":["Clients that don't fit, and where UniFi doesn't say the name of the switch or access point: 1. If you looked for one of those, they can be behind it."]`
	for args, want := range map[string]string{
		`{}`: `"items":[{"name":"pc0","connection":"wired","connected_to":"Floor (00:53:00:00:00:00)"},{"name":"pc1","connection":"wired","connected_to":"Floor (00:53:00:00:00:01)"},` +
			`{"name":"pc2","connection":"wired","connected_to":"(address not known)"},{"name":"pc3","connection":"wired","connected_to":"Cellar"},{"name":"pc4","connection":"wired","connected_to":"Floor (192.0.2.4)"},` +
			`{"name":"pc5","connection":"wired","connected_to_not_known":true},{"name":"pc6","connection":"vpn"}],"more":false}`,
		`{"search":"cellar"}`: `"total":1,"offset":0,"items":[{"name":"pc3","connection":"wired","connected_to":"Cellar"}],"more":false,` + hint,
		`{"search":"pc5"}`:    `"total":1,"offset":0,"items":[{"name":"pc5","connection":"wired","connected_to_not_known":true}],"more":false}`,
		`{"search":"attic"}`:  `"total":0,"offset":0,"items":[],"more":false,` + hint,
	} {
		if got, err := call(t, c, "list_connected_clients", args); err != nil || !strings.Contains(got, want) {
			t.Errorf("%s: %v %s", args, err, got)
		}
	}
}

// Two passwords can lead to two networks that have the same name, or none.
func TestNetworksWithOneName(t *testing.T) {
	sim, c, _, _ := start(t, nil)
	sim.Answers["sites"] = sim.Answers["sites"].(list)[:1]
	var networks, leads list
	for n, name := range []string{"Guests", "Guests", "", "Shop"} {
		networks = append(networks, object{"id": mock.ID(50 + n), "name": name, "vlanId": 20 + n, "enabled": true})
		leads = append(leads, object{"type": "SPECIFIC", "networkId": mock.ID(50 + n)})
	}
	sim.Answers[office+"networks"] = networks
	sim.Answers[office+"wifi/broadcasts"] = list{object{"id": mock.ID(41), "name": "W", "enabled": true, "securityConfiguration": object{"type": "WPA2_PERSONAL", "presharedKeyNetworkIds": append(leads, leads[0])}}}
	if got, err := call(t, c, "list_wifi_networks", `{}`); err != nil || !strings.Contains(got, `"networks":["Guests (VLAN 20)","Guests (VLAN 21)","(VLAN 22)","Shop"]}`) {
		t.Errorf("%v %s", err, got)
	}
}

// Where a WiFi leads is said exactly, or it is not known.
func TestWhereAWiFiLeads(t *testing.T) {
	sim, c, _, _ := start(t, nil)
	sim.Answers["sites"] = sim.Answers["sites"].(list)[:1]
	native, guests, gone := object{"type": "NATIVE"}, object{"type": "SPECIFIC", "networkId": mock.ID(32)}, object{"type": "SPECIFIC", "networkId": mock.ID(999)}
	const own, unknown = `"network_of_the_access_point":true`, `"network_not_known":true`
	for name, q := range map[string]struct {
		network any
		each    list // for each password
		want    string
	}{
		"its own":                         {native, nil, own},
		"another one":                     {guests, nil, `"networks":["Guests"]`},
		"one that isn't in the list":      {gone, nil, unknown},
		"a new kind":                      {object{"type": "ROAMING", "networkId": mock.ID(32)}, nil, unknown},
		"without a kind":                  {object{"networkId": mock.ID(32)}, nil, unknown},
		"nothing":                         {nil, nil, unknown},
		"no passwords either":             {nil, list{}, unknown},
		"two passwords":                   {nil, list{guests, native}, `"networks":["Guests"],` + own},
		"two passwords, one for nobody":   {nil, list{guests, gone}, `"networks":["Guests"],` + unknown},
		"two passwords for the same one":  {nil, list{guests, guests}, `"networks":["Guests"]`},
		"one for all, and one of its own": {native, list{guests}, `"networks":["Guests"],` + own},
	} {
		sim.Answers[office+"wifi/broadcasts"] = list{object{"id": mock.ID(41), "name": "W", "enabled": true, "network": q.network, "securityConfiguration": object{"type": "WPA2_PERSONAL", "presharedKeyNetworkIds": q.each}}}
		if got, err := call(t, c, "list_wifi_networks", `{}`); err != nil || !strings.Contains(got, `"protection":"WPA2 with a password",`+q.want+`}]`) {
			t.Errorf("%s: %v %s", name, err, got)
		}
	}
	for kind, want := range map[string]string{
		"OPEN": "none: no password is needed", "WPA2_PERSONAL": "WPA2 with a password", "WPA3_PERSONAL": "WPA3 with a password", "WPA2_WPA3_PERSONAL": "WPA2 or WPA3 with a password", "WPA9": "not known", "open": "not known",
		"WPA2_ENTERPRISE": "WPA2 with an account for each person", "WPA3_ENTERPRISE": "WPA3 with an account for each person", "WPA2_WPA3_ENTERPRISE": "WPA2 or WPA3 with an account for each person",
	} {
		sim.Answers[office+"wifi/broadcasts"] = list{object{"id": mock.ID(41), "name": "W", "enabled": false, "network": native, "securityConfiguration": object{"type": kind}, "hotspotConfiguration": object{"type": "NEW_KIND"}}}
		if got, err := call(t, c, "list_wifi_networks", `{}`); err != nil || !strings.Contains(got, `"enabled":false,"protection":"`+want+`",`) || !strings.Contains(got, `"hotspot":"new kind"`) {
			t.Errorf("%s: %v %s", kind, err, got)
		}
	}
}

// Network 11.1.65 sent a hotspot without its kind, and no such field for a WiFi without a hotspot.
func TestHotspotWithoutAKind(t *testing.T) {
	sim, c, _, _ := start(t, nil)
	sim.Answers[office+"wifi/broadcasts"] = list{object{"id": mock.ID(41), "name": "W", "enabled": true, "network": object{"type": "NATIVE"}, "securityConfiguration": object{"type": "WPA2_PERSONAL"}, "hotspotConfiguration": object{}}}
	if got, err := call(t, c, "list_wifi_networks", `{}`); err != nil || !strings.Contains(got, `"hotspot":"on, and UniFi doesn't name its kind"`) {
		t.Errorf("%v %s", err, got)
	}
}

// A second list that is behind the first one counts as much: an error in it is one, and a change is said.
func TestTheListBehind(t *testing.T) {
	for tool, behind := range map[string]string{"list_wifi_networks": office + "networks", "list_connected_clients": office + "devices"} {
		sim, c, _, _ := start(t, nil)
		sim.Refused[behind] = 403
		if got, err := call(t, c, tool, `{}`); err == nil || !strings.Contains(err.Error(), "HTTP 403") {
			t.Errorf("%s without %s: %v %s", tool, behind, err, got)
		}
		// The list in the background changes in each moment, so there is no whole one.
		sim, n := mock.New("right"), 0
		var all list
		for n := range 260 {
			all = append(all, object{"id": mock.ID(2000 + n), "name": fmt.Sprintf("Thing %d", n), "state": "ONLINE", "firmwareUpdatable": false, "vlanId": n + 1, "enabled": true})
		}
		sim.Answers[behind] = all
		_, c, _, _ = start(t, func(w http.ResponseWriter, r *http.Request) {
			sim.ServeHTTP(w, r)
			if strings.HasSuffix(r.URL.Path, "/v1/"+behind) {
				n++
				sim.Answers[behind] = all[n%2:]
			}
		})
		if got, err := call(t, c, tool, `{}`); err == nil || !strings.Contains(err.Error(), "the list changed while the relay read it. Ask again") {
			t.Errorf("%s: %v %.300s", tool, err, got)
		}
	}
	for tool, bad := range map[string]object{"list_connected_clients": {"id": mock.ID(1), "name": "a"}, "list_wifi_networks": {"id": mock.ID(1), "name": "a", "enabled": true}} {
		sim, c, _, _ := start(t, nil)
		sim.Answers[office+"clients"], sim.Answers[office+"wifi/broadcasts"] = list{bad}, list{bad}
		if got, err := call(t, c, tool, `{}`); !errors.Is(err, unifi.ErrIncomplete) {
			t.Errorf("%s: %s %v", tool, got, err)
		}
	}
}

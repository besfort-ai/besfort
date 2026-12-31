// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate_test

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/connectors/fortigate"
)

// The review asks about an interface that looks like a line to the internet, but has another role.
func TestInterfaceThatLooksLikeALine(t *testing.T) {
	t.Parallel()
	const ordinary = "FGT-002 FGT-003 FGT-005 FGT-010 FGT-011"
	const public = `"ip":"203.0.113.5 255.255.255.248"`
	for name, x := range map[string]struct {
		more string // fields of port5
		says string // what stands behind its name, nothing when nobody asks
		only string // the checks that ask, when it isn't all of them
	}{
		"a public address":            {more: public, says: "a public address"},
		"role LAN":                    {more: public + `,"role":"lan"`, says: "a public address"},
		"role DMZ":                    {more: public + `,"role":"dmz"`, says: "a public address"},
		"role WAN":                    {more: public + `,"role":"wan"`},
		"role left out":               {more: public + `,"role":null`},
		"switched off":                {more: public + `,"status":"down"`},
		"PPPoE":                       {more: `"mode":"pppoe","ip":"0.0.0.0 0.0.0.0"`, says: "PPPoE"},
		"PPPoE and its address":       {more: `"mode":"pppoe",` + public, says: "PPPoE"},
		"DHCP":                        {more: `"mode":"dhcp","ip":"0.0.0.0 0.0.0.0"`},
		"DHCP and a public address":   {more: `"mode":"dhcp",` + public, says: "a public address"},
		"no address":                  {more: `"ip":"0.0.0.0 0.0.0.0"`},
		"a private address":           {more: `"ip":"10.1.2.3 255.255.255.0"`},
		"172.16":                      {more: `"ip":"172.16.0.1 255.255.255.0"`},
		"right behind 172.16/12":      {more: `"ip":"172.32.0.1 255.255.255.0"`, says: "a public address"},
		"192.168":                     {more: `"ip":"192.168.1.99 255.255.255.0"`},
		"shared by a provider":        {more: `"ip":"100.64.0.1 255.255.255.0"`},
		"right behind 100.64/10":      {more: `"ip":"100.128.0.1 255.255.255.0"`, says: "a public address"},
		"link-local":                  {more: `"ip":"169.254.1.1 255.255.255.0"`},
		"for speed tests":             {more: `"ip":"198.19.0.1 255.255.255.0"`},
		"kept for later":              {more: `"ip":"240.0.0.1 255.255.255.0"`},
		"this network":                {more: `"ip":"0.1.2.3 255.255.255.0"`},
		"kept for protocols":          {more: `"ip":"192.0.0.1 255.255.255.0"`},
		"what":                        {more: `"ip":"what"`},
		"a public second address":     {more: `"ip":"10.1.2.3 255.255.255.0","secondary-IP":"enable","secondaryip":[{"ip":"10.9.9.9 255.255.255.0"},{"ip":"203.0.113.9 255.255.255.255"}]`, says: "a public address"},
		"a second address not in use": {more: `"ip":"10.1.2.3 255.255.255.0","secondary-IP":"disable","secondaryip":[{"ip":"203.0.113.9 255.255.255.255"}]`},
		"a VLAN":                      {more: `"type":"vlan",` + public, says: "a public address"},
		"a tunnel":                    {more: `"type":"tunnel",` + public},
		"a loopback":                  {more: `"type":"loopback",` + public},
		"between two VDOMs":           {more: `"type":"vdom-link",` + public},
		"in the zone of SD-WAN":       {more: `"name":"port6",` + public, says: "a public address", only: "FGT-010"},
	} {
		conn, m := lab(t, time.Now())
		port := map[string]any{}
		for _, s := range []string{`{"name":"port5","type":"physical","role":"undefined","status":"up","mode":"static","ip":"10.0.0.1 255.255.255.0","allowaccess":"ping"}`, "{" + x.more + "}"} {
			if err := json.Unmarshal([]byte(s), &port); err != nil {
				t.Fatal(name, err)
			}
		}
		if err := errors.Join(m.SetResults(fortigate.PathInterfaces, []any{json.RawMessage(`{"name":"wan1","type":"physical","role":"wan","status":"up","mode":"static","ip":"203.0.113.1 255.255.255.0","allowaccess":"ping"}`), port}),
			m.SetResults(fortigate.PathZones, raw(`{"name":"Lines","interface":[{"interface-name":"port5"}]}`)),
			m.SetResults(fortigate.PathSDWAN, json.RawMessage(`{"zone":[{"name":"virtual-wan-link"}],"members":[{"interface":"port6","zone":"virtual-wan-link"}]}`))); err != nil {
			t.Fatal(err)
		}
		want := x.only
		if want == "" && x.says != "" {
			want = ordinary
		}
		if asked, reason := asksAbout(t, conn, port["name"].(string)); asked != want || want != "" && !strings.Contains(reason, port["name"].(string)+" with "+x.says+". A public address or PPPoE often") {
			t.Errorf("%s: %q ask, want %q with %q: %s", name, asked, want, x.says, reason)
		}
	}
}

// asksAbout says which checks ask about the role of an interface, and with which words.
func asksAbout(t *testing.T, conn *fortigate.Connector, name string) (ids, reason string) {
	t.Helper()
	d, _ := conn.Device("")
	rep, err := conn.Review(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}
	var asked []string
	for _, g := range rep.NotChecked {
		if _, after, found := strings.Cut(g.Reason, "Not judged: interface"); found && strings.Contains(after, name) && strings.Contains(after, "give the interface this role") {
			asked, reason = append(asked, g.ID), g.Reason
		}
	}
	slices.Sort(asked)
	return strings.Join(asked, " "), reason
}

// When no interface has the role WAN, the question says which one may need it.
func TestInterfaceThatLooksLikeTheOnlyLine(t *testing.T) {
	t.Parallel()
	conn, m := lab(t, time.Now())
	var ports []json.RawMessage
	for _, p := range []string{"port1", "port2", "port3", "port4", "port5", "port6"} {
		ports = append(ports, json.RawMessage(`{"name":"`+p+`","type":"physical","role":"lan","status":"up","mode":"static","ip":"203.0.113.5 255.255.255.248","allowaccess":"ping"}`))
	}
	for _, list := range [][]json.RawMessage{ports[:1], ports[:2], ports} {
		if err := errors.Join(m.SetResults(fortigate.PathInterfaces, list), m.SetResults(fortigate.PathZones, raw())); err != nil {
			t.Fatal(err)
		}
		asked, reason := asksAbout(t, conn, "port1")
		want := map[int]string{1: "interface port1 with a public address.", 2: "interfaces port1 with a public address, port2 with a public address.", 6: "interfaces port1, port2, port3, port4, port5, port6."}[len(list)]
		if asked != "FGT-002 FGT-003 FGT-005 FGT-010 FGT-011" || !strings.Contains(reason, want) || !strings.Contains(reason, "No interface has the role WAN.") {
			t.Errorf("%d interfaces: %q ask, want %q: %s", len(list), asked, want, reason)
		}
	}
}

// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate_test

import (
	"cmp"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/connectors/fortigate"
	"github.com/besfort-ai/besfort/internal/devicetls"
	"github.com/besfort-ai/besfort/mock/fortios"
	"github.com/besfort-ai/besfort/pkg/link"
)

type object = map[string]any

// explained is the answer in short: the status, and each step with its result.
func explained(r *fortigate.TunnelReport) string {
	out := r.Status
	for _, s := range r.Steps {
		out += ", " + s.Step + " " + s.Result
	}
	return out
}

func explain(t *testing.T, conn *fortigate.Connector, tunnel string) (*fortigate.TunnelReport, error) {
	t.Helper()
	args, _ := json.Marshal(fortigate.TunnelArgs{Tunnel: tunnel})
	got, err := toolByName(t, conn, "explain_vpn_tunnel").Call(t.Context(), args)
	if err != nil {
		return nil, err
	}
	return got.(*fortigate.TunnelReport), nil
}

func TestExplainTunnel(t *testing.T) {
	t.Parallel()
	p1 := func(more object) object {
		o := object{"name": "vpn", "type": "static", "interface": "wan", "ike-version": "1", "mode": "aggressive", "authmethod": "psk", "remote-gw": "192.0.2.50", "remotegw-ddns": "", "ip-version": "4", "aggregate-member": "disable", "proposal": "aes256-sha256 aes128-sha1", "dhgrp": "14 5", "psksecret": "made-up-key-of-the-tunnel"}
		for k, v := range more {
			o[k] = v
		}
		return o
	}
	p2 := func(name string, more object) object {
		o := object{"name": name, "phase1name": "vpn", "proposal": "aes256-sha256", "pfs": "enable", "dhgrp": "14", "src-addr-type": "subnet", "src-subnet": "10.0.1.0 255.255.255.0", "dst-addr-type": "subnet", "dst-subnet": "0.0.0.0 0.0.0.0"}
		for k, v := range more {
			o[k] = v
		}
		return o
	}
	pair := func(name, status string) object { return object{"p2name": name, "status": status} }
	runs := func(name string, in, out int, pairs ...object) object {
		return object{"name": name, "rgwy": "192.0.2.50", "incoming_bytes": in, "outgoing_bytes": out, "proxyid": pairs}
	}
	iface := func(name string, more object) object {
		o := object{"name": name, "vdom": "root", "status": "up", "mode": "static", "ip": "198.51.100.1 255.255.255.0", "type": "physical"}
		for k, v := range more {
			o[k] = v
		}
		return o
	}
	rule := func(id int, from, to string, more object) object {
		o := object{"policyid": id, "status": "enable", "action": "accept", "srcintf": []object{{"name": from}}, "dstintf": []object{{"name": to}}}
		for k, v := range more {
			o[k] = v
		}
		return o
	}
	both := []object{rule(1, "lan", "vpn", nil), rule(2, "vpn", "lan", nil)}
	ports := []object{iface("wan", nil), iface("lan", nil), iface("vpn", object{"type": "tunnel", "ip": "0.0.0.0 0.0.0.0"})}
	const good = "settings fine, interfaces fine, rules fine, rules fine, connection "
	for name, c := range map[string]struct {
		first, second, runs, ports, rules, zones []object
		want, next                               string
		hidden, says, ask                        string
		left                                     map[string][]string // fields that the FortiGate leaves out
		sdwan                                    object
	}{
		"up":                              {runs: []object{runs("vpn", 5, 5, pair("a", "up"))}, want: "up, " + good + "fine", next: "The VPN itself stands."},
		"down":                            {runs: []object{runs("vpn", 0, 0, pair("a", "down"))}, want: "down, " + good + "not known", next: "First send something"},
		"partly":                          {second: []object{p2("a", nil), p2("b", nil)}, runs: []object{runs("vpn", 5, 5, pair("a", "up"), pair("b", "down"))}, want: "partly up, " + good + "not known", next: "First send something through the tunnel, such as a ping to a computer on the other side, and ask again: a FortiGate usually builds it up only then. Only some networks"},
		"nothing back":                    {runs: []object{runs("vpn", 0, 9, pair("a", "up"))}, want: "up, " + good + "not known", next: "Ask again in some minutes."},
		"nothing at all":                  {runs: []object{runs("vpn", 0, 0, pair("a", "up"))}, want: "up, " + good + "fine", next: "The VPN itself stands."},
		"not said":                        {runs: []object{{"name": "vpn", "rgwy": "192.0.2.50", "proxyid": []object{{"p2name": "a"}}}}, want: "unknown, " + good + "not known", next: "The relay can't say more."},
		"does not run":                    {want: "unknown, " + good + "not known", next: "The relay can't say more."},
		"no phase 2":                      {second: []object{p2("x", object{"phase1name": "other"})}, runs: []object{runs("vpn", 0, 0)}, want: "unknown, settings problem, interfaces fine, rules fine, rules fine, connection not known", next: "Repair what steps calls a problem first."},
		"way out off":                     {ports: []object{iface("wan", object{"status": "down"}), ports[2]}, runs: []object{runs("vpn", 0, 0, pair("a", "down"))}, want: "down, settings fine, interfaces problem, rules fine, rules fine, connection not known", next: "Repair"},
		"no address":                      {ports: []object{iface("wan", object{"ip": "0.0.0.0 0.0.0.0"}), ports[2]}, runs: []object{runs("vpn", 0, 0, pair("a", "down"))}, want: "down, settings fine, interfaces problem, rules fine, rules fine, connection not known", next: "Repair"},
		"address by DHCP":                 {ports: []object{iface("wan", object{"ip": "0.0.0.0 0.0.0.0", "mode": "dhcp"}), ports[2]}, runs: []object{runs("vpn", 5, 5, pair("a", "up"))}, want: "up, " + good + "fine", next: "The VPN"},
		"tunnel off":                      {ports: []object{ports[0], iface("vpn", object{"status": "down"})}, runs: []object{runs("vpn", 0, 0, pair("a", "down"))}, want: "down, settings fine, interfaces problem, interfaces fine, rules fine, rules fine, connection not known", next: "Repair"},
		"unknown way out":                 {ports: ports[1:], runs: []object{runs("vpn", 5, 5, pair("a", "up"))}, want: "up, settings fine, interfaces not known, rules fine, rules fine, connection fine", next: "The VPN"},
		"no rule in":                      {rules: []object{rule(1, "vpn", "lan", nil), rule(2, "lan", "vpn", object{"status": "disable"}), rule(3, "lan", "vpn", object{"action": "deny"})}, runs: []object{runs("vpn", 5, 5, pair("a", "up"))}, want: "up, settings fine, interfaces fine, rules problem, rules fine, connection fine", next: "The VPN", says: "lets traffic into the tunnel"},
		"no rule at all":                  {rules: []object{rule(1, "lan", "wan", nil)}, runs: []object{runs("vpn", 0, 0, pair("a", "down"))}, want: "down, settings fine, interfaces fine, rules problem, rules problem, connection not known", next: "Make the rules for this tunnel first."},
		"rules not sent":                  {rules: []object{{"policyid": 1, "status": "enable", "action": "accept"}}, runs: []object{runs("vpn", 0, 0, pair("a", "down"))}, want: "down, settings fine, interfaces fine, rules not known, rules not known, connection not known", next: "First send something"},
		"no rule out":                     {rules: both[:1], runs: []object{runs("vpn", 5, 5, pair("a", "up"))}, want: "up, settings fine, interfaces fine, rules fine, rules problem, connection fine", next: "The VPN"},
		"by any and zone":                 {rules: []object{rule(1, "any", "far", nil)}, zones: []object{{"name": "far", "interface": []object{{"interface-name": "vpn"}}}}, runs: []object{runs("vpn", 5, 5, pair("a", "up"))}, want: "up, " + good + "fine", next: "The VPN"},
		"by SD-WAN zone":                  {rules: []object{rule(1, "overlay", "overlay", nil)}, sdwan: object{"zone": []object{{"name": "overlay"}}, "members": []object{{"interface": "vpn", "zone": "overlay"}}}, runs: []object{runs("vpn", 5, 5, pair("a", "up"))}, want: "up, " + good + "fine", next: "The VPN"},
		"zones not read":                  {rules: []object{rule(1, "overlay", "lan", nil)}, hidden: fortigate.PathSDWAN, runs: []object{runs("vpn", 5, 5, pair("a", "up"))}, want: "up, settings fine, interfaces fine, rules not known, rules not known, connection fine", next: "The VPN"},
		"dialed in":                       {first: []object{p1(object{"type": "dynamic", "remote-gw": "0.0.0.0"}), p1(object{"name": "vpn_3"})}, says: "right now 2 of them are connected", runs: []object{runs("vpn_0", 5, 5, pair("a", "up")), runs("vpn_12", 5, 5, pair("a", "up")), runs("vpn_x", 5, 5, pair("a", "up")), runs("vpn_3", 5, 5, pair("a", "up"))}, want: "unknown, " + good + "fine", next: "The VPN itself stands."},
		"nobody dials in":                 {first: []object{p1(object{"type": "dynamic", "remote-gw": "0.0.0.0"})}, want: "unknown, " + good + "not known", next: "Look at the other side, which has to begin"},
		"no right":                        {hidden: fortigate.PathVPNPhase1, runs: []object{runs("vpn", 0, 0, pair("a", "down"))}, want: "down, settings not known, interfaces not known, rules fine, rules fine, connection not known", next: "First send something"},
		"no networks":                     {hidden: fortigate.PathVPNPhase2, runs: []object{runs("vpn", 0, 0, pair("a", "down"))}, want: "down, settings not known, interfaces fine, rules fine, rules fine, connection not known", next: "First send something"},
		"old form":                        {first: []object{}, second: []object{}, runs: []object{runs("vpn", 0, 0, pair("a", "down"))}, want: "down, settings not known, interfaces not known, rules fine, rules fine, connection not known", next: "First send something"},
		"old form, a rule of its own":     {first: []object{}, second: []object{}, rules: []object{rule(1, "lan", "wan", object{"action": "ipsec"})}, runs: []object{runs("vpn", 0, 0, pair("a", "down"))}, want: "down, settings not known, interfaces not known, rules not known, rules not known, connection not known", next: "First send something"},
		"in an aggregate":                 {first: []object{p1(object{"aggregate-member": "enable"})}, rules: []object{rule(1, "lan", "wan", nil)}, runs: []object{runs("vpn", 0, 0, pair("a", "down"))}, want: "down, settings fine, interfaces fine, rules not known, rules not known, connection not known", next: "First send something"},
		"action not sent":                 {rules: []object{rule(1, "lan", "vpn", object{"action": ""}), rule(2, "lan", "wan", nil)}, left: map[string][]string{fortigate.PathPolicies: {"action"}}, runs: []object{runs("vpn", 0, 0, pair("a", "down"))}, want: "down, settings fine, interfaces fine, rules not known, rules not known, connection not known", next: "First send something"},
		"a name not sent":                 {rules: []object{rule(1, "lan", "wan", object{"dstintf": []object{{"name": "wan"}, {}}})}, runs: []object{runs("vpn", 0, 0, pair("a", "down"))}, want: "down, settings fine, interfaces fine, rules not known, rules not known, connection not known", next: "First send something"},
		"rules off or deny":               {rules: []object{rule(1, "lan", "vpn", object{"status": "disable"}), rule(2, "vpn", "lan", object{"action": "deny"})}, runs: []object{runs("vpn", 0, 0, pair("a", "down"))}, want: "down, settings fine, interfaces fine, rules problem, rules problem, connection not known", next: "Look at the rules for this tunnel first"},
		"deny for all":                    {rules: []object{rule(1, "any", "any", object{"action": "deny"})}, runs: []object{runs("vpn", 0, 0, pair("a", "down"))}, want: "down, settings fine, interfaces fine, rules problem, rules problem, connection not known", next: "Make the rules for this tunnel first."},
		"up without rules":                {rules: []object{rule(1, "lan", "wan", nil)}, runs: []object{runs("vpn", 5, 5, pair("a", "up"))}, want: "up, settings fine, interfaces fine, rules problem, rules problem, connection fine", next: "The VPN itself stands."},
		"dialed in, down":                 {first: []object{p1(object{"type": "dynamic"})}, says: "no fixed one", runs: []object{runs("vpn", 0, 0), runs("vpn_0", 5, 5, pair("a", "down"))}, want: "unknown, " + good + "not known", next: "Look at the other side, which has to begin"},
		"dialed in, one quiet":            {first: []object{p1(object{"type": "dynamic"})}, says: "right now 2 of them", runs: []object{runs("vpn_0", 5, 5, pair("a", "up")), runs("vpn_1", 0, 9, pair("a", "up"))}, want: "unknown, " + good + "fine", next: "The VPN itself stands."},
		"dialed in, not said":             {first: []object{p1(object{"type": "dynamic"})}, says: "does not say whether one of them", runs: []object{{"name": "vpn_0", "rgwy": "192.0.2.50"}}, want: "unknown, " + good + "not known", next: "Look at the other side"},
		"asked for one that dialed in":    {ask: "vpn_7", first: []object{p1(object{"type": "dynamic"})}, says: `"tunnel":"vpn"`, runs: []object{runs("vpn_7", 5, 5, pair("a", "up"))}, want: "unknown, " + good + "fine", next: "The VPN itself stands."},
		"only an IPv6 address":            {first: []object{p1(object{"ip-version": "6", "remote-gw": "0.0.0.0"})}, says: `"remote_gateway":"an IPv6 address`, ports: []object{iface("wan", object{"ip": "0.0.0.0 0.0.0.0", "ipv6": object{"ip6-address": "2001:db8::1/64"}}), ports[2]}, runs: []object{runs("vpn", 5, 5, pair("a", "up"))}, want: "up, " + good + "fine", next: "The VPN"},
		"address not sent":                {ports: []object{iface("wan", object{"ip": ""}), ports[2]}, left: map[string][]string{fortigate.PathInterfaces: {"ip"}}, runs: []object{runs("vpn", 5, 5, pair("a", "up"))}, want: "up, " + good + "fine", next: "The VPN"},
		"by DNS name":                     {first: []object{p1(object{"type": "ddns", "remote-gw": "0.0.0.0", "remotegw-ddns": "branch.example.com"})}, says: `"remote_gateway":"branch.example.com"`, runs: []object{runs("vpn", 5, 5, pair("a", "up"))}, want: "up, " + good + "fine", next: "The VPN"},
		"owner not sent":                  {second: []object{p2("a", object{"phase1name": nil})}, runs: []object{runs("vpn", 0, 0)}, want: "unknown, settings not known, interfaces fine, rules fine, rules fine, connection not known", next: "The relay can't say more."},
		"networks only in the other list": {second: []object{}, runs: []object{runs("vpn", 5, 5, pair("a", "up"))}, want: "up, settings not known, interfaces fine, rules fine, rules fine, connection fine", next: "The VPN"},
		"networks of IPv6":                {second: []object{p2("a", object{"src-addr-type": "subnet6", "dst-addr-type": "name", "dst-name": "far-net"})}, says: `"own_network":"of a kind that the relay does not read, such as IPv6","far_network":"the address object far-net"`, runs: []object{runs("vpn", 5, 5, pair("a", "up"))}, want: "up, " + good + "fine", next: "The VPN"},
	} {
		t.Run(name, func(t *testing.T) {
			conn, m := lab(t, time.Now())
			or := func(list, other []object) []object {
				if list == nil {
					return other
				}
				return list
			}
			m.LeaveOut = c.left
			for path, v := range map[string][]object{
				fortigate.PathVPNPhase1: or(c.first, []object{p1(nil)}), fortigate.PathVPNPhase2: or(c.second, []object{p2("a", nil)}), fortigate.PathVPNIPsec: or(c.runs, []object{}),
				fortigate.PathInterfaces: or(c.ports, ports), fortigate.PathPolicies: or(c.rules, both), fortigate.PathZones: or(c.zones, []object{}),
			} {
				if err := m.SetResults(path, v); err != nil {
					t.Fatal(err)
				}
			}
			if c.sdwan != nil {
				if err := m.SetResults(fortigate.PathSDWAN, c.sdwan); err != nil {
					t.Fatal(err)
				}
			}
			m.Hidden = map[string]bool{c.hidden: true}
			r, err := explain(t, conn, cmp.Or(c.ask, "vpn"))
			if err != nil {
				t.Fatal(err)
			}
			raw, _ := json.Marshal(r)
			got := string(raw)
			if explained(r) != c.want || !strings.HasPrefix(r.Next, c.next) {
				t.Errorf("got  %s\nwant %s\n%s", explained(r), c.want, got)
			}
			if !strings.Contains(got, c.says) {
				t.Errorf("does not say %q: %s", c.says, got)
			}
			if strings.Contains(got, "made-up-key") {
				t.Error("the key is in the answer")
			}
		})
	}
}

// The key of a tunnel stands in the same settings, so each question has to name the fields it wants.
func TestTunnelQuestionsNameTheirFields(t *testing.T) {
	t.Parallel()
	m, err := fortios.New(token)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	asked := map[string]string{}
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		if strings.HasPrefix(r.URL.Path, "/api/v2/cmdb/vpn") {
			asked[r.URL.Path] = r.URL.Query().Get("format")
		}
		mu.Unlock()
		m.ServeHTTP(w, r)
	}))
	defer ts.Close()
	sum := sha256.Sum256(ts.Certificate().Raw)
	c := newClient(t, ts.URL, devicetls.FormatPin(sum[:]), token)
	r, err := c.ExplainTunnel(t.Context(), fortigate.TunnelArgs{Tunnel: "to_partner"})
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(asked) != 2 {
		t.Fatalf("asked %v", asked)
	}
	for path, fields := range asked {
		if fields == "" {
			t.Errorf("%s: asked for all fields, the key too", path)
		}
		for field := range strings.SplitSeq(fields, "|") {
			for _, secret := range []string{"secret", "key", "password", "passwd", "ppk", "auth-pwd", "authpasswd", "private"} {
				if strings.Contains(field, secret) {
					t.Errorf("%s: asks for %s", path, field)
				}
			}
		}
	}
	if n := r.Networks; len(n) != 2 || n[1].Own != "192.168.10.0/24" || n[1].Far != "172.16.5.0/24" || n[1].Status != "up" || n[1].Groups != "14" ||
		n[0].Far != "172.16.6.10 to 172.16.6.20" || n[0].Status != "down" || n[0].Groups != "" {
		t.Errorf("networks = %+v", n)
	}
	if s := r.Settings; s == nil || s.RemoteGateway != "192.0.2.77" || s.IKEVersion != "2" || s.Mode != "" || s.SignIn != "a certificate" || s.Encryption != "aes256-sha256 aes128-sha256" || s.NotSent != nil {
		t.Errorf("settings = %+v", s)
	}
}

func TestExplainTunnelNeedsItsName(t *testing.T) {
	t.Parallel()
	conn, _ := lab(t, time.Now())
	for tunnel, want := range map[string]string{"": "tunnel is needed", "To_Branch": "there is no IPsec tunnel with this name"} {
		if r, err := explain(t, conn, tunnel); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %+v, %v", tunnel, r, err)
		}
	}
}

// A FortiGate that sends all fields, whatever the relay asks for, still doesn't get the key into the answer.
func TestTunnelKeyWithoutFormat(t *testing.T) {
	t.Parallel()
	m, err := fortios.New(token)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		q.Del("format")
		r.URL.RawQuery = q.Encode()
		m.ServeHTTP(w, r)
	}))
	defer ts.Close()
	sum := sha256.Sum256(ts.Certificate().Raw)
	r, err := newClient(t, ts.URL, devicetls.FormatPin(sum[:]), token).ExplainTunnel(t.Context(), fortigate.TunnelArgs{Tunnel: "to_branch"})
	if err != nil {
		t.Fatal(err)
	}
	if raw, _ := json.Marshal(r); r.Settings.Groups != "14 5" || strings.Contains(string(raw), "made-up") {
		t.Errorf("%s", raw)
	}
}

// The steps arrive with any number of networks, and those that are down come first.
func TestTunnelWithManyNetworks(t *testing.T) {
	t.Parallel()
	conn, m := lab(t, time.Now())
	var second, pairs []object
	for i := range 2500 {
		name := fmt.Sprintf("net-%d", i)
		second = append(second, object{"name": name, "phase1name": "to_branch", "src-addr-type": "ip", "src-start-ip": "10.0.0.1", "dst-addr-type": "ip", "dst-start-ip": "10.0.0.2"})
		pairs = append(pairs, object{"p2name": name, "status": map[bool]string{true: "down", false: "up"}[i == 2000]})
	}
	for path, v := range map[string][]object{fortigate.PathVPNPhase2: second, fortigate.PathVPNIPsec: {{"name": "to_branch", "rgwy": "192.0.2.1", "incoming_bytes": 1, "outgoing_bytes": 1, "proxyid": pairs}}} {
		if err := m.SetResults(path, v); err != nil {
			t.Fatal(err)
		}
	}
	r, err := explain(t, conn, "to_branch")
	if err != nil {
		t.Fatal(err)
	}
	if raw, _ := json.Marshal(r); r.Total != 2500 || len(r.Networks) != 50 || r.Networks[0].Name != "net-2000" || r.Networks[1].Name != "net-0" || len(raw) > 20000 {
		t.Errorf("%d of %d, %d bytes, first %+v", len(r.Networks), r.Total, len(raw), r.Networks[0])
	}
}

// Somebody asks with the name as list_vpn_tunnels shows it.
func TestExplainTunnelWithAHiddenName(t *testing.T) {
	t.Parallel()
	tools, _ := peopledTools(t, true)
	res := tools.RunLink(t.Context(), link.Call{Tool: "list_vpn_tunnels", Args: json.RawMessage(`{}`)})
	var list struct {
		Items []fortigate.Tunnel `json:"items"`
	}
	if res.Failed || json.Unmarshal([]byte(res.Texts[0]), &list) != nil || len(list.Items) == 0 || !strings.Contains(list.Items[0].Name, "public-") {
		t.Fatalf("%v", res.Texts)
	}
	for _, one := range list.Items {
		args, _ := json.Marshal(map[string]string{"tunnel": one.Name})
		var r fortigate.TunnelReport
		if res := tools.RunLink(t.Context(), link.Call{Tool: "explain_vpn_tunnel", Args: args}); res.Failed || json.Unmarshal([]byte(res.Texts[0]), &r) != nil || r.Tunnel != one.Name {
			t.Errorf("%s: %v", one.Name, res.Texts)
		}
	}
}

func TestExplainTunnelNamesTheRight(t *testing.T) {
	t.Parallel()
	conn, m := lab(t, time.Now())
	if err := m.SetResults(fortigate.PathVPNPhase1, []object{{"name": "to_branch", "proposal": object{"q_limited_permission": true}}}); err != nil {
		t.Fatal(err)
	}
	if r, err := explain(t, conn, "to_branch"); err != nil || r.Settings != nil || !strings.Contains(r.Steps[0].Detail, "may not read VPN.") {
		t.Errorf("%+v, %v", r, err)
	}
}

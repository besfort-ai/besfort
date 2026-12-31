// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense_test

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/connectors/opnsense"
)

func TestExplainTunnel(t *testing.T) {
	const phase1, overview, ruleList = "ipsec/sessions/search_phase1", "interfaces/overview/interfaces_info", "firewall/filter/search_rule"
	type fields = map[string]any
	wan := func(more fields) fields {
		one := fields{"identifier": "wan", "description": "WAN", "device": "vtnet0", "status": "up", "enabled": true, "link_type": "static", "link_typev6": "none", "addr4": "203.0.113.2/24", "addr6": ""}
		maps.Copy(one, more)
		return one
	}
	rule := func(more fields) fields {
		one := fields{"uuid": "a", "description": "from the branch", "enabled": "1", "action": "pass", "quick": "1", "direction": "in", "ipprotocol": "inet", "protocol": "any", "interface": "enc0", "%interface": "IPsec encapsulation", "source_net": "any", "destination_net": "any", "sort_order": "400000.0000001"}
		maps.Copy(one, more)
		return one
	}
	automatic := fields{"uuid": "auto", "description": "everything else", "enabled": "1", "action": "pass", "quick": "0", "direction": "in", "ipprotocol": "inet46", "protocol": "any", "interface": "", "source_net": "any", "destination_net": "any", "is_automatic": true, "legacy": true, "sort_order": "900000.0000001"}
	up, tries, idle := fields{"install-time": "3100", "bytes-in": 5, "bytes-out": 7}, fields{"connected": true}, fields{}
	open := []any{rule(nil), automatic}
	for name, c := range map[string]struct {
		row        fields
		interfaces []any
		rules      []any
		steps      string
		next       string
	}{
		"up":                               {up, nil, open, "settings fine, interfaces fine, rules fine, connection fine", "The VPN itself stands. If something"},
		"up without a rule":                {up, nil, []any{automatic}, "settings fine, interfaces fine, rules problem, connection fine", "When the other side has to reach something here, make a rule"},
		"nothing comes back":               {fields{"install-time": "3100", "bytes-in": 0, "bytes-out": 7}, nil, open, "settings fine, interfaces fine, rules fine, connection not known", "Ask again in some minutes."},
		"no numbers":                       {fields{"install-time": "3100", "bytes-in": nil, "bytes-out": 7}, nil, open, "settings fine, interfaces fine, rules fine, connection fine", "The VPN itself stands."},
		"it tries":                         {tries, nil, open, "settings fine, interfaces fine, rules fine, connection problem", "Nothing on this side explains it for sure."},
		"it waits":                         {idle, nil, open, "settings fine, interfaces fine, rules fine, connection not known", "A connection can wait until traffic"},
		"from a file":                      {fields{"name": "branch"}, nil, open, "settings fine, interfaces fine, rules fine, connection not known", "A connection can wait until traffic"},
		"settings gone":                    {fields{"routed": false, "install-time": "3100"}, nil, open, "settings problem, interfaces fine, rules fine, connection fine", "Repair what steps calls a problem first."},
		"settings not said":                {fields{"routed": nil}, nil, open, "settings not known, interfaces fine, rules fine, connection not known", "A connection can wait"},
		"address gone":                     {tries, []any{wan(fields{"addr4": "203.0.113.3/24"})}, open, "settings fine, interfaces problem, rules fine, connection problem", "Repair what steps"},
		"interface down":                   {tries, []any{wan(fields{"status": "down"})}, open, "settings fine, interfaces problem, rules fine, connection problem", "Repair what steps"},
		"interface switched off":           {tries, []any{wan(fields{"enabled": false})}, open, "settings fine, interfaces problem, rules fine, connection problem", "Repair what steps"},
		"cable out":                        {tries, []any{wan(fields{"status": "no carrier"})}, open, "settings fine, interfaces problem, rules fine, connection problem", "Repair what steps"},
		"cable out, on a ring":             {tries, []any{wan(fields{"status": "no ring"})}, open, "settings fine, interfaces problem, rules fine, connection problem", "Repair what steps"},
		"on a WiFi":                        {tries, []any{wan(fields{"status": "associated"})}, open, "settings fine, interfaces fine, rules fine, connection problem", "Nothing on this side"},
		"another state":                    {tries, []any{wan(fields{"status": "dormant"})}, open, "settings fine, interfaces not known, rules fine, connection problem", "Nothing on this side"},
		"no state":                         {tries, []any{wan(fields{"status": nil})}, open, "settings fine, interfaces not known, rules fine, connection problem", ""},
		"down here, up there":              {tries, []any{wan(fields{"status": "down"}), wan(fields{"identifier": "opt1", "description": "WAN2", "device": "vtnet1"})}, open, "settings fine, interfaces fine, rules fine, connection problem", ""},
		"up, and its interface is down":    {up, []any{wan(fields{"status": "down"})}, open, "settings fine, interfaces problem, rules fine, connection fine", "The VPN itself stands."},
		"it waits, and there is no rule":   {idle, nil, []any{automatic}, "settings fine, interfaces fine, rules problem, connection not known", "A connection can wait until traffic"},
		"any address of IPv4":              {fields{"local-addrs": "0.0.0.0"}, nil, open, "settings fine, interfaces not known, rules fine, connection not known", ""},
		"any address of IPv6":              {fields{"local-addrs": "::"}, nil, open, "settings fine, interfaces not known, rules fine, connection not known", ""},
		"a rule whose interface is gone":   {up, nil, []any{rule(fields{"sort_order": "600000.0000001"}), automatic}, "settings fine, interfaces fine, rules problem, connection fine", ""},
		"any address":                      {fields{"local-addrs": "%any"}, nil, open, "settings fine, interfaces not known, rules fine, connection not known", ""},
		"two addresses":                    {fields{"local-addrs": "203.0.113.2,203.0.113.3"}, nil, open, "settings fine, interfaces not known, rules fine, connection not known", ""},
		"a rule that is off":               {up, nil, []any{rule(fields{"enabled": "0"}), automatic}, "settings fine, interfaces fine, rules problem, connection fine", ""},
		"a rule that blocks":               {up, nil, []any{rule(fields{"action": "block"}), automatic}, "settings fine, interfaces fine, rules problem, connection fine", ""},
		"a rule for the way out":           {up, nil, []any{rule(fields{"direction": "out"}), automatic}, "settings fine, interfaces fine, rules problem, connection fine", ""},
		"a rule for another interface":     {up, nil, []any{rule(fields{"interface": "wan", "%interface": "WAN"}), automatic}, "settings fine, interfaces fine, rules problem, connection fine", ""},
		"a rule for all interfaces":        {up, nil, []any{rule(fields{"interface": "", "%interface": ""}), automatic}, "settings fine, interfaces fine, rules fine, connection fine", ""},
		"a rule for a group":               {up, nil, []any{rule(fields{"interface": "Remote", "%interface": "Remote"}), automatic}, "settings fine, interfaces fine, rules not known, connection fine", "The VPN itself stands. If something"},
		"a connection with its own routes": {up, []any{wan(nil), wan(fields{"identifier": "opt9", "description": "To the branch", "device": "ipsec1", "addr4": "10.99.0.1/30"})}, []any{automatic}, "settings fine, interfaces fine, rules not known, connection fine", ""},
	} {
		sim, conn, _, _ := start(t, 0, nil)
		row := fields{"name": "11111111-1111-4111-8111-111111111111", "phase1desc": "Branch", "routed": true, "connected": false, "local-addrs": "203.0.113.2", "remote-addrs": "203.0.113.50", "install-time": nil, "bytes-in": 0, "bytes-out": 0,
			"version": "IKEv2", "local-id": "us.example.com", "remote-id": "them.example.com", "local-class": "pre-shared key", "remote-class": "public key"}
		maps.Copy(row, c.row)
		if c.interfaces == nil {
			c.interfaces = []any{wan(nil)}
		}
		sim.Answers[phase1], sim.Answers[overview], sim.Answers[ruleList] = []any{row}, c.interfaces, c.rules
		got, err := call(t, conn, "explain_vpn_tunnel", `{"tunnel":"Branch"}`)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		var r opnsense.TunnelReport
		if err := json.Unmarshal([]byte(got), &r); err != nil {
			t.Fatal(err)
		}
		var steps []string
		for _, s := range r.Steps {
			steps = append(steps, s.Step+" "+s.Result)
		}
		if strings.Join(steps, ", ") != c.steps || !strings.Contains(r.Next, c.next) {
			t.Errorf("%s: %s", name, got)
		}
		if name == "it waits" && !strings.Contains(got, `"settings_to_compare":{"own_address":"203.0.113.2","remote_gateway":"203.0.113.50","own_id":"us.example.com","remote_id":"them.example.com","ike_version":"IKEv2","own_authentication":"pre-shared key","remote_authentication":"public key"}`) {
			t.Error(got)
		}
		if strings.Contains(c.steps, "rules problem") != strings.Contains(got, "The tunable net.enc.in.ipsec_filter_mask can change that") {
			t.Errorf("%s: %s", name, got)
		}
		if name == "from a file" != strings.Contains(got, "comes from a file of its own") {
			t.Errorf("%s: %s", name, got)
		}
	}
}

func TestExplainTunnelThatIsNotThere(t *testing.T) {
	sim, conn, _, _ := start(t, 0, nil)
	refused := func(args, want string) {
		t.Helper()
		if got, err := call(t, conn, "explain_vpn_tunnel", args); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v %s", args, err, got)
		}
	}
	refused(`{"tunnel":""}`, "tunnel is needed")
	refused(`{"tunnel":"branch"}`, "there is no IPsec connection with this name")
	refused(`{"tunnel":"Home office"}`, "this tool knows only the kind ipsec")
	const path = "ipsec/sessions/search_phase1"
	all := sim.Answers[path]
	sim.Answers[path] = slices.Repeat(all.([]any)[:1], 2)
	refused(`{"tunnel":"Branch"}`, "2 IPsec connections have this name")
	sim.Answers[path] = []any{}
	refused(`{"tunnel":"Branch"}`, "only while the service runs")
	sim.Answers[path] = all
	sim.Refused[path] = http.StatusForbidden
	refused(`{"tunnel":"Branch"}`, `needs the right "Status: IPsec"`)
}

// Without the interfaces or the rules, the rest of the answer still comes, and nothing is called missing.
func TestExplainTunnelWithoutARight(t *testing.T) {
	for path, want := range map[string]string{"interfaces/overview/interfaces_info": "interfaces", "firewall/filter/search_rule": "rules"} {
		sim, conn, _, _ := start(t, 0, nil)
		sim.Refused[path] = http.StatusForbidden
		got, err := call(t, conn, "explain_vpn_tunnel", `{"tunnel":"Branch"}`)
		if err != nil || !strings.Contains(got, fmt.Sprintf(`{"step":%q,"result":"not known","detail":"The relay could not read them: `, want)) || strings.Contains(got, `"result":"problem"`) {
			t.Errorf("%s: %v %s", path, err, got)
		}
	}
}

// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/connectors/opnsense"
	mock "github.com/besfort-ai/besfort/mock/opnsense"
)

func TestForwards(t *testing.T) {
	sim, c, _, _ := start(t, 0, nil)
	expect(t, sim, c, []question{
		{"list_nat_rules", `{}`, []string{
			`"total":5,`,
			`{"place":1,"id":"automatic_pf_1","description":"Anti lockout","kind":"exception","enabled":true,"automatic":true,"interfaces":["LAN"],"protocol":"tcp","sources":["any"],"outside":["lanip"],"outside_ports":"443"}`,
			`{"place":2,"id":"00000000-0000-4000-8000-000000000061","description":"Shop without a rule","kind":"forward","enabled":true,"interfaces":["WAN"],"ip_version":"4","protocol":"tcp","sources":["any"],"outside":["wanip"],"outside_ports":"443","inside":"192.0.2.80","inside_ports":"8443","lets_in":"by itself"}`,
			`"outside_ports":"80","inside":"192.0.2.80","inside_ports":"80","lets_in":"with its own rule"}`,
			`"interfaces":["WAN","DMZ"],"ip_version":"4","protocol":"tcp/udp","sources":["Helpdesk"],"outside":["wanip"],"outside_ports":"3389-3391","inside":"Terminals","inside_ports":"3389","lets_in":"only with a rule","tagged":"helpdesk"}`,
			`"kind":"forward","enabled":false,"interfaces":["WAN"],"protocol":"any","sources":["any"],"outside":["wanip"],"inside":"192.0.2.99","lets_in":"by itself"}`, // without a protocol, its port means nothing
			`"notes":["` + opnsense.OnlyForwards + `","1 port forward that is on lets traffic in by itself. No firewall rule shows it."]`,
		}},
		{"list_nat_rules", `{"offset":1,"limit":1}`, []string{`"total":5,"offset":1,"items":[{"place":2,`, `"more":true`, `1 port forward that is on`}},
	})
}

// What one port forward says, with everything that a customer can set.
func TestOneForward(t *testing.T) {
	for name, q := range map[string]struct {
		fields map[string]any
		want   string
	}{
		"both kinds of addresses":      {map[string]any{"ipprotocol": "inet46"}, `"ip_version":"4 and 6"`},
		"IPv6":                         {map[string]any{"ipprotocol": "inet6"}, `"ip_version":"6"`},
		"every interface":              {map[string]any{"interface": "", "%interface": ""}, `"enabled":true,"ip_version"`},
		"a name for the interface":     {map[string]any{"%interface": nil}, `"interfaces":["wan"]`},
		"everybody but these":          {map[string]any{"source.network": "lan", "source.not": "1"}, `"sources":["lan"],"all_sources_but_these":true`},
		"not, but any":                 {map[string]any{"source.not": "1", "destination.network": "", "destination.not": "1"}, `"sources":["any"],"outside":["any"],"inside"`},
		"not, but nothing":             {map[string]any{"source.not": "1", "source.network": ""}, `"sources":["any"],"outside":["wanip"],"inside"`},
		"ports without TCP or UDP":     {map[string]any{"protocol": "gre", "source.port": "1", "destination.port": "2", "local-port": "3"}, `"protocol":"gre","sources":["any"],"outside":["wanip"],"inside":"192.0.2.80","lets_in"`},
		"an exception with a rule":     {map[string]any{"nordr": "1", "target": "", "pass": "rule", "destination.port": "443"}, `"outside":["wanip"],"outside_ports":"443","lets_in":"with its own rule"}`},
		"no target, but a rule":        {map[string]any{"target": "", "pass": "rule", "destination.port": "443"}, `"not_applied":true,"interfaces":["WAN"],"ip_version":"4","protocol":"tcp","sources":["any"],"outside":["wanip"],"outside_ports":"443","lets_in":"with its own rule"}`},
		"a source port":                {map[string]any{"source.port": "53"}, `"source_port":"53"`},
		"every address but these":      {map[string]any{"destination.not": "1"}, `"outside":["wanip"],"all_outside_but_these":true`},
		"every address":                {map[string]any{"destination.network": ""}, `"outside":["any"]`},
		"in capitals":                  {map[string]any{"protocol": "UDP", "local-port": "53"}, `"inside_ports":"53"`},
		"a word that nobody knows yet": {map[string]any{"pass": "always"}, `"lets_in":"by itself"`},
		"its interface is gone":        {map[string]any{"sort_order": "600000.0000001"}, `"not_applied":true`},
		"no target":                    {map[string]any{"target": ""}, `"not_applied":true`},
		"an exception":                 {map[string]any{"nordr": "1", "pass": "pass", "local-port": "1"}, `"kind":"exception","enabled":true,"interfaces":["WAN"],"ip_version":"4","protocol":"tcp","sources":["any"],"outside":["wanip"]}`},
		"made by OPNsense":             {map[string]any{"is_automatic": true, "pass": nil}, `"lets_in":"not known"`},
	} {
		sim, c, _, _ := start(t, 0, nil)
		row := mock.Forward(1, map[string]any{"target": "192.0.2.80"})
		for k, v := range q.fields {
			if row[k] = v; v == nil {
				delete(row, k)
			}
		}
		sim.Answers["firewall/d_nat/search_rule"] = []any{row}
		got, err := call(t, c, "list_nat_rules", `{}`)
		if err != nil || !strings.Contains(got, q.want) {
			t.Errorf("%s: %s, %v\nwant %s", name, got, err, q.want)
		}
	}
}

// Only those that are on and work are counted.
func TestForwardsWithoutRule(t *testing.T) {
	open := map[string]any{"target": "192.0.2.80", "pass": "pass"}
	with := func(k string, v any) map[string]any {
		return map[string]any{"target": "192.0.2.80", "pass": "pass", k: v}
	}
	for name, q := range map[string]struct {
		rows []any
		want string
	}{
		"two":                    {[]any{mock.Forward(1, open), mock.Forward(2, open), mock.Forward(3, with("disabled", "1")), mock.Forward(4, with("target", "")), mock.Forward(5, with("pass", "rule")), mock.Forward(6, with("nordr", "1"))}, `"2 port forwards that are on let traffic in by themselves. No firewall rule shows them."]`},
		"none":                   {[]any{mock.Forward(1, with("pass", ""))}, `"notes":["` + opnsense.OnlyForwards + `"]`},
		"no port forward at all": {[]any{}, `"items":[],`},
	} {
		sim, c, _, _ := start(t, 0, nil)
		sim.Answers["firewall/d_nat/search_rule"] = q.rows
		if got, err := call(t, c, "list_nat_rules", `{}`); err != nil || !strings.Contains(got, q.want) {
			t.Errorf("%s: %s, %v\nwant %s", name, got, err, q.want)
		}
	}
}

func TestForwardsWithGaps(t *testing.T) {
	for field, want := range map[string]string{
		"disabled": "whether it is on", "source.network": "for whom it is", "destination.network": "for which address it is", "target": "where it leads", "pass": "whether it lets traffic in", "sort_order": "its place in the order",
	} {
		sim, c, _, _ := start(t, 0, nil)
		row := mock.Forward(1, nil)
		delete(row, field)
		sim.Answers["firewall/d_nat/search_rule"] = []any{row}
		if got, err := call(t, c, "list_nat_rules", `{}`); err == nil || !strings.Contains(err.Error(), "port forward 1 does not say "+want) {
			t.Errorf("without %s: %s, %v", field, got, err)
		}
	}
	sim, c, _, _ := start(t, 0, nil)
	sim.Refused["firewall/d_nat/search_rule"] = http.StatusForbidden
	if got, err := call(t, c, "list_nat_rules", `{}`); err == nil || !strings.Contains(err.Error(), `"Firewall: NAT: Destination NAT"`) {
		t.Errorf("without the right: %s, %v", got, err)
	}
}

// Up to 26.7.3, OPNsense's own entries have another form, and the total doesn't count them.
func TestForwardsBeforeTheirForm(t *testing.T) {
	old := map[string]any{"uuid": "lockout_0", "ipprotocol": "", "protocol": "tcp", "disabled": "0", "nordr": "1", "interface": "lan", "%interface": "LAN", "destination.network": "lanip", "destination.port": "443", "sort_order": "100000.0000001"}
	for name, answer := range map[string]any{
		"counted wrong": map[string]any{"total": 1, "rows": []any{old, mock.Forward(1, nil)}},
		"counted right": []any{old, mock.Forward(1, nil)},
	} {
		sim, c, _, _ := start(t, 0, nil)
		sim.Answers["firewall/d_nat/search_rule"] = answer
		if got, err := call(t, c, "list_nat_rules", `{}`); err == nil || !strings.HasSuffix(err.Error(), "from OPNsense 26.7.4 on, so an older one needs an update") {
			t.Errorf("%s: %s, %v", name, got, err)
		}
	}
}

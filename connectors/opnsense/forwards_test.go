// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense_test

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/internal/checks"
	mock "github.com/besfort-ai/besfort/mock/opnsense"
)

const forwardsAt = "firewall/d_nat/search_rule"

// Each case has one port forward from everybody to the remote desktop of a server, with something else in it.
func TestReviewForwards(t *testing.T) {
	const (
		open    = "OPN-007 high port forward 1"
		limited = "Not judged: port forward 1. How open it is"
		side    = "Not judged: port forward 1. As far as the relay knows"
	)
	for name, q := range map[string]struct {
		fields object
		found  string
		gap    string // its start
	}{
		"by itself":                    {nil, open, ""},
		"with a rule of its own":       {object{"pass": "rule"}, open, ""},
		"only with a rule":             {object{"pass": ""}, "", ""},
		"nobody knows how":             {object{"pass": nil, "is_automatic": true}, "", limited},
		"off":                          {object{"disabled": "1"}, "", ""},
		"no target":                    {object{"target": ""}, "", ""},
		"its interface is gone":        {object{"sort_order": "600000.0000001"}, "", ""},
		"an exception":                 {object{"nordr": "1", "destination.port": "22"}, "", ""},
		"to a web server":              {object{"local-port": "443"}, "", ""},
		"the port outside looks risky": {object{"destination.port": "3389", "local-port": "8443"}, "", ""},
		"the same port":                {object{"destination.port": "3389", "local-port": ""}, open, ""},
		"every port":                   {object{"destination.port": "", "local-port": ""}, open, ""},
		"the same port, a web server":  {object{"destination.port": "443", "local-port": ""}, "", ""},
		"a range that begins with it":  {object{"destination.port": "50000-50010", "local-port": "3389"}, open, ""},
		"no version, all of IPv6":      {object{"ipprotocol": "", "source.network": "::/0", "target": "2001:db8::9"}, open, ""},
		"every protocol":               {object{"protocol": "", "destination.port": "", "local-port": ""}, open, ""},
		"a range that reaches it":      {object{"destination.port": "50000-50010", "local-port": "3380"}, open, ""},
		"a range that ends before":     {object{"destination.port": "50000-50008", "local-port": "3380"}, "", ""},
		"a range with a colon":         {object{"destination.port": "50000:50009", "local-port": "3380"}, open, ""},
		"a range up to the last port":  {object{"destination.port": "1000-60000", "local-port": "60000"}, "", ""},
		"an alias inside":              {object{"local-port": "Desk"}, open, ""},
		"an alias, for a range":        {object{"destination.port": "50000-50010", "local-port": "Desk"}, open, ""},
		"the first port of an alias":   {object{"local-port": "Desks"}, "", limited},
		"an alias in an alias":         {object{"local-port": "Nest"}, "", limited},
		"one port in an alias in one":  {object{"local-port": "Nest_of_one"}, open, ""},
		"one, and one nobody knows":    {object{"local-port": "Half_known"}, "", limited},
		"the same alias on both sides": {object{"destination.port": "Desks", "local-port": "Desks"}, open, ""},
		// OPNsense counts on only for a range that is written out. All ports of an alias go to the one inside.
		"an alias with a range outside": {object{"destination.port": "Range", "local-port": "3380"}, "", ""},
		"an alias outside, RDP inside":  {object{"destination.port": "Range", "local-port": "3389"}, open, ""},
		"an exception with a rule":      {object{"nordr": "1", "target": "", "pass": "rule", "destination.port": "22"}, open, ""},
		"an exception, no risky port":   {object{"nordr": "1", "target": "", "pass": "rule"}, "", ""},
		"no target, but a rule":         {object{"target": "", "pass": "rule", "destination.port": "22"}, open, ""},
		"any port inside, a web server": {object{"destination.port": "443", "local-port": "any"}, "", ""},
		"any port inside":               {object{"destination.port": "3389", "local-port": "any"}, open, ""},
		"every port, up to any":         {object{"destination.port": "50000-any", "local-port": "3380"}, open, ""},
		"an alias with one range":       {object{"local-port": "Range"}, "", limited},
		"an exception, but not there":   {object{"nordr": "1", "target": "", "pass": "rule", "destination.port": "22", "destination.network": "192.0.2.9", "destination.not": "1"}, open, ""},
		"an alias nobody knows":         {object{"local-port": "Gone"}, "", "Not judged: which ports are open to the internet in port forward 1 with TCP Gone."},
		"another protocol":              {object{"protocol": "udp", "local-port": "22"}, "", ""},
		"both protocols":                {object{"protocol": "tcp/udp"}, open, ""},
		"for one partner":               {object{"source.network": "198.51.100.7"}, "", ""},
		"not, but any":                  {object{"source.not": "1"}, open, ""},
		"for everybody but one":         {object{"source.network": "198.51.100.7", "source.not": "1"}, "", limited},
		"for nobody known":              {object{"source.network": "Gone"}, "", limited},
		"only with a tag":               {object{"tagged": "helpdesk"}, "", limited},
		"only from one port":            {object{"source.port": "1000"}, "", limited},
		"IPv6":                          {object{"ipprotocol": "inet6", "target": "2001:db8::9"}, open, ""},
		"no version":                    {object{"ipprotocol": ""}, open, ""},
		"on the inside":                 {object{"interface": "lan", "%interface": "LAN"}, "", ""},
		"on both sides":                 {object{"interface": "lan,wan", "%interface": "LAN, WAN"}, open, ""},
		"on every interface":            {object{"interface": "", "%interface": ""}, open, ""},
		"on a group":                    {object{"interface": "Inside", "%interface": "Inside"}, "", side},
		"on a group, to a web server":   {object{"interface": "Inside", "%interface": "Inside", "local-port": "443"}, "", ""},
		"on a group, for one partner":   {object{"interface": "Inside", "%interface": "Inside", "source.network": "198.51.100.7"}, "", ""},
		"to a list of servers":          {object{"target": "Servers"}, open, ""},
	} {
		sim, c, _, _ := start(t, 0, nil)
		row := mock.Forward(1, object{"destination.port": "33389", "target": "192.0.2.80", "local-port": "3389", "pass": "pass"})
		for k, v := range q.fields {
			if row[k] = v; v == nil {
				delete(row, k)
			}
		}
		sim.Answers[rulesAt], sim.Answers[forwardsAt] = []any{ownRule}, []any{row}
		sim.Answers[networksAt] = []any{
			object{"identifier": "wan", "description": "WAN", "device": "igb0", "enabled": true, "status": "up", "addr4": "203.0.113.2/24", "addr6": "", "gateways": []any{}, "routes": []any{"default"}},
			object{"identifier": "lan", "description": "LAN", "device": "igb1", "enabled": true, "status": "up", "addr4": "192.0.2.1/24", "addr6": "", "gateways": []any{}, "routes": []any{}},
		}
		sim.Answers[aliasesAt] = append(slices.Clone(sim.Answers[aliasesAt].([]any)),
			object{"name": "Nest", "type": "port", "enabled": "1", "content": "Desks"}, object{"name": "Nest_of_one", "type": "port", "enabled": "1", "content": "Desk"}, object{"name": "Half_known", "type": "port", "enabled": "1", "content": "3389\nGone"},
			object{"name": "Desk", "type": "port", "enabled": "1", "content": "3389"}, object{"name": "Desks", "type": "port", "enabled": "1", "content": "443\n3389"}, object{"name": "Servers", "type": "host", "enabled": "1", "content": "192.0.2.80\n192.0.2.81"}, object{"name": "Range", "type": "port", "enabled": "1", "content": "3380:3390"})
		r, found := review(t, c, `{}`)
		if got := strings.Join(found, ", "); got != q.found {
			t.Errorf("%s: found %q, want %q", name, got, q.found)
		}
		gap := ""
		for _, g := range r.NotChecked {
			gap += g.ID + ": " + g.Reason
		}
		if q.gap == "" && gap != "" || q.gap != "" && !strings.HasPrefix(gap, "OPN-007: "+q.gap) {
			t.Errorf("%s: not checked %q", name, gap)
		}
	}
}

// A port forward with a rule of its own lets nothing in that a rule before it stops. With Pass, no rule counts.
func TestReviewForwardsAfterRules(t *testing.T) {
	const (
		open    = "OPN-007 high port forward 1"
		limited = "Not judged: port forward 1. How open it is"
	)
	block := func(fields object) object {
		r := object{"action": "block", "interface": "wan", "%interface": "WAN", "protocol": "TCP", "source_net": "any", "destination_net": "any", "destination_port": "3389"}
		for k, v := range fields {
			r[k] = v
		}
		return r
	}
	pass := block(object{"action": "pass", "source_net": "198.51.100.7"})
	for name, q := range map[string]struct {
		pass  string
		rules []object
		found string
		gap   bool
	}{
		"blocked":                     {"rule", []object{block(nil)}, "", false},
		"rejected":                    {"rule", []object{block(object{"action": "reject"})}, "", false},
		"Pass comes before the rules": {"pass", []object{block(nil)}, open, false},
		"for the server only":         {"rule", []object{block(object{"destination_net": "192.0.2.80"})}, "", false},
		"for another server":          {"rule", []object{block(object{"destination_net": "192.0.2.81"})}, open, false},
		"on another interface":        {"rule", []object{block(object{"interface": "lan", "%interface": "LAN"})}, open, false},
		"the port outside":            {"rule", []object{block(object{"destination_port": "33389"})}, open, false},
		"only a part":                 {"rule", []object{block(object{"source_net": "198.51.100.0/24"})}, open, false},
		"off":                         {"rule", []object{block(object{"enabled": "0"})}, open, false},
		"without quick":               {"rule", []object{block(object{"quick": "0"})}, open, false},
		"for one tag":                 {"rule", []object{block(object{"tagged": "x"})}, "", true},
		"for one tag, with Pass":      {"pass", []object{block(object{"tagged": "x"})}, open, false},
		"for one tag, then all":       {"rule", []object{block(object{"tagged": "x"}), block(nil)}, "", false},
		"a pass for one first":        {"rule", []object{pass, block(nil)}, "", false},
		"with a gateway":              {"rule", []object{block(object{"gateway": "WAN_GW"})}, "", true},
		"and a list elsewhere":        {"rule", []object{block(nil), {"interface": "lan", "%interface": "LAN", "protocol": "TCP", "source_net": "Branches", "destination_net": "any", "destination_port": "443"}}, "", false},
		"a pass for one tag":          {"rule", []object{block(object{"action": "pass", "tagged": "x"})}, open, false},
	} {
		sim, c, _, _ := start(t, 0, nil)
		var all []any
		for i, r := range q.rules {
			all = append(all, mock.Rule(i+1, "400000", r))
		}
		sim.Answers[rulesAt] = append(all, ownRule)
		sim.Answers[aliasesAt] = append(slices.Clone(sim.Answers[aliasesAt].([]any)), object{"name": "Branches", "type": "network", "enabled": "1", "content": "10.1.0.0/16\n10.3.0.0/16"})
		sim.Answers[forwardsAt] = []any{mock.Forward(1, object{"destination.port": "33389", "ipprotocol": "inet46", "target": "192.0.2.80", "local-port": "3389", "pass": q.pass})}
		r, found := review(t, c, `{}`)
		found = slices.DeleteFunc(found, func(f string) bool { return !strings.HasPrefix(f, "OPN-007") })
		gap := slices.ContainsFunc(r.NotChecked, func(g checks.Gap) bool { return g.ID == "OPN-007" && strings.HasPrefix(g.Reason, limited) })
		if got := strings.Join(found, ", "); got != q.found || gap != q.gap {
			t.Errorf("%s: found %q, want %q, not checked %+v", name, got, q.found, r.NotChecked)
		}
	}
	// An exception with its own rule, for every address but the one that is blocked.
	sim, c, _, _ := start(t, 0, nil)
	sim.Answers[rulesAt] = []any{mock.Rule(1, "400000", block(object{"destination_net": "192.0.2.9", "destination_port": "22"})), ownRule}
	sim.Answers[forwardsAt] = []any{mock.Forward(1, object{"nordr": "1", "target": "", "pass": "rule", "destination.port": "22", "destination.network": "192.0.2.9", "destination.not": "1"})}
	if _, found := review(t, c, `{}`); !slices.Contains(found, open) {
		t.Errorf("found %q", found)
	}
	// A rule that lets everybody in is a finding itself, and what comes after it doesn't matter for the port forward.
	sim, c, _, _ = start(t, 0, nil)
	sim.Answers[rulesAt] = []any{mock.Rule(1, "400000", block(object{"action": "pass"})), mock.Rule(2, "400000", block(nil)), ownRule}
	sim.Answers[forwardsAt] = []any{mock.Forward(1, object{"destination.port": "33389", "target": "192.0.2.80", "local-port": "3389", "pass": "rule"})}
	if _, found := review(t, c, `{}`); !slices.Contains(found, open) || !slices.Contains(found, "OPN-002 high rule 1") {
		t.Errorf("found %q", found)
	}
}

// Two port forwards can lead to the same place.
func TestReviewForwardsToOnePlace(t *testing.T) {
	forward := func(n int, port, pass string) any {
		return mock.Forward(n, object{"destination.port": port, "target": "192.0.2.80", "local-port": "3389", "pass": pass})
	}
	other := forward(2, "3389", "rule").(object)
	other["destination.network"] = "203.0.113.9"
	everything := mock.Forward(1, object{"nordr": "1", "pass": "rule", "destination.network": "any", "protocol": "any"})
	for name, q := range map[string]struct {
		all  []any
		want int
	}{
		"two ports outside":     {[]any{forward(1, "80", "pass"), forward(2, "8443", "pass")}, 2},
		"two addresses outside": {[]any{forward(1, "3389", "rule"), other}, 2},
		"after everything":      {[]any{everything, forward(2, "3389", "rule")}, 2},
	} {
		sim, c, _, _ := start(t, 0, nil)
		sim.Answers[rulesAt], sim.Answers[forwardsAt] = []any{ownRule}, q.all
		if r, found := review(t, c, `{}`); r.CountsByID["OPN-007"] != q.want {
			t.Errorf("%s: found %q", name, found)
		}
	}
}

// What stands in the report, with several port forwards.
func TestReviewForwardsTexts(t *testing.T) {
	sim, c, _, _ := start(t, 0, nil)
	open := object{"destination.port": "33389", "target": "192.0.2.80", "local-port": "3389", "pass": "pass", "descr": "Remote help"}
	tagged := object{"destination.port": "22", "target": "192.0.2.81", "pass": "pass", "tagged": "helpdesk"}
	sim.Answers[rulesAt], sim.Answers[forwardsAt] = []any{ownRule}, []any{mock.Forward(1, object{"disabled": "1"}), mock.Forward(2, open), mock.Forward(3, tagged), mock.Forward(4, tagged),
		mock.Forward(5, object{"nordr": "1", "destination.port": "22", "pass": "rule"}), mock.Forward(6, object{"destination.port": "1000-64000", "local-port": "3000", "target": "192.0.2.82", "pass": "pass"})}
	r, _ := review(t, c, `{}`)
	for _, text := range []string{
		"## [HIGH] Port forward 2 (Remote help) opens TCP 3389 (RDP) to the whole internet (OPN-007)\n\nTraffic from WAN with source any is allowed to 192.0.2.80 on TCP 3389.\n",
		"is allowed to wanip on TCP 22.\n", "is allowed to 192.0.2.82 on TCP 3000-65535.\n",
		"Not judged: port forwards 3, 4. How open it is depends on more than the relay knows",
	} {
		if got := r.Markdown(); !strings.Contains(got, text) {
			t.Errorf("without %q:\n%s", text, got)
		}
	}
}

// A key without the right for port forwards still gets the review of the rules, and the report says what is missing.
func TestReviewWithoutForwards(t *testing.T) {
	sim, c, _, _ := start(t, 0, nil)
	_, before := review(t, c, `{}`)
	sim.Refused[forwardsAt] = http.StatusForbidden
	r, found := review(t, c, `{}`)
	if !slices.Equal(found, before) {
		t.Errorf("found %q, before %q", found, before)
	}
	last := r.NotChecked[len(r.NotChecked)-1]
	if last.ID != "OPN-007" || !strings.HasPrefix(last.Reason, "The port forwards could not be read") || !strings.Contains(last.Reason, "Firewall: NAT: Destination NAT") {
		t.Errorf("%+v", r.NotChecked)
	}
}

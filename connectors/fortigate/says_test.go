// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate_test

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/connectors/fortigate"
	"github.com/besfort-ai/besfort/internal/devicetls"
	"github.com/besfort-ai/besfort/internal/mcpserver"
	"github.com/besfort-ai/besfort/mock/fortios"
	"github.com/besfort-ai/besfort/pkg/link"
)

// outcome finds a sentence that says what happens to traffic, and leavesOpen what takes that back.
var (
	outcome    = regexp.MustCompile(`(?i)\b(block(s|ed)?|allow(s|ed)?|den(y|ies|ied)|accept(s|ed)?|pass(es)?|gets? through|stop(s|ped)?|decides?)\b`)
	leavesOpen = regexp.MustCompile(`\b(can|could|don't decide|which one decides|permission denied|do not decide|rules that the relay does not read decide too|doesn't have to|If none does|what a rule allows|what the FortiGate did|decide only when)\b`)
)

// certain are the sentences of a note that say for sure what happens.
func certain(note string) (all []string) {
	for _, s := range regexp.MustCompile(`[.:] `).Split(note, -1) {
		if outcome.MatchString(s) && !leavesOpen.MatchString(s) {
			all = append(all, s)
		}
	}
	return all
}

// Each reason why the result is not known, with each thing that the rules can say. When the result is not known, no
// sentence says that the traffic is blocked or allowed.
func TestWhatTheDecisionSays(t *testing.T) {
	t.Parallel()
	const (
		print    = `"source_ip":"10.0.10.5","destination_ip":"10.0.40.11","port":9100`
		deny     = `"action":"deny"`
		perhaps  = `"dstaddr":[{"name":"Named"}]`
		neither  = `"service":[{"name":"PING"}]`
		tail     = "But the rules alone don't decide here. "
		everyone = `"srcintf":[{"name":"any"}],"dstintf":[{"name":"any"}]`
	)
	reasons := map[string]struct {
		args, says string
		rule       string // one more, at the end
		set        func(*fortios.Server) error
	}{
		"none":         {args: print},
		"a virtual IP": {args: `"source_ip":"203.0.113.77","destination_ip":"203.0.113.9","port":443`, says: "outside address of a virtual IP"},
		"perhaps a virtual IP": {args: print, says: "destination_ip can be that one", set: func(m *fortios.Server) error {
			return m.SetResults(fortigate.PathVIPs, raw(`{"name":"Desk","type":"static-nat","extip":"0.0.0.0","extintf":"any","mappedip":[{"range":"10.0.40.99"}]}`))
		}},
		"virtual IPs unread": {args: print, says: "could not read the virtual IPs", set: func(m *fortios.Server) error { m.Hidden[fortigate.PathVIPs] = true; return nil }},
		"the same interface": {args: `"source_ip":"10.0.10.5","destination_ip":"10.0.10.6","port":9100`, says: "the same interface or zone"},
		"the same zone":      {args: `"source_ip":"10.0.10.5","destination_ip":"10.0.10.6","port":9100,"to_interface":"twin1"`, says: "the same interface or zone"},
		"to the FortiGate":   {args: `"source_ip":"10.0.10.5","destination_ip":"10.0.40.1","port":443`, says: "destination_ip is an address of the FortiGate itself"},
		"from the FortiGate": {args: `"source_ip":"10.0.10.1","destination_ip":"10.0.40.11","port":443`, says: "source_ip is an address of the FortiGate itself"},
		"to everybody":       {args: `"source_ip":"10.0.10.5","destination_ip":"10.0.40.255","port":9100`, says: "many devices at once"},
		"out of a VPN":       {args: print, says: "other direction", rule: `"action":"ipsec","inbound":"enable","outbound":"enable","srcintf":[{"name":"print"}],"dstintf":[{"name":"sales"}]`},
		"by application": {args: print, says: "NGFW mode", set: func(m *fortios.Server) error {
			return m.SetResults(fortigate.PathSettings, json.RawMessage(`{"ngfw-mode":"policy-based"}`))
		}},
		"settings unread": {args: print, says: "NGFW mode", set: func(m *fortios.Server) error { m.Hidden[fortigate.PathSettings] = true; return nil }},
		"zones unread":    {args: print, says: "could not read", set: func(m *fortios.Server) error { m.Hidden[fortigate.PathZones] = true; return nil }},
	}
	seen := map[[4]bool]int{} // not known, a rule, one before it, a reason besides the rules
	for reason, r := range reasons {
		for what, c := range map[string]struct {
			rules        []string
			result, says string // without a reason besides the rules
			own          string // a reason that the rules bring along
		}{
			"no rule fits":                 {[]string{neither}, "deny", "No rule fits, and what no rule allows, the FortiGate blocks.", ""},
			"one can fit":                  {[]string{perhaps}, "not known", "No rule in the list fits for sure. One in may_come_first can fit: unsure says what nobody can tell from here. If none does, the FortiGate blocks the traffic.", ""},
			"one that blocks can fit":      {[]string{perhaps + "," + deny}, "deny", "The result is the same either way.", ""},
			"one fits":                     {[]string{``}, "accept", "This is the first enabled rule that fits in everything.", ""},
			"one that blocks fits":         {[]string{deny}, "deny", "This is the first enabled rule that fits in everything.", ""},
			"another one can be first":     {[]string{perhaps + "," + deny, ``}, "not known", "This is the first enabled rule that fits for sure. One in may_come_first can fit too, and then that one comes first:", ""},
			"the same can be first":        {[]string{perhaps, ``}, "accept", "The result is the same either way.", ""},
			"an action nobody knows":       {[]string{`"action":"new"`}, "not known", "What its action does is not known.", ""},
			"no action":                    {[]string{`"action":null`}, "not known", "What its action does is not known.", ""},
			"no action, another before":    {[]string{perhaps, `"action":null`}, "not known", "What its action does is not known.", ""},
			"nobody says whether it is on": {[]string{`"status":null`}, "not known", "No rule in the list fits for sure.", ""},
			"a field left out":             {[]string{`"dstaddr":null`}, "not known", "No rule in the list fits for sure.", ""},
			"for the web proxy":            {[]string{`"http-policy-redirect":"enable"`}, "not known", "", "web proxy"},
			"perhaps for the web proxy":    {[]string{`"http-policy-redirect":"enable",` + perhaps}, "not known", "", "web proxy"},
			"no way into the VPN":          {[]string{`"action":"ipsec","inbound":"disable","outbound":"disable"`}, "not known", "", "lets nothing into its VPN"},
			"no rules":                     {nil, "not known", "", "sent no rules at all"},
		} {
			if reason != "none" && r.rule != "" && c.rules == nil {
				continue // then there is one
			}
			rules := []string{}
			for _, one := range c.rules {
				if !strings.Contains(one, "intf") {
					one = strings.Trim(everyone+","+one, ",")
				}
				rules = append(rules, one)
			}
			if r.rule != "" {
				rules = append(rules, r.rule)
			}
			conn, m := branch(t, rules...)
			if r.set != nil {
				if err := r.set(m); err != nil {
					t.Fatal(err)
				}
			}
			d, err := decide(t, conn, "{"+r.args+"}")
			if err != nil {
				t.Errorf("%s, %s: %v", reason, what, err)
				continue
			}
			besides := r.says != "" || c.own != ""
			seen[[4]bool{d.Result == "not known", d.Rule != nil, d.Before != nil, besides}]++
			if want := c.result; !besides && d.Result != want || besides && d.Result != "not known" {
				t.Errorf("%s, %s: %s (%s)", reason, what, d, d.Note)
			}
			if !strings.Contains(d.Note, r.says) || !strings.Contains(d.Note, c.own) || !besides && !strings.Contains(d.Note, c.says) || strings.Contains(d.Note, tail) != besides || besides && strings.Contains(d.Note, "fits in everything") {
				t.Errorf("%s, %s: the note is %s", reason, what, d.Note)
			}
			if strings.HasPrefix(d.Note, "Not known: ") != (d.Result == "not known") {
				t.Errorf("%s, %s: %s, but the note begins with %s", reason, what, d.Result, d.Note)
			}
			if sure := certain(d.Note); d.Result == "not known" && sure != nil {
				t.Errorf("%s, %s: not known, but the note says for sure: %q", reason, what, sure)
			} else if d.Result != "not known" && what == "no rule fits" && sure == nil {
				t.Errorf("%s, %s: the test finds no outcome in %s", reason, what, d.Note)
			}
			if (d.Rule != nil || d.Before != nil) && strings.Contains(d.Note, "No rule in the list fits what was asked. ") || d.Rule != nil && strings.Contains(d.Note, "No rule in the list fits") {
				t.Errorf("%s, %s: a rule fits or can fit, but the note is %s", reason, what, d.Note)
			}
		}
	}
	for i := range 16 {
		c := [4]bool{i&8 != 0, i&4 != 0, i&2 != 0, i&1 != 0}
		never := !c[0] && c[3] || c == [4]bool{true, false, false, false} // a reason besides the rules is never overruled, and without one no rule means blocked
		if (seen[c] == 0) != never {
			t.Errorf("not known %t, a rule %t, one before it %t, a reason besides the rules %t: %d times", c[0], c[1], c[2], c[3], seen[c])
		}
	}
}

// A server behind a virtual IP: from the internet to the address outside. The answer isn't known, but it names the rule
// that lets such traffic in, and the address inside.
func TestDecisionNamesTheRuleOfAVirtualIP(t *testing.T) {
	t.Parallel()
	const (
		ask    = `{"source_ip":"8.8.8.8","destination_ip":"203.0.113.11","port":443,"from_interface":"wan"}`
		vip    = `"name":"Customer files","type":"static-nat","extip":"203.0.113.11","extintf":"wan","mappedip":[{"range":"10.0.40.12"}],"status":"enable","nat44":"enable","nat46":"disable","extaddr":[],"service":[],"src-filter":[],"srcintf-filter":[],"portmapping-type":"1-to-1"`
		https  = vip + `,"portforward":"enable","protocol":"tcp","extport":"443","mappedport":"443"`
		rule   = `"name":"Customer files","srcintf":[{"name":"wan"}],"dstaddr":[{"name":"Customer files"}]`
		web    = rule + `,"service":[{"name":"Web"}]`
		inside = ` 10.0.40.12`
	)
	for what, c := range map[string]struct {
		vip   string
		rules []string
		want  string // the rules with number, name, place, action, what is unsure, the addresses and the ports inside
	}{
		"one port":                      {https, []string{`"service":[{"name":"PING"}]`, web}, "2 Customer files 2 accept []" + inside + " 443"},
		"every port":                    {vip + `,"portforward":"disable"`, []string{web}, "1 Customer files 1 accept []" + inside + " "},
		"another port inside":           {vip + `,"portforward":"enable","protocol":"tcp","extport":"443","mappedport":"9100"`, []string{web, rule + `,"service":[{"name":"Print"}]`}, "2 Customer files 2 accept []" + inside + " 9100"},
		"some ports":                    {vip + `,"portforward":"enable","protocol":"tcp","extport":"440-450","mappedport":"9097-9107"`, []string{web, rule + `,"service":[{"name":"Print"}]`}, "2 Customer files 2 accept []" + inside + " 9097-9107"},
		"some ports, m to n":            {strings.Replace(vip, "1-to-1", "m-to-n", 1) + `,"portforward":"enable","protocol":"tcp","extport":"440-450","mappedport":"9097-9107"`, []string{web, rule + `,"service":[{"name":"Print"}]`}, "1 Customer files 1 accept [service]" + inside + " 9097-9107; 2 Customer files 2 accept [service]" + inside + " 9097-9107"},
		"the same ports, m to n":        {strings.Replace(vip, "1-to-1", "m-to-n", 1) + `,"portforward":"enable","protocol":"tcp","extport":"440-450","mappedport":"440-450"`, []string{rule + `,"service":[{"name":"Print"}]`}, "1 Customer files 1 accept [service]" + inside + " 440-450"},
		"the same ports":                {vip + `,"portforward":"enable","protocol":"tcp","extport":"440-450","mappedport":"440-450"`, []string{rule + `,"service":[{"name":"Print"}]`, web}, "2 Customer files 2 accept []" + inside + " 440-450"},
		"one port, m to n":              {strings.Replace(https, "1-to-1", "m-to-n", 1), []string{rule + `,"service":[{"name":"Print"}]`, web}, "2 Customer files 2 accept []" + inside + " 443"},
		"nobody says how they map":      {strings.Replace(vip, `,"portmapping-type":"1-to-1"`, "", 1) + `,"portforward":"enable","protocol":"tcp","extport":"440-450","mappedport":"9097-9107"`, []string{web}, "1 Customer files 1 accept [service]" + inside + " 9097-9107"},
		"some ports, shared":            {strings.Replace(vip, "static-nat", "load-balance", 1) + `,"portforward":"enable","protocol":"tcp","extport":"440-450","mappedport":"9097-9107"`, []string{web}, "1 Customer files 1 accept [service]" + inside + " 9097-9107"},
		"more ports inside":             {vip + `,"portforward":"enable","protocol":"tcp","extport":"440-450","mappedport":"9097-9110"`, []string{web}, "1 Customer files 1 accept [service]" + inside + " 9097-9110"},
		"fewer ports inside":            {vip + `,"portforward":"enable","protocol":"tcp","extport":"440-450","mappedport":"9097-9100"`, []string{web}, "1 Customer files 1 accept [service]" + inside + " 9097-9100"},
		"for another port":              {vip + `,"portforward":"enable","protocol":"tcp","extport":"8443","mappedport":"443"`, []string{web}, ""},
		"for UDP":                       {vip + `,"portforward":"enable","protocol":"udp","extport":"443","mappedport":"443"`, []string{web}, ""},
		"only for some":                 {strings.Replace(https, `"src-filter":[]`, `"src-filter":[{"range":"198.51.100.0/24"}]`, 1), []string{web}, "1 Customer files 1 accept [virtual_ip]" + inside + " 443"},
		"in a group":                    {https, []string{strings.Replace(web, `"dstaddr":[{"name":"Customer files"}]`, `"dstaddr":[{"name":"Servers"}]`, 1)}, "1 Customer files 1 accept []" + inside + " 443"},
		"a rule that is off":            {https, []string{web + `,"status":"disable"`}, ""},
		"a rule for others":             {https, []string{web + `,"srcaddr":[{"name":"PC"}]`}, ""},
		"a rule from another interface": {https, []string{strings.Replace(web, `"wan"`, `"sales"`, 1)}, ""},
		"a rule for all but it":         {https, []string{web + `,"dstaddr-negate":"enable"`}, ""},
		"a rule for all":                {https, []string{`"srcintf":[{"name":"wan"}]`}, ""},
		"a rule for users":              {https, []string{web + `,"users":[{"name":"anna"}]`}, "1 Customer files 1 accept [users]" + inside + " 443"},
		"a rule that blocks":            {https, []string{web + `,"action":"deny"`, web}, "1 Customer files 1 deny []" + inside + " 443; 2 Customer files 2 accept []" + inside + " 443"},
		"a rule for some hours":         {https, []string{web + `,"schedule":"night"`}, "1 Customer files 1 accept [schedule]" + inside + " 443"},
		"a rule that has ended":         {https, []string{web + `,"policy-expiry":"enable","policy-expiry-date-utc":"1577836800"`}, ""},
		"it leads elsewhere":            {https, []string{web + `,"dstintf":[{"name":"sales"}]`}, "1 Customer files 1 accept [to_interface]" + inside + " 443"},
		"it leads everywhere":           {https, []string{web + `,"dstintf":[{"name":"any"}]`}, "1 Customer files 1 accept []" + inside + " 443"},
		"it leads into the zone":        {strings.Replace(https, "10.0.40.12", "10.0.10.5", 1), []string{web + `,"dstintf":[{"name":"offices"}]`}, "1 Customer files 1 accept [] 10.0.10.5 443"},
		"nobody says where it leads":    {https, []string{web + `,"dstintf":null`}, "1 Customer files 1 accept [to_interface]" + inside + " 443"},
		"behind another router":         {strings.Replace(https, "10.0.40.12", "172.16.0.5", 1), []string{web}, "1 Customer files 1 accept [to_interface] 172.16.0.5 443"},
		"behind it, leads everywhere":   {strings.Replace(https, "10.0.40.12", "172.16.0.5", 1), []string{web + `,"dstintf":[{"name":"any"}]`}, "1 Customer files 1 accept [] 172.16.0.5 443"},
		"in two networks":               {strings.Replace(https, "10.0.40.12", "10.0.40.12-10.0.41.3", 1), []string{web}, "1 Customer files 1 accept [to_interface] 10.0.40.12-10.0.41.3 443"},
		"in two networks, to the last":  {strings.Replace(https, "10.0.40.12", "10.0.40.12-10.0.41.3", 1), []string{web + `,"dstintf":[{"name":"big"}]`}, "1 Customer files 1 accept [to_interface] 10.0.40.12-10.0.41.3 443"},
		"nobody knows the interface":    {https, []string{web + `,"dstintf":[{"name":"gone"}]`}, "1 Customer files 1 accept [to_interface]" + inside + " 443"},
		"on a member of the zone":       {strings.Replace(https, `"extintf":"wan"`, `"extintf":"twin1"`, 1), []string{strings.Replace(web, `"wan"`, `"offices"`, 1)}, "1 Customer files 1 accept []" + inside + " 443"},
		"one server by name":            {strings.Replace(vip, "static-nat", "server-load-balance", 1) + `,"server-type":"https","extport":"443","realservers":[{"type":"address","address":"Named","port":443,"status":"active"},{"type":"ip","ip":"10.0.40.12","port":443,"status":"active"}]`, []string{web}, "1 Customer files 1 accept [to_interface service] Named,10.0.40.12 "},
		"for another interface":         {strings.Replace(https, `"extintf":"wan"`, `"extintf":"sales"`, 1), []string{web}, "1 Customer files 1 accept [virtual_ip]" + inside + " 443"},
		"for every interface":           {strings.Replace(https, `"extintf":"wan"`, `"extintf":"any"`, 1), []string{web}, "1 Customer files 1 accept []" + inside + " 443"},
		"only over some":                {strings.Replace(https, `"srcintf-filter":[]`, `"srcintf-filter":[{"interface-name":"twin1"}]`, 1), []string{web}, "1 Customer files 1 accept [virtual_ip]" + inside + " 443"},
		"only for some services":        {strings.Replace(vip, `"service":[]`, `"service":[{"name":"Web"}]`, 1) + `,"portforward":"disable"`, []string{web}, "1 Customer files 1 accept [virtual_ip]" + inside + " "},
		"no port inside was sent":       {vip + `,"portforward":"enable","protocol":"tcp","extport":"443"`, []string{web}, "1 Customer files 1 accept [virtual_ip service]" + inside + " "},
		"a filter was not sent":         {strings.Replace(https, `"src-filter":[],`, ``, 1), []string{web}, "1 Customer files 1 accept [virtual_ip service]" + inside + " 443"},
		"two servers":                   {strings.Replace(vip, "static-nat", "server-load-balance", 1) + `,"server-type":"https","extport":"443","realservers":[{"type":"ip","ip":"10.0.40.12","port":443,"status":"active"},{"type":"ip","ip":"10.0.40.13","port":443,"status":"active"}]`, []string{web}, "1 Customer files 1 accept [service]" + inside + ",10.0.40.13 "},
		"to IPv6 (NAT46)":               {strings.NewReplacer(`"nat44":"enable"`, `"nat44":"disable"`, `"nat46":"disable"`, `"nat46":"enable"`).Replace(vip) + `,"portforward":"disable","ipv6-mappedip":"2001:db8::12"`, []string{web}, "1 Customer files 1 accept [to_interface] 2001:db8::12 "},
		"two with the same address":     {https + "|" + strings.Replace(https, "Customer files", "Second", 1), []string{strings.Replace(web, `[{"name":"Customer files"}]`, `[{"name":"Second"}]`, 1), web}, "1 Customer files 1 accept []" + inside + " 443; 2 Customer files 2 accept []" + inside + " 443"},
		"the address of the interface":  {strings.Replace(https, "203.0.113.11", "0.0.0.0", 1), []string{web}, "1 Customer files 1 accept [virtual_ip]" + inside + " 443"},
	} {
		conn, m := branch(t, c.rules...)
		if err := errors.Join(m.SetResults(fortigate.PathVIPs, raw(strings.Split("{"+strings.ReplaceAll(c.vip, "|", "}|{")+"}", "|")...)), m.SetResults(fortigate.PathVIPGroups, raw(`{"name":"Servers","interface":"wan","member":[{"name":"Customer files"}]}`))); err != nil {
			t.Fatal(err)
		}
		args := ask
		if strings.Contains(c.vip, "0.0.0.0") {
			args = strings.Replace(ask, "203.0.113.11", "203.0.113.2", 1)
		}
		if strings.Contains(c.vip, `"extintf":"twin1"`) {
			args = strings.Replace(ask, `"wan"`, `"offices"`, 1)
		}
		got, err := toolByName(t, conn, "find_deciding_rule").Call(t.Context(), json.RawMessage(args))
		if err != nil {
			t.Fatal(what, err)
		}
		text, _ := json.Marshal(got)
		var d struct {
			Result string `json:"result"`
			Note   string `json:"decision_note"`
			Rules  []struct {
				ID     int      `json:"id"`
				Place  int      `json:"place"`
				Name   string   `json:"name"`
				Action string   `json:"action"`
				Unsure []string `json:"unsure"`
				Inside []string `json:"inside"`
				Ports  string   `json:"inside_ports"`
			} `json:"virtual_ip_rules"`
		}
		if err := json.Unmarshal(text, &d); err != nil {
			t.Fatal(err)
		}
		var named []string
		for _, r := range d.Rules {
			named = append(named, fmt.Sprint(r.ID, " ", r.Name, " ", r.Place, " ", r.Action, " ", r.Unsure, " ", strings.Join(r.Inside, ","), " ", r.Ports))
		}
		if strings.Join(named, "; ") != c.want || strings.Contains(d.Note, "virtual_ip_rules has") != (c.want != "") {
			t.Errorf("%s: %q, want %q (%s)", what, named, c.want, d.Note)
		}
		if d.Result != "not known" || !strings.HasPrefix(d.Note, "Not known: ") || regexp.MustCompile(`(?i)\bblock`).MatchString(d.Note) || strings.Contains(d.Note, "same interface") {
			t.Errorf("%s: %s, %s", what, d.Result, d.Note)
		}
	}
}

// Very many rules for two virtual IPs with the same address, and for one with very many servers: the first ones are named,
// the others are counted.
func TestDecisionWithVeryManyRulesForAVirtualIP(t *testing.T) {
	t.Parallel()
	virtual := func(name, more string) string {
		return `{"name":"` + name + `","type":"static-nat","extip":"203.0.113.11","extintf":"wan","mappedip":[{"range":"10.0.40.12"}],"status":"enable","nat44":"enable","nat46":"disable","extaddr":[],"service":[],"src-filter":[],"srcintf-filter":[],"portforward":"disable"` + more + `}`
	}
	servers := []string{}
	for i := range 12 {
		servers = append(servers, fmt.Sprintf(`{"type":"ip","ip":"10.0.40.%d","port":443,"status":"active"}`, i+20))
	}
	rules := []string{}
	for i := range 45 { // the second virtual IP has the rules 1, 3, 5 and so on
		rules = append(rules, `"srcintf":[{"name":"wan"}],"dstaddr":[{"name":"`+[]string{"Second", "First"}[i%2]+`"}]`)
	}
	for range 7 { // these don't fit, so nobody counts them
		rules = append(rules, `"srcintf":[{"name":"sales"}],"dstaddr":[{"name":"First"}]`)
	}
	conn, m := branch(t, rules...)
	if err := m.SetResults(fortigate.PathVIPs, raw(virtual("First", ""), virtual("Second", `,"type":"server-load-balance","server-type":"ip","realservers":[`+strings.Join(servers, ",")+`]`))); err != nil {
		t.Fatal(err)
	}
	got, err := toolByName(t, conn, "find_deciding_rule").Call(t.Context(), json.RawMessage(`{"source_ip":"8.8.8.8","destination_ip":"203.0.113.11","port":443,"from_interface":"wan"}`))
	if err != nil {
		t.Fatal(err)
	}
	text, _ := json.Marshal(got)
	var d struct {
		Note  string `json:"decision_note"`
		More  int    `json:"more_virtual_ip_rules"`
		Rules []struct {
			Place  int      `json:"place"`
			IP     string   `json:"virtual_ip"`
			Inside []string `json:"inside"`
			More   int      `json:"more_inside"`
		} `json:"virtual_ip_rules"`
	}
	if err := json.Unmarshal(text, &d); err != nil || len(d.Rules) != 20 || d.More != 25 || !strings.Contains(d.Note, "25 more such rules come after these.") {
		t.Fatalf("%d rules and %d more (%v): %s", len(d.Rules), d.More, err, d.Note)
	}
	for i, r := range d.Rules {
		want := fmt.Sprint(i+1, []string{" Second 10 2", " First 1 0"}[i%2])
		if got := fmt.Sprint(r.Place, " ", r.IP, " ", len(r.Inside), " ", r.More); got != want {
			t.Errorf("%s, want %s", got, want)
		}
	}
}

// For IPv6 the names in the IPv6 destinations of a rule count, not those for IPv4.
func TestDecisionNamesTheRuleOfAVirtualIPForIPv6(t *testing.T) {
	t.Parallel()
	six := `"srcintf":[{"name":"wan"}],"srcaddr6":[{"name":"all"}],`
	conn, m := branch(t, six+`"dstaddr":[{"name":"Shop"}],"dstaddr6":[{"name":"all"}]`, six+`"dstaddr":[],"dstaddr6":[{"name":"Shop"}]`)
	if err := m.SetResults(fortigate.PathVIPs6, raw(`{"name":"Shop","type":"static-nat","extip":"2001:db8::11","mappedip":"2001:db8:1::12","nat66":"enable","nat64":"disable","portforward":"disable","src-filter":[]}`)); err != nil {
		t.Fatal(err)
	}
	got, err := toolByName(t, conn, "find_deciding_rule").Call(t.Context(), json.RawMessage(`{"source_ip":"2001:db8:9::1","destination_ip":"2001:db8::11","port":443,"from_interface":"wan","to_interface":"print"}`))
	text, _ := json.Marshal(got)
	if want := `"virtual_ip_rules":[{"id":2,"place":2,"action":"accept","unsure":["to_interface"],"virtual_ip":"Shop","inside":["2001:db8:1::12"]}]`; err != nil || !strings.Contains(string(text), want) {
		t.Errorf("%s %v, want %s", text, err, want)
	}
}

// A finding about an open server says which address the server has, as far as the review read it.
func TestServerFindingNamesTheAddress(t *testing.T) {
	t.Parallel()
	const virtual = ": no address object, most likely a virtual IP. The address inside is on the FortiGate under Virtual IPs, and in list_nat_rules."
	six := `"srcaddr6":[{"name":"all"}],"dstaddr6":[{"name":"Server"}]`
	for what, c := range map[string]struct{ more, want string }{
		"an address":                      {``, " looks at it. Server is 192.0.2.10."},
		"two of them, and a network":      {`"dstaddr":[{"name":"Server"},{"name":"Net"}]`, " looks at it. Server is 192.0.2.10, Net is 10.0.7.0 to 10.0.7.255."},
		"more than three":                 {`"dstaddr":[{"name":"Server"},{"name":"Net"},{"name":"One"},{"name":"Two"},{"name":"Three"}]`, " looks at it. Server is 192.0.2.10, Net is 10.0.7.0 to 10.0.7.255, One is 10.0.0.1, and 2 more."},
		"a virtual IP":                    {`"dstaddr":[{"name":"Shop"}]`, " looks at it. Shop" + virtual},
		"an address and a virtual IP":     {`"dstaddr":[{"name":"One"},{"name":"Shop"}]`, " looks at it. One is 10.0.0.1. Shop" + virtual},
		"a group":                         {`"dstaddr":[{"name":"Both"}]`, " looks at it."},
		"the name of a computer":          {`"dstaddr":[{"name":"Named"}]`, " looks at it."},
		"an address that nobody can read": {`"dstaddr":[{"name":"Odd"}]`, " looks at it."},
		"everything":                      {`"dstaddr":[{"name":"all"}]`, " looks at it."},
		"everything but it":               {`"dstaddr-negate":"enable"`, " looks at it."},
		"everything, and an address":      {`"dstaddr":[{"name":"all"},{"name":"One"}]`, " looks at it."},
		"nothing":                         {`"dstaddr":[{"name":"none"},{"name":"One"}]`, " looks at it. One is 10.0.0.1."},
		"IPv4 and IPv6":                   {six, " looks at it. Server is 192.0.2.10, Server is 2001:db8::10."},
		"only IPv6 is open":               {six + `,"srcaddr":[{"name":"One"}]`, " looks at it. Server is 2001:db8::10."},
		"only IPv4 is open":               {six + `,"srcaddr6":[{"name":"Server"}]`, " looks at it. Server is 192.0.2.10."},
		"with a schedule":                 {`"schedule":"office"`, " looks at it. Server is 192.0.2.10. It applies only during its schedule, office"},
	} {
		conn, m := serverLab(t, c.more)
		if err := errors.Join(
			m.SetResults(fortigate.PathAddresses, raw(`{"name":"all","type":"ipmask","subnet":"0.0.0.0 0.0.0.0"}`, `{"name":"none","type":"ipmask","subnet":"0.0.0.0 255.255.255.255"}`, `{"name":"Server","type":"ipmask","subnet":"192.0.2.10 255.255.255.255"}`,
				`{"name":"Net","type":"ipmask","subnet":"10.0.7.0 255.255.255.0"}`, `{"name":"One","type":"ipmask","subnet":"10.0.0.1 255.255.255.255"}`, `{"name":"Two","type":"ipmask","subnet":"10.0.0.2 255.255.255.255"}`,
				`{"name":"Three","type":"ipmask","subnet":"10.0.0.3 255.255.255.255"}`, `{"name":"Named","type":"fqdn","fqdn":"shop.example"}`, `{"name":"Odd","type":"ipmask","subnet":"what"}`)),
			m.SetResults(fortigate.PathAddrGroups, raw(`{"name":"Both","member":[{"name":"One"},{"name":"Two"}],"exclude":"disable"}`)),
			m.SetResults(fortigate.PathAddresses6, raw(`{"name":"Server","type":"ipprefix","ip6":"2001:db8::10/128"}`)), m.SetResults(fortigate.PathAddrGroups6, raw()),
		); err != nil {
			t.Fatal(err)
		}
		if got := serverDetail(t, conn); !strings.Contains(got, c.want) || c.want == " looks at it." && !strings.HasSuffix(got, c.want) {
			t.Errorf("%s: %q, want %q", what, got, c.want)
		}
	}
	// One without a name can be any that is missing, and a list that nobody could read says nothing about a name.
	for what, set := range map[string]func(*fortios.Server) error{
		"one without a name": func(m *fortios.Server) error {
			return m.SetResults(fortigate.PathAddresses, raw(`{"type":"ipmask","subnet":"10.0.0.1 255.255.255.255"}`, `{"name":"all","type":"ipmask","subnet":"0.0.0.0 0.0.0.0"}`))
		},
		"not read": func(m *fortios.Server) error { m.Hidden[fortigate.PathAddresses] = true; return nil },
	} {
		conn, m := serverLab(t, ``)
		if err := set(m); err != nil {
			t.Fatal(err)
		}
		if got := serverDetail(t, conn); !strings.HasSuffix(got, " looks at it.") {
			t.Errorf("%s: %q", what, got)
		}
	}
}

func serverDetail(t *testing.T, conn *fortigate.Connector) string {
	t.Helper()
	d, _ := conn.Device("")
	rep, err := conn.Review(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range rep.Findings {
		if f.ID == "FGT-011" {
			return f.Detail
		}
	}
	return "no finding"
}

// With the setting that hides them, a public address in the finding has a stand-in, and one of your own network stays.
func TestServerFindingHidesAPublicAddress(t *testing.T) {
	t.Parallel()
	for _, hide := range []bool{true, false} {
		_, m := serverLab(t, `"dstaddr":[{"name":"Outside"},{"name":"Inside"}]`)
		if err := m.SetResults(fortigate.PathAddresses, raw(`{"name":"Outside","type":"ipmask","subnet":"198.51.100.7 255.255.255.255"}`, `{"name":"Inside","type":"ipmask","subnet":"10.0.0.1 255.255.255.255"}`)); err != nil {
			t.Fatal(err)
		}
		ts := httptest.NewTLSServer(m)
		t.Cleanup(ts.Close)
		sum := sha256.Sum256(ts.Certificate().Raw)
		cl, err := fortigate.NewClient(fortigate.DeviceConfig{Name: "lab", URL: ts.URL, VDOM: "root", Token: token, PinSHA256: devicetls.FormatPin(sum[:]), Hide: hide})
		if err != nil {
			t.Fatal(err)
		}
		conn, err := fortigate.New(cl)
		if err != nil {
			t.Fatal(err)
		}
		tools, err := mcpserver.NewTools(mcpserver.Options{Audit: &keepsLines{}}, conn)
		if err != nil {
			t.Fatal(err)
		}
		res := tools.RunLink(t.Context(), link.Call{Tool: "review_firewall", Args: json.RawMessage(`{"check":"FGT-011"}`)})
		text := strings.Join(res.Texts, "\n")
		if res.Failed || strings.Contains(text, "198.51.100.7") == hide || !strings.Contains(text, "Inside is 10.0.0.1.") || strings.Contains(text, "Outside is public-") != hide {
			t.Errorf("hidden %t: %s", hide, text)
		}
	}
}

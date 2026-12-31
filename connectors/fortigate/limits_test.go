// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/connectors/fortigate"
)

// Two policies let everything through. The first one has one more field, the second one stands
// behind it. What the first one says decides which findings are right.
func TestLimitedPolicy(t *testing.T) {
	t.Parallel()
	const noSource = `"srcaddr":[],`
	for _, x := range []struct {
		name, first, second string // more fields of the two
		findings            string // about policy 1, and whether policy 2 is hidden
		gaps                string
		shows               string // in the list of policies
	}{
		{"nothing more", ``, ``, "FGT-001 1, FGT-001 2, FGT-006 2", "", ""},
		{"what a FortiGate sends for an ordinary policy", `"tos":"0x00","tos-mask":"0x00","sgt-check":"disable","reputation-minimum":0,"match-vip":"disable","ztna-status":"disable","ztna-ems-tag":[],"vlan-filter":"","internet-service-src":"disable","policy-expiry":"disable","policy-expiry-date":"0000-00-00 00:00:00"`, ``, "FGT-001 1, FGT-001 2, FGT-006 2", "", ""},
		{"a group of the directory", `"fsso-groups":[{"name":"CN=IT"}]`, ``, "FGT-001 2", "FGT-001, FGT-006", `"users":["CN=IT"]`},
		{"a tag", `"ztna-status":"enable","ztna-ems-tag":[{"name":"clean"},{"name":"managed"}],"ztna-tags-match-logic":"and"`, ``, "FGT-001 2", "FGT-001, FGT-006", `"other_limits":["ztna-ems-tag: clean, managed","ztna-tags-match-logic: and"]`},
		{"a vendor by number", `"src-vendor-mac":[{"id":7}]`, ``, "FGT-001 2", "FGT-001, FGT-006", `"other_limits":["src-vendor-mac: 7"]`},
		{"a switch without a value", `"sgt-check":"enable"`, ``, "FGT-001 2", "FGT-001, FGT-006", `"other_limits":["sgt-check"]`},
		{"a tag in the packet", `"sgt-check":"enable","sgt":[{"id":5},{"id":6}]`, ``, "FGT-001 2", "FGT-001, FGT-006", `"other_limits":["sgt-check: 5, 6"]`},
		{"everything without a tag", `"ztna-ems-tag":[{"name":"managed"}],"ztna-ems-tag-negate":"enable"`, ``, "FGT-001 2", "FGT-001, FGT-006", `"other_limits":["ztna-ems-tag: not managed"]`},
		{"not this mark", `"tos":"0x10","tos-mask":"0xff","tos-negate":"enable"`, ``, "FGT-001 2", "FGT-001, FGT-006", `"other_limits":["tos-mask: not 0x10, mask 0xff"]`},
		{"a destination of zero trust", `"ztna-destination":[{"name":"wiki"}]`, ``, "FGT-001 2", "FGT-001, FGT-006", `"other_limits":["ztna-destination: wiki"]`},
		{"names from a connector", noSource + `"internet-service-src":"enable","network-service-src-dynamic":[{"name":"cloud"}]`, ``, "FGT-001 2", "", `"source_internet_services":["cloud"]`},
		{"IPv6 from everywhere, IPv4 from an internet service", noSource + `"internet-service-src":"enable","srcaddr6":[{"name":"all"}],"dstaddr6":[{"name":"all"}]`, ``, "FGT-001 1, FGT-001 2", "", ""},
		{"IPv6 to everywhere, IPv4 to an internet service", `"dstaddr":[],"internet-service":"enable","srcaddr6":[{"name":"all"}],"dstaddr6":[{"name":"all"}]`, ``, "FGT-001 1, FGT-001 2", "", ""},
		{"IPv4 from everywhere, IPv6 from an internet service", `"internet-service6-src":"enable","dstaddr6":[{"name":"all"}]`, ``, "FGT-001 1, FGT-001 2, FGT-006 2", "", `"other_limits":["internet-service6-src"]`},
		{"IPv6 from an internet service only", noSource + `"srcaddr6":[{"name":"all"}],"dstaddr6":[{"name":"all"}],"internet-service6-src":"enable"`, ``, "FGT-001 2", "", `"other_limits":["internet-service6-src"]`},
		{"IPv6 to an internet service only", noSource + `"srcaddr6":[{"name":"all"}],"dstaddr6":[{"name":"all"}],"internet-service6":"enable"`, ``, "FGT-001 2", "", `"other_limits":["internet-service6"]`},
		{"addresses to that don't count", `"internet-service":"enable"`, ``, "FGT-001 2", "", ""},
		{"a device of the fabric", `"fabric-policy":{"from":"branch","to":""}`, ``, "FGT-001 2", "FGT-001, FGT-006", `"other_limits":["fabric-policy: from branch"]`},
		{"two devices of the fabric", `"fabric-policy":{"from":"branch","to":"office","new":"Sesame"}`, ``, "FGT-001 2", "FGT-001, FGT-006", `"other_limits":["fabric-policy: from branch, new, to office"]`},
		{"a device of the fabric with the name 0", `"fabric-policy":{"from":"0","to":""}`, ``, "FGT-001 2", "FGT-001, FGT-006", `"other_limits":["fabric-policy: from 0"]`},
		{"no device of the fabric", `"fabric-policy":{"from":"","to":""}`, ``, "FGT-001 1, FGT-001 2, FGT-006 2", "", ""},
		{"from IPv4 to IPv6, as in Fortinet's guide", `"nat46":"enable","dstaddr":[{"name":"vip46"}],"srcaddr6":[{"name":"all"}],"dstaddr6":[{"name":"all"}]`, ``, "FGT-001 2", "FGT-001", `"other_limits":["nat46"]`},
		{"from IPv6 to IPv4", `"nat64":"enable"`, ``, "FGT-001 2", "FGT-001, FGT-006", `"other_limits":["nat64"]`},
		{"IPv4 from everywhere, IPv6 from one network", `"srcaddr6":[{"name":"LAN6"}],"dstaddr6":[{"name":"all"}]`, ``, "FGT-001 1, FGT-001 2, FGT-006 2", "", ""},
		{"IPv6 from everywhere with a tag", noSource + `"srcaddr6":[{"name":"all"}],"dstaddr6":[{"name":"all"}],"ztna-ems-tag6":[{"name":"clean"}]`, ``, "FGT-001 2", "FGT-001", ""},
		{"RDP over IPv6 from the internet", noSource + `"internet-service-src":"enable","srcaddr6":[{"name":"all"}],"dstaddr6":[{"name":"server"}],"srcintf":[{"name":"port1"}],"service":[{"name":"RDP"}]`, ``, "FGT-001 2, FGT-003 1", "", ""},
		{"an end", `"policy-expiry":"enable","policy-expiry-date":"2027-01-31 00:00:00"`, ``, "FGT-001 1, FGT-001 2", "FGT-006", `"expires":"2027-01-31 00:00:00"`},
		{"blocks, but not for virtual IPs", `"action":"deny","match-vip":"disable"`, ``, "FGT-001 2", "FGT-006", `"other_limits":["match-vip: disable"]`},
		{"blocks", `"action":"deny","match-vip":"enable"`, ``, "FGT-001 2, FGT-006 2", "", ""},
		{"not from these addresses", `"srcaddr":[{"name":"LAN"}],"srcaddr-negate":"enable"`, `"srcaddr":[{"name":"DMZ"}]`, "", "FGT-001, FGT-006", `"negated":true`},
		{"IPv4 from everywhere, not from these IPv6 addresses", `"srcaddr6":[{"name":"LAN6"}],"dstaddr6":[{"name":"all"}],"srcaddr6-negate":"enable"`, ``, "FGT-001 1, FGT-001 2, FGT-006 2", "", `"negated":true`},
		{"no service at all", `"service":[{"name":"ALL"},{"name":"DNS"}],"service-negate":"enable"`, ``, "FGT-001 2", "", `"negated":true`},
		{"no service at all, from the internet", `"srcintf":[{"name":"port1"}],"service":[{"name":"ALL"}],"service-negate":"enable"`, ``, "FGT-001 2", "", ""},
		{"the same internet service twice", noSource + `"internet-service-src":"enable","internet-service-src-name":[{"name":"Tor"}]`, noSource + `"internet-service-src":"enable","internet-service-src-name":[{"name":"Tor"}]`, "", "FGT-006", ""},
		{"negated addresses behind everything", ``, `"srcaddr":[{"name":"LAN"}],"srcaddr-negate":"enable"`, "FGT-001 1, FGT-006 2", "", ""},
		{"a minimum reputation", `"reputation-minimum":3,"reputation-direction":"source"`, ``, "FGT-001 2", "FGT-001, FGT-006", `"other_limits":["reputation-minimum: 3, source"]`},
		{"two lists of internet services", noSource + `"internet-service-src":"enable","internet-service-src-name":[{"name":"Tor"}],"internet-service-src-custom-group":[{"name":"own"}]`,
			noSource + `"internet-service-src":"enable","internet-service-src-fortiguard":[{"name":"Botnet"}]`, "", "", `"source_internet_services":["Tor","own"]`},
		{"an internet service behind everything", ``, noSource + `"internet-service-src":"enable"`, "FGT-001 1, FGT-006 2", "", ""},
		{"an internet service behind one network", `"srcaddr":[{"name":"LAN"}]`, noSource + `"internet-service-src":"enable"`, "", "", ""},
		{"addresses that don't count", `"internet-service-src":"enable","internet-service-src-name":[{"name":"Tor"}]`, ``, "FGT-001 2", "", ""},
		{"the same, from the internet", `"internet-service-src":"enable","srcintf":[{"name":"port1"}],"service":[{"name":"RDP"}]`, ``, "FGT-001 2", "", ""},
		{"RDP from everywhere over IPv6, but only IPv4 leads somewhere", `"srcaddr":[{"name":"LAN"}],"srcaddr6":[{"name":"all"}],"srcintf":[{"name":"port1"}],"service":[{"name":"RDP"}]`, ``, "FGT-001 2", "", ""},
		{"from everywhere to an internet service", `"srcintf":[{"name":"port1"}],"dstaddr":[],"internet-service":"enable","internet-service-name":[{"name":"Mail"}],"service":[]`, ``, "FGT-001 2", "FGT-003, FGT-011", ""},
		{"to an internet service, behind the web", `"service":[{"name":"HTTPS"}]`, `"dstaddr":[],"internet-service":"enable","internet-service-name":[{"name":"Mail"}],"service":[]`, "", "FGT-006", ""},
		{"to everything but an internet service, behind the web", `"service":[{"name":"HTTPS"}]`, `"dstaddr":[],"internet-service":"enable","internet-service-name":[{"name":"Mail"}],"internet-service-negate":"enable","service":[]`, "", "", ""},
		{"to an internet service, behind no service at all", `"service":[{"name":"ALL"}],"service-negate":"enable"`, `"dstaddr":[],"internet-service":"enable","internet-service-name":[{"name":"Mail"}],"service":[]`, "", "", ""},
		{"every service but one, from the internet", `"srcintf":[{"name":"port1"}],"service":[{"name":"DNS"}],"service-negate":"enable"`, ``, "FGT-001 2", "FGT-001, FGT-003, FGT-011", `"negated":true`},
		{"from everywhere but one network, from the internet", `"srcintf":[{"name":"port1"}],"srcaddr":[{"name":"LAN"}],"srcaddr-negate":"enable"`, ``, "FGT-001 2", "FGT-001, FGT-003, FGT-011", ""},
		{"RDP from everywhere but one country", `"srcintf":[{"name":"port1"}],"srcaddr":[{"name":"XY"}],"srcaddr-negate":"enable","service":[{"name":"RDP"}]`, ``, "FGT-001 2", "FGT-003, FGT-011", ""},
		{"to everywhere but one network", `"dstaddr":[{"name":"LAN"}],"dstaddr-negate":"enable"`, ``, "FGT-001 2", "FGT-001", ""},
		{"to everywhere but an internet service", `"srcintf":[{"name":"port1"}],"dstaddr":[],"internet-service":"enable","internet-service-name":[{"name":"Tor"}],"internet-service-negate":"enable"`, ``, "FGT-001 2", "FGT-001, FGT-003, FGT-011", ""},
		{"from everywhere but one network, over IPv6", noSource + `"srcaddr6":[{"name":"LAN6"}],"dstaddr6":[{"name":"all"}],"srcaddr6-negate":"enable"`, ``, "FGT-001 2", "FGT-001", ""},
		{"web from one network but not to another", `"srcaddr":[{"name":"LAN"}],"dstaddr":[{"name":"DMZ"}],"dstaddr-negate":"enable"`, ``, "FGT-001 2", "", ""},
		{"every service but this, from the internet", `"srcintf":[{"name":"port1"}],"service":[{"name":"RDP"}],"service-negate":"enable"`, ``, "FGT-001 2", "FGT-001, FGT-003, FGT-011", ""},
		{"not from anywhere", `"srcaddr-negate":"enable"`, ``, "FGT-001 2", "", `"negated":true`},
		{"a tag, from the internet", `"ztna-geo-tag":[{"name":"CH"}],"srcintf":[{"name":"port1"}],"service":[{"name":"RDP"}]`, ``, "FGT-001 2", "FGT-003, FGT-011", ""},
		{"an internet service for IPv6 behind everything in IPv4", ``, `"dstaddr":[],"srcaddr6":[{"name":"all"}],"internet-service6":"enable","internet-service6-name":[{"name":"Mail"}]`, "FGT-001 1", "", ""},
	} {
		conn, m := lab(t, time.Now())
		policy := func(id int, more string) json.RawMessage {
			all := map[string]any{}
			for _, s := range []string{`{"status":"enable","action":"accept","srcintf":[{"name":"port2"}],"dstintf":[{"name":"port3"}],"srcaddr":[{"name":"all"}],"dstaddr":[{"name":"all"}],"service":[{"name":"ALL"}],"schedule":"always","logtraffic":"all"}`,
				fmt.Sprintf(`{%s}`, strings.TrimSuffix(more, ",")), fmt.Sprintf(`{"policyid":%d}`, id)} {
				if err := json.Unmarshal([]byte(s), &all); err != nil {
					t.Fatal(x.name, err)
				}
			}
			b, _ := json.Marshal(all)
			return b
		}
		if err := m.SetResults(fortigate.PathPolicies, []json.RawMessage{policy(1, x.first), policy(2, x.second)}); err != nil {
			t.Fatal(err)
		}
		d, _ := conn.Device("")
		policies, err := d.Policies(t.Context())
		if err != nil {
			t.Fatal(x.name, err)
		}
		if b, _ := json.Marshal(policies[0]); !strings.Contains(string(b), x.shows) || x.shows == "" && x.gaps == "" && strings.Contains(string(b), "limits") {
			t.Errorf("%s: the list says %s", x.name, b)
		}
		r := fortigate.Review(fortigate.ReviewInput{Policies: policies, Interfaces: []fortigate.Interface{{Name: "port1", Role: "wan"}}, Hits: []fortigate.PolicyHits{}})
		var found, gaps []string
		for _, f := range r.Findings {
			found = append(found, fmt.Sprintf("%s %d", f.ID, f.PolicyID))
		}
		for _, g := range r.NotChecked {
			if strings.Contains(g.Reason, "Not judged: policy 1.") || strings.Contains(g.Reason, "Not judged: whether policy 1 hides") {
				gaps = append(gaps, g.ID)
			}
		}
		slices.Sort(found)
		if strings.Join(found, ", ") != x.findings || strings.Join(gaps, ", ") != x.gaps {
			t.Errorf("%s: found %q, not judged %q", x.name, found, gaps)
		}
	}
}

// A policy that another one hides is no question any more, and a check can have two reasons.
func TestReasonsNotToJudge(t *testing.T) {
	t.Parallel()
	open := fortigate.Policy{Enabled: true, Action: "accept", From: []string{"port2"}, To: []string{"port1"}, Sources: []string{"all"}, Destinations: []string{"all"}, Services: []string{"ALL"}}
	limited, last := open, open
	limited.ID, limited.OtherLimits, open.ID, last.ID, last.Action = 1, []string{"vlan-filter: 1-5"}, 2, 3, "deny"
	reasons := func(policies ...fortigate.Policy) map[string]string {
		r := fortigate.Review(fortigate.ReviewInput{Policies: policies, Interfaces: []fortigate.Interface{{Name: "port1", Role: "wan"}}, ZonesUnread: errors.New("no answer")})
		out := map[string]string{}
		for _, g := range r.NotChecked {
			out[g.ID] = g.Reason
		}
		return out
	}
	web, webLast := limited, last // both would hide the last one, and the open one does it for sure
	web.Services, webLast.Services = []string{"HTTPS"}, []string{"HTTPS"}
	if got := reasons(web, open, webLast)["FGT-006"]; got != "" {
		t.Errorf("the last one is hidden for sure, but: %s", got)
	}
	var many []fortigate.Policy
	for i := range 8 {
		limited.ID, limited.Name = i+1, "Guests"
		many = append(many, limited)
	}
	if got := reasons(many...)["FGT-002"]; !strings.Contains(got, "policies 1, 2, 3, 4, 5, 6, 7, 8.") {
		t.Errorf("not every policy is named: %s", got)
	}
	limited.ID, limited.Name = 1, ""
	got := reasons(limited, last)
	if !strings.Contains(got["FGT-006"], "whether policy 1 hides") {
		t.Errorf("nothing says that the last one may be hidden: %v", got)
	}
	if r := got["FGT-002"]; !strings.Contains(r, "could not be read") || !strings.Contains(r, "Not judged: policy 1.") {
		t.Errorf("one of the two reasons is missing: %s", r)
	}
}

// Nobody knows what a new field does. The policy may apply to less, so it is no finding. The
// field's value is not shown, because it could be a secret.
func TestUnknownPolicyField(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		field   string
		value   any
		limited bool
	}{
		{"new-match", "Sesame", true}, {"internet-service6-new", "Sesame", true}, {"internet-service6-src-new", "enable", true}, {"internet-service-new", "enable", true}, {"new-match", []map[string]string{{"name": "Sesame"}}, true}, {"new-match", "enable", true}, {"new-match", 7, true},
		{"new-match", map[string]string{"x": "Sesame"}, true}, {"new-match", map[string]string{"x": "", "y": "disable"}, false}, {"new-match", true, true}, {"new-match", "disable", false}, {"new-match", "", false},
		{"new-match", 0, false}, {"new-match", []any{}, false}, {"new-match", nil, false}, {"new-match", false, false}, {"new-match", map[string]string{}, false},
		{"webfilter-profile", "strict", false}, {"tcp-mss-sender", 1400, false},
	} {
		conn, m := lab(t, time.Now())
		list := []map[string]string{{"name": "all"}}
		p := map[string]any{"policyid": 1, "status": "enable", "action": "accept", "srcintf": []map[string]string{{"name": "port2"}}, "dstintf": []map[string]string{{"name": "port3"}},
			"srcaddr": list, "dstaddr": list, "service": []map[string]string{{"name": "ALL"}}, "schedule": "always", "logtraffic": "all", c.field: c.value}
		if err := m.SetResults(fortigate.PathPolicies, []any{p}); err != nil {
			t.Fatal(err)
		}
		d, _ := conn.Device("")
		rep, err := conn.Review(t.Context(), d)
		if err != nil {
			t.Fatal(err)
		}
		found := slices.ContainsFunc(rep.Findings, func(f fortigate.Finding) bool { return f.ID == "FGT-001" })
		named := slices.ContainsFunc(rep.NotChecked, func(g fortigate.Gap) bool { return g.ID == "FGT-001" })
		b := answer(t, conn, "list_firewall_rules")
		if found == c.limited || named != c.limited || strings.Contains(b, `"other_limits":["`+c.field+`"]`) != c.limited || strings.Contains(b, "Sesame") {
			t.Errorf("%s %v: found %t, not checked %v, %s", c.field, c.value, found, rep.NotChecked, b)
		}
	}
}

// These fields limit nothing: those that a FortiGate 7.4.14 always sends with a value, and those
// that people often set. The policy with all of them is judged as if they weren't there.
func TestFieldsThatLimitNothing(t *testing.T) {
	t.Parallel()
	conn, m := lab(t, time.Now())
	const open = `"policyid":1,"q_origin_key":1,"name":"Open","status":"enable","action":"accept","srcintf":[{"name":"port2"}],"dstintf":[{"name":"port3"}],"srcaddr":[{"name":"all"}],"dstaddr":[{"name":"all"}],"service":[{"name":"ALL"}],"schedule":"always","logtraffic":"all"`
	//nolint:misspell // one name has the British spelling, and it is FortiOS's own
	const always = `"uuid":"00000000-0000-51f1-0000-000000000001","uuid-idx":15849,"ztna-tags-match-logic":"or","reputation-direction":"destination","reputation-direction6":"destination",
		"firewall-session-dirty":"check-all","policy-behaviour-type":"standard","ip-version-type":"ipv4","anti-replay":"enable","geoip-match":"physical-location","inspection-mode":"flow",
		"profile-type":"single","profile-protocol-options":"default","ssl-ssh-profile":"no-inspection","auto-asic-offload":"enable","np-acceleration":"enable","wanopt-detection":"active","wanopt-passive-opt":"default",
		"nat":"enable","port-preserve":"enable","vlan-cos-fwd":255,"vlan-cos-rev":255,"outbound":"enable","natip":"0.0.0.0 0.0.0.0","match-vip":"enable","comments":"x",
		"policy-offload":"enable","cgn-resource-quota":16,"cgn-session-quota":16777215`
	const often = `"utm-status":"enable","av-profile":"x","webfilter-profile":"x","ips-sensor":"x","llm-profile":"x","application-list":"x","dnsfilter-profile":"x","file-filter-profile":"x","dlp-profile":"x",
		"emailfilter-profile":"x","waf-profile":"x","voip-profile":"x","traffic-shaper":"x","traffic-shaper-reverse":"x","per-ip-shaper":"x","ippool":"enable","poolname":[{"name":"x"}],
		"fixedport":"enable","session-ttl":"300","tcp-mss-sender":1400,"tcp-mss-receiver":1400,"label":"x","global-label":"x","logtraffic-start":"enable","capture-packet":"enable",
		"schedule-timeout":"enable","block-notification":"enable","diffserv-forward":"enable","diffservcode-forward":"001010","custom-log-fields":[{"field-id":"x"}],"replacemsg-override-group":"x"`
	if err := m.SetResults(fortigate.PathPolicies, json.RawMessage("[{"+open+","+always+","+often+"}]")); err != nil {
		t.Fatal(err)
	}
	d, _ := conn.Device("")
	r, err := conn.Review(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}
	if b := answer(t, conn, "list_firewall_rules"); !slices.ContainsFunc(r.Findings, func(f fortigate.Finding) bool { return f.ID == "FGT-001" }) || strings.Contains(b, "other_limits") {
		t.Errorf("a field that limits nothing counts as a limit: %s", b)
	}
}

func answer(t *testing.T, conn *fortigate.Connector, tool string) string {
	t.Helper()
	out, err := toolByName(t, conn, tool).Call(t.Context(), argsOf(tool))
	if err != nil {
		t.Fatal(tool, err)
	}
	b, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// A policy for every service but one that nobody knows is one question, not two. An unknown
// service that leads nowhere is none.
func TestUnknownServiceOfAnUnclearPolicy(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		more   string
		named  bool // with its service
		judged bool
	}{"unknown": {`"dstaddr":[{"name":"server"}]`, true, false}, "all but the unknown one": {`"dstaddr":[{"name":"server"}],"service-negate":"enable"`, false, false}, "leads nowhere": {`"dstaddr":[]`, false, true}} {
		conn, m := lab(t, time.Now())
		if err := m.SetResults(fortigate.PathPolicies, json.RawMessage(`[{"policyid":1,"status":"enable","action":"accept","srcintf":[{"name":"port1"}],"dstintf":[{"name":"port2"}],"srcaddr":[{"name":"all"}],"service":[{"name":"Gone"}],"schedule":"always",`+c.more+`}]`)); err != nil {
			t.Fatal(err)
		}
		d, _ := conn.Device("")
		r, err := conn.Review(t.Context(), d)
		if err != nil {
			t.Fatal(err)
		}
		reasons := ""
		for _, g := range r.NotChecked {
			if g.ID == "FGT-003" {
				reasons += g.Reason
			}
		}
		if strings.Contains(reasons, "with Gone") != c.named || (reasons == "") != c.judged {
			t.Errorf("%s: %q", name, reasons)
		}
	}
}

// The finding about an open service names only where everybody gets for sure. What may be open too
// counts as not judged.
func TestWhereAPolicyLeads(t *testing.T) {
	t.Parallel()
	const (
		over6 = `"srcaddr6":[{"name":"all"}],"dstaddr6":[{"name":"srv6"}]`
		mail  = `"srcaddr":[{"name":"all"}],"dstaddr":[],"internet-service":"enable","internet-service-name":[{"name":"Mail"}],`
		but   = `"srcaddr":[{"name":"all"}],"dstaddr":[{"name":"LAN"}],"dstaddr-negate":"enable"`
	)
	for name, x := range map[string]struct {
		fields, want string
		notJudged    bool
	}{
		"IPv4 only":                   {`"srcaddr":[{"name":"all"}],"dstaddr":[{"name":"web4"},{"name":"web5"}]`, "web4, web5", false},
		"both the same":               {`"srcaddr":[{"name":"all"}],"dstaddr":[{"name":"all"}],"srcaddr6":[{"name":"all"}],"dstaddr6":[{"name":"all"}]`, "all", false},
		"both, not the same":          {`"srcaddr":[{"name":"all"}],"dstaddr":[{"name":"web4"}],` + over6, "web4 and srv6", false},
		"IPv4 for the office":         {`"srcaddr":[{"name":"LAN"}],"dstaddr":[{"name":"web4"}],` + over6, "srv6", false},
		"IPv4 to an internet service": {mail + over6, "srv6", true},
		"the same, for some users":    {mail + over6 + `,"groups":[{"name":"IT"}]`, "", true},
		"IPv4 for everybody but one":  {`"srcaddr":[{"name":"LAN"}],"srcaddr-negate":"enable","dstaddr":[{"name":"web4"}],` + over6, "srv6", true},
		"to everything but one":       {but, "everything but LAN", false},
		"the same, and one in IPv6":   {but + "," + over6, "srv6 and everything but LAN", false},
		"open in IPv4, maybe in IPv6": {`"srcaddr":[{"name":"all"}],"dstaddr":[{"name":"web4"}],"srcaddr6":[{"name":"LAN6"}],"srcaddr6-negate":"enable","dstaddr6":[{"name":"srv6"}]`, "web4", true},
	} {
		for _, gone := range []bool{false, true} { // with a service that nobody knows
			services, on := `{"name":"RDP"}`, "RDP"
			if gone {
				services, on = services+`,{"name":"Gone"}`, "RDP, Gone"
			}
			conn, m := lab(t, time.Now())
			policy := `{"policyid":1,"status":"enable","action":"accept","srcintf":[{"name":"port1"}],"dstintf":[{"name":"port2"}],"service":[` + services + `],"schedule":"always","logtraffic":"all",` + x.fields + `}`
			if err := m.SetResults(fortigate.PathPolicies, []json.RawMessage{json.RawMessage(policy)}); err != nil {
				t.Fatal(err)
			}
			d, _ := conn.Device("")
			rep, err := conn.Review(t.Context(), d)
			if err != nil {
				t.Fatal(err)
			}
			detail, reasons := "", ""
			for _, f := range rep.Findings {
				if f.ID == "FGT-003" {
					detail += f.Detail
				}
			}
			for _, g := range rep.NotChecked {
				if g.ID == "FGT-003" {
					reasons += g.Reason
				}
			}
			if x.want == "" && detail != "" || x.want != "" && !strings.Contains(detail, "is allowed to "+x.want+" on "+on+".") {
				t.Errorf("%s, %t: want %q in %q", name, gone, x.want, detail)
			}
			if n := strings.Count(reasons, "Not judged: policy 1. "); n > 1 || (n == 1) != x.notJudged || gone && reasons == "" || !gone && !x.notJudged && reasons != "" {
				t.Errorf("%s, %t: not judged for %q", name, gone, reasons)
			}
		}
	}
}

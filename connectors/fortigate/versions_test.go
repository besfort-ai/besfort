// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/connectors/fortigate"
)

func TestVersionNote(t *testing.T) {
	t.Parallel()
	for version, want := range map[string]string{
		"v7.4.14":    "",
		"v7.4.8":     "This relay is made for FortiOS 7.4 and tested on 7.4.14. This FortiGate has 7.4.8.",
		"v7.4.140":   "This FortiGate has 7.4.140.",
		"v7.6.3":     "This relay is made for FortiOS 7.4 and tested on 7.4.14. This FortiGate has 7.6.3. A value can be missing or wrong, so compare important ones with the firewall.",
		"v8.0.0":     "This relay is made for FortiOS 7.4 and tested on 7.4.14. This FortiGate has 8.0.0. A value",
		"v17.4.14":   "This relay is made for FortiOS 7.4 and tested on 7.4.14. This FortiGate has 17.4.14. A value",
		"":           "The FortiGate does not name its FortiOS version.",
		"v7.4":       "in a way that this relay can't read",
		"7.4.14 ENC": "in a way that this relay can't read",
	} {
		if got := fortigate.VersionNote(version); !strings.Contains(got, want) || want == "" && got != "" {
			t.Errorf("%q: %q, want %q", version, got, want)
		}
	}
	// The pages name the same versions as the code.
	for _, page := range []string{"fortigate-setup.md"} {
		b, err := os.ReadFile("../../docs/" + page)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), "Made for FortiOS 7.4 and tested on 7.4.14. It reads other versions, too.") {
			t.Errorf("%s does not say which versions are tested", page)
		}
	}
}

// Every answer about another version says so, and none about the one that the relay was tested on.
func TestOtherVersionIsNamed(t *testing.T) {
	t.Parallel()
	conn, m := lab(t, time.Now())
	d, _ := conn.Device("")
	for version, noted := range map[string]bool{"v7.6.3": true, "": true, "v8.0.1-zebra": true, "zebra": true, "v7.4.14": false} {
		m.Version = version
		for _, tool := range conn.Tools() {
			b := answer(t, conn, tool.Name)
			if strings.Contains(b, `"version_note"`) != noted {
				t.Errorf("%q, %s: %.200s", version, tool.Name, b)
			}
			if !strings.Contains(tool.Description, "version_note") {
				t.Errorf("%s does not tell the AI about version_note", tool.Name)
			}
			if first, _, _ := strings.Cut(tool.Description, ". "); !strings.Contains(first, "FortiGate firewalls") {
				t.Errorf("the first sentence of %s doesn't say for which devices it works", tool.Name)
			}
		}
		rep, err := conn.Review(t.Context(), d)
		if err != nil {
			t.Fatal(err)
		}
		if text := rep.Markdown(); strings.Contains(text, "**Read this first:**") != noted {
			t.Errorf("%q: %.400s", version, text)
		}
	}
}

// A field that the FortiGate leaves out is unknown. The checks that need it say so and find nothing
// about these entries. Every other finding stays as it was.
func TestMissingField(t *testing.T) {
	t.Parallel()
	who := "FGT-001 FGT-002 FGT-003 FGT-006 FGT-011"
	all := "FGT-001 FGT-002 FGT-003 FGT-004 FGT-005 FGT-006 FGT-007 FGT-008 FGT-009 FGT-011"
	type missing struct{ path, field, checks string }
	cases := []missing{
		{fortigate.PathPolicies, "policyid", "FGT-007 FGT-008"},
		{fortigate.PathPolicies, "status", all},
		{fortigate.PathPolicies, "action", who + " FGT-004 FGT-005"},
		{fortigate.PathPolicies, "srcintf", who + " FGT-005"},
		{fortigate.PathPolicies, "dstintf", who + " FGT-005"},
		{fortigate.PathPolicies, "schedule", "FGT-006 FGT-009"},
		{fortigate.PathPolicies, "logtraffic", "FGT-004"},
		{fortigate.PathPolicies, "utm-status", "FGT-004 FGT-005 FGT-011"},
		{fortigate.PathPolicyHits, "policyid", "FGT-007 FGT-008"},
		{fortigate.PathPolicyHits, "hit_count", "FGT-007 FGT-008"},
		{fortigate.PathPolicyHits, "last_used", "FGT-008"},
		{fortigate.PathInterfaces, "name", "FGT-001 FGT-002 FGT-003 FGT-005 FGT-011"},
		{fortigate.PathInterfaces, "role", "FGT-001 FGT-002 FGT-003 FGT-005 FGT-010 FGT-011"},
		{fortigate.PathInterfaces, "allowaccess", "FGT-010"},
		{fortigate.PathPolicies, "comments", ""}, {fortigate.PathPolicies, "nat", ""},
	}
	for _, f := range append([]string{"srcaddr", "dstaddr", "srcaddr6", "dstaddr6", "service", "users", "groups", "fsso-groups",
		"srcaddr-negate", "dstaddr-negate", "service-negate", "internet-service", "internet-service-src"}, fortigate.LimitFields("v7.4.14")...) {
		if f != "match-vip" { // it means something only in a policy that blocks
			checks := who
			if f == "policy-expiry" {
				checks += " FGT-009" // nobody knows whether the policy has run out
			}
			cases = append(cases, missing{fortigate.PathPolicies, f, checks})
		}
	}
	key := func(f fortigate.Finding) string { return fmt.Sprint(f.ID, f.Severity, f.Title) }
	review := func(leaveOut map[string][]string) (*fortigate.Report, []string) {
		conn, m := lab(t, time.Now())
		m.LeaveOut = leaveOut
		d, _ := conn.Device("")
		rep, err := conn.Review(t.Context(), d)
		if err != nil {
			t.Fatal(err)
		}
		var found []string
		for _, f := range rep.Findings {
			found = append(found, key(f))
		}
		return rep, found
	}
	_, complete := review(nil)
	for _, c := range cases {
		rep, found := review(map[string][]string{c.path: {c.field}})
		if unknown := c.path == fortigate.PathPolicies && c.field == "status"; unknown != (rep.PoliciesEnabled == nil) {
			t.Errorf("without %s: whether the number of enabled policies is unknown: %t", c.field, !unknown)
		}
		if countersGone := c.path == fortigate.PathPolicyHits && c.field != "last_used" || c.path == fortigate.PathPolicies && c.field == "policyid"; rep.HitCountersRead == countersGone {
			t.Errorf("without %s: whether the hit counters were read: %t", c.field, rep.HitCountersRead)
		}
		if strings.Contains(strings.Join(rep.Notes, " "), "Set the role") {
			t.Errorf("without %s: the review says that the roles are not set", c.field)
		}
		for _, id := range strings.Fields(all + " FGT-010") {
			of := func(findings []string) []string {
				return slices.DeleteFunc(slices.Clone(findings), func(f string) bool { return !strings.HasPrefix(f, id) })
			}
			i := slices.IndexFunc(rep.NotChecked, func(g fortigate.Gap) bool { return g.ID == id })
			if !strings.Contains(c.checks, id) {
				// Without the number or the name, the titles say the place in the list.
				same := slices.Equal(of(found), of(complete)) || (c.field == "policyid" || c.field == "name") && len(of(found)) == len(of(complete))
				// A hidden policy has no hits either. That is said when nobody can say that it is hidden.
				if id == "FGT-007" && strings.Contains(c.checks, "FGT-006") {
					same = len(of(found)) == len(of(complete))+2
				}
				if i >= 0 || !same {
					t.Errorf("without %s: %s found %q, not checked %v", c.field, id, of(found), rep.NotChecked)
				}
				continue
			}
			names := c.field + " of "
			switch {
			case c.field == "hit_count":
				names = "no hit counter for"
			case c.path == fortigate.PathPolicyHits && c.field == "policyid":
				names = "without policyid: 9"
			case c.path == fortigate.PathInterfaces && id == "FGT-001":
				names = "left out the role of an interface"
			}
			left := 0
			switch {
			case c.field == "utm-status" && id == "FGT-004":
				names, left = "security profiles of policies 4", 1 // policy 2 logs nothing in any case
			case c.field != "status" && id == "FGT-009":
				names, left = "whether policies 1, 2, 3, 4, 5, 6, 7, 9 ran out", 1 // policy 8 is disabled in any case
			}
			if len(of(found)) != left || i < 0 || !strings.Contains(rep.NotChecked[i].Reason, names) {
				t.Errorf("without %s: %s found %q, not checked %v", c.field, id, of(found), rep.NotChecked)
			}
		}
	}
	const limits = "internet-service6 internet-service6-src match-vip match-vip-only nat46 nat64 reputation-minimum reputation-minimum6 sgt-check src-vendor-mac tos-mask vlan-filter ztna-device-ownership ztna-ems-tag ztna-ems-tag-secondary ztna-geo-tag srcaddr6-negate dstaddr6-negate internet-service-negate internet-service-src-negate internet-service6-negate internet-service6-src-negate policy-expiry"
	if got := strings.Join(fortigate.LimitFields("v7.4.14"), " "); got != limits {
		t.Errorf("a FortiGate 7.4.14 sends other fields that limit a policy: %s", got)
	}
	if n := len(fortigate.LimitFields("v7.2.9")); n != 0 || len(fortigate.LimitFields("v10.0.1")) == 0 {
		t.Error("before 7.4 some of these fields may not exist, later they do")
	}

	// One interface without its role is enough to doubt where a policy leads, but only there.
	open := func(id int, from, to string) fortigate.Policy {
		return fortigate.Policy{ID: id, Enabled: true, Action: "accept", From: []string{from}, To: []string{to}, Sources: []string{"all"}, Destinations: []string{"all"}, Services: []string{"ALL"}, Logging: "all", SecurityProfiles: []string{"x"}, SSLInspection: "deep-inspection"}
	}
	for _, x := range []struct {
		from, to, want string
	}{
		{"alone", "any", ""}, // without wan1
		{"lan", "wan1", "FGT-002"}, {"lan", "wan2", ""}, {"wan2", "wan1", ""}, {"lan", "dmz", "FGT-001"}, {"wan1", "wan2", "FGT-001 FGT-003"},
		{"wan2", "lan", "FGT-001"}, {"lan", "Uplinks", ""}, {"lan", "Both", "FGT-002"}, {"lan", "any", "FGT-002"}, {"lan", "Inside", "FGT-001"},
	} {
		interfaces := []fortigate.Interface{{Name: "wan2", NotSent: []string{"role"}}, {Name: "lan", Role: "lan"}, {Name: "dmz", Role: "dmz"}}
		if x.from != "alone" {
			interfaces = append(interfaces, fortigate.Interface{Name: "wan1", Role: "wan"})
		}
		r := fortigate.Review(fortigate.ReviewInput{Policies: []fortigate.Policy{open(1, x.from, x.to)}, Interfaces: interfaces,
			Zones: map[string][]string{"Uplinks": {"wan2", "lan"}, "Both": {"wan2", "wan1"}, "Inside": {"lan"}}})
		var found []string
		for _, f := range r.Findings {
			found = append(found, f.ID)
		}
		slices.Sort(found)
		named := slices.ContainsFunc(r.NotChecked, func(g fortigate.Gap) bool {
			return g.ID == "FGT-001" && strings.Contains(g.Reason, "Not judged: policy 1.")
		})
		if strings.Join(found, " ") != x.want || named != (x.want == "") {
			t.Errorf("from %s to %s: found %q, not checked %v", x.from, x.to, found, r.NotChecked)
		}
	}

	// A zone without a name may be the one that another zone needs. The answer is the same every time.
	for range 50 {
		r := fortigate.Review(fortigate.ReviewInput{Policies: []fortigate.Policy{open(1, "lan", "Far")}, Interfaces: []fortigate.Interface{{Name: "wan1", Role: "wan"}, {Name: "lan", Role: "lan"}},
			Zones: map[string][]string{"": {"wan1"}, "Far": {"elsewhere"}, "Near": {"lan"}}})
		if text := fmt.Sprint(r.NotChecked); len(r.Findings) != 0 || !strings.Contains(text, "Not judged: policy 1.") {
			t.Fatalf("found %+v, not checked %s", r.Findings, text)
		}
	}
	// The zone of SD-WAN leads to the internet anyway, so nothing about it is missing.
	r := fortigate.Review(fortigate.ReviewInput{Policies: []fortigate.Policy{open(1, "lan", "virtual-wan-link")}, Interfaces: []fortigate.Interface{{Name: "wan1", Role: "wan"}}, Zones: map[string][]string{"virtual-wan-link": {"wan1", ""}}})
	if text := fmt.Sprint(r.NotChecked); len(r.Findings) == 0 || strings.Contains(text, "name of a member") {
		t.Errorf("found %+v, not checked %s", r.Findings, text)
	}

	// Without its schedule, an earlier policy hides nothing for sure. A policy that blocks is no
	// finding about access, so nothing is missing there.
	wide := fortigate.Policy{ID: 1, Enabled: true, Action: "accept", From: []string{"any"}, To: []string{"any"}, Sources: []string{"all"}, Destinations: []string{"all"}, Services: []string{"ALL"}, NotSent: []string{"schedule"}}
	block := wide
	block.ID, block.Action, block.Schedule, block.NotSent = 2, "deny", "always", []string{"utm-status", "logtraffic"}
	rep := fortigate.Review(fortigate.ReviewInput{Policies: []fortigate.Policy{wide, block}, Interfaces: []fortigate.Interface{{Name: "port1", Role: "wan"}}, Hits: []fortigate.PolicyHits{}})
	var gaps []string
	for _, g := range rep.NotChecked {
		if strings.Contains(g.Reason, "left out") {
			gaps = append(gaps, g.ID)
		}
	}
	if slices.ContainsFunc(rep.Findings, func(f fortigate.Finding) bool { return f.ID == "FGT-006" }) || !slices.Equal(gaps, []string{"FGT-006"}) {
		t.Errorf("found %+v, left out for %v", rep.Findings, gaps)
	}

	wide.NotSent, block.NotSent = nil, []string{"schedule"} // now the later one lacks it
	rep = fortigate.Review(fortigate.ReviewInput{Policies: []fortigate.Policy{wide, block}})
	if slices.ContainsFunc(rep.Findings, func(f fortigate.Finding) bool { return f.ID == "FGT-006" }) {
		t.Errorf("a policy without a schedule counts as hidden: %+v", rep.Findings)
	}

	// A zone that is not complete can lead to the internet. The other zones still count.
	list := func(entries ...any) []any { return append([]any{}, entries...) }
	named := func(names ...string) (out []any) {
		for _, n := range names {
			out = append(out, map[string]any{"name": n, "interface-name": n})
		}
		return out
	}
	outside := map[string]any{"name": "Outside", "interface": named("port1")}
	for _, x := range []struct {
		zone, member any // of the zones, and of SD-WAN
		left         string
	}{
		{map[string]any{"name": "Other", "interface": list(named("port3")[0], map[string]any{})}, nil, "name of a member of zone Other"},
		{map[string]any{"name": "Other"}, nil, "name of a member of zone Other"},
		{map[string]any{"interface": named("port1")}, nil, "name of zone with port1"},
		{outside, map[string]any{"zone": "Other"}, "name of a member of zone Other"},
		{outside, map[string]any{"interface": "port1"}, "name of zone with port1"},
	} {
		conn, m := lab(t, time.Now())
		var policies []any
		for i, way := range [][2]string{{"port2", "Outside"}, {"Outside", "port2"}, {"port2", "Other"}, {"port2", "port3"}} {
			policies = append(policies, map[string]any{"policyid": i + 1, "status": "enable", "action": "accept", "srcintf": named(way[0]), "dstintf": named(way[1]),
				"srcaddr": named("all"), "dstaddr": named("all"), "service": named("ALL"), "schedule": "always", "logtraffic": "all"})
		}
		uplinks, members := named("virtual-wan-link"), list()
		if x.member != nil {
			uplinks, members = named("virtual-wan-link", "Other"), list(x.member)
		}
		if err := errors.Join(m.SetResults(fortigate.PathPolicies, policies), m.SetResults(fortigate.PathZones, list(x.zone, outside)),
			m.SetResults(fortigate.PathSDWAN, map[string]any{"zone": uplinks, "members": members})); err != nil {
			t.Fatal(err)
		}
		d, _ := conn.Device("")
		rep, err := conn.Review(t.Context(), d)
		if err != nil {
			t.Fatal(err)
		}
		var found []string
		for _, f := range rep.Findings {
			if f.PolicyID > 0 && f.ID < "FGT-006" {
				found = append(found, fmt.Sprintf("%s %d", f.ID, f.PolicyID))
			}
		}
		slices.Sort(found)
		gaps := fmt.Sprint(rep.NotChecked)
		if strings.Join(found, ", ") != "FGT-001 2, FGT-001 4, FGT-002 1, FGT-003 2, FGT-005 1" || strings.Count(gaps, x.left) != 4 || strings.Count(gaps, "Not judged: policy 3.") != 2 {
			t.Errorf("%s: found %v, not checked %v", x.left, found, gaps)
		}
	}
	for name, result := range map[string]any{"no members": map[string]any{"zone": named("x")}, "no zones": map[string]any{"members": list()}} {
		conn, m := lab(t, time.Now())
		if err := m.SetResults(fortigate.PathSDWAN, result); err != nil {
			t.Fatal(err)
		}
		d, _ := conn.Device("")
		if rep, err := conn.Review(t.Context(), d); err != nil || !strings.Contains(fmt.Sprint(rep.NotChecked), "The SD-WAN zones could not be read.") {
			t.Errorf("%s: %v, %v", name, rep, err)
		}
	}

	// The answers of the tools name the field too, and don't make up a value.
	conn, m := lab(t, time.Now())
	for _, c := range []struct{ tool, path, field, never string }{
		{"list_firewall_rules", fortigate.PathPolicies, "action", `"action":"deny"`},
		{"list_firewall_rules", fortigate.PathPolicies, "logtraffic", `"logging":"utm"`},
		{"list_interfaces", fortigate.PathInterfaces, "allowaccess", "admin_access"},
		{"list_interfaces", fortigate.PathInterfaces, "type", `"type":`}, {"list_interfaces", fortigate.PathInterfaces, "status", `"status":`},
		{"list_interfaces", fortigate.PathInterfaces, "mode", `"mode":`}, {"list_interfaces", fortigate.PathInterfaces, "ip", `"address":`},
		{"list_interfaces", fortigate.PathInterfaces, "vdom", `"vdom":`},
		{"get_firewall_rule_hits", fortigate.PathPolicyHits, "hit_count", `"hit_count":0`},
		{"list_address_objects", fortigate.PathAddresses, "type", `"kind":"subnet"`},
		{"list_address_objects", fortigate.PathAddrGroups, "member", `"members"`},
		{"list_address_objects", fortigate.PathAddrGroups, "exclude", "excluded_members"},
		{"list_service_objects", fortigate.PathServices, "protocol", `"protocol":`},
		{"list_vpn_tunnels", fortigate.PathVPNIPsec, "proxyid", `"up_selectors"`},
		{"list_vpn_tunnels", fortigate.PathVPNIPsec, "rgwy", `"remote_gateway"`},
		{"get_firewall_rule_hits", fortigate.PathPolicyHits, "first_used", `"first_used":`},
		{"list_service_objects", fortigate.PathServices, "icmpcode", `"icmp_code"`},
		{"list_address_objects", fortigate.PathAddresses, "start-ip", `"address":"-`},
	} {
		m.LeaveOut = map[string][]string{c.path: {c.field}}
		b := answer(t, conn, c.tool)
		if !strings.Contains(b, `"not_sent":["`+c.field+`"]`) || strings.Contains(b, c.never) {
			t.Errorf("%s without %s: %s", c.tool, c.field, b)
		}
	}
	m.LeaveOut = map[string][]string{fortigate.PathPolicies: {"policyid"}}
	if _, err := toolByName(t, conn, "list_firewall_rules").Call(t.Context(), json.RawMessage(`{"rule_id":3}`)); err == nil || !strings.Contains(err.Error(), "left out the numbers") {
		t.Errorf("a policy that can't be found without numbers: %v", err)
	}
	m.LeaveOut = nil
	m.Version = ""
	group := func(more map[string]any) any {
		more["name"], more["member"] = "g", named("a", "b", "c")
		return list(more)
	}
	for _, c := range []struct {
		tool, path string
		result     any
		want       string
	}{
		{"get_device_status", fortigate.PathSystemStatus, map[string]any{}, `"not_sent":["hostname","model","version","build"]`},
		{"list_vpn_tunnels", fortigate.PathVPNIPsec, list(map[string]any{"name": "x", "proxyid": list(map[string]string{"status": "up"}, map[string]any{"status": nil})}), `"status":"unknown"`},
		{"list_vpn_tunnels", fortigate.PathVPNIPsec, list(map[string]any{"name": "x", "proxyid": list(map[string]string{"status": "up"})}), `"outgoing_bytes","p2name"]`},
		{"list_vpn_tunnels", fortigate.PathVPNIPsec, list(map[string]any{"name": "x", "proxyid": list(map[string]string{"p2name": "a", "status": "up"}, map[string]string{"p2name": "b", "status": "active"})}), `"status":"unknown"`},
		{"list_vpn_tunnels", fortigate.PathVPNIPsec, list(map[string]any{"name": "x", "proxyid": []any{}}), `"not_sent":["rgwy","incoming_bytes","outgoing_bytes"]`},
		{"list_firewall_rules", fortigate.PathPolicies, list(map[string]any{"policyid": 1, "srcaddr": list(map[string]string{"name": "all"}, map[string]string{})}), `"not_sent":["srcaddr"`},
		{"list_address_objects", fortigate.PathAddrGroups, group(map[string]any{"exclude": "enable", "exclude-member": named("b", "c")}), `"members":["a","b","c"],"excluded_members":["b","c"]}`},
		{"list_address_objects", fortigate.PathAddrGroups, group(map[string]any{"exclude": "disable", "exclude-member": named("b", "c")}), `"members":["a","b","c"]}`},
		{"list_address_objects", fortigate.PathAddrGroups, group(map[string]any{"exclude": "maybe", "exclude-member": named("b", "c")}), `"members":["a","b","c"],"not_sent":["exclude"]}`},
		{"list_address_objects", fortigate.PathAddrGroups, group(map[string]any{"exclude": "enable", "exclude-member": nil}), `"members":["a","b","c"],"not_sent":["exclude-member"]}`},
		{"list_address_objects", fortigate.PathAddrGroups, group(map[string]any{"exclude": "enable", "exclude-member": list(map[string]string{"name": "b"}, map[string]string{})}), `"excluded_members":["b"],"not_sent":["exclude-member"]}`},
	} {
		if err := m.SetResults(c.path, c.result); err != nil {
			t.Fatal(err)
		}
		if b := answer(t, conn, c.tool); !strings.Contains(b, c.want) || strings.Contains(b, `"bytes_in"`) {
			t.Errorf("%s: %s, want %s", c.tool, b, c.want)
		}
	}
}

// A policy whose one-time schedule or end date is over matches nothing: it opens nothing and hides
// nothing, and the review says that it has run out. An end that is not clear is never guessed.
func TestPolicyThatHasRunOut(t *testing.T) {
	t.Parallel()
	now := time.Now()
	past, future := now.Add(-time.Hour), now.Add(48*time.Hour)
	day := func(d time.Time) string { return d.UTC().Format("2 Jan 2006 15:04 UTC") }
	utc := func(d time.Time) string {
		return `"policy-expiry":"enable","policy-expiry-date-utc":"` + fmt.Sprint(d.Unix()) + `"`
	}
	const open, second, over, notJudged = "FGT-001 1, FGT-001 2", "FGT-001 2", "FGT-001 2, FGT-009 1", "whether policy 1 ran out"
	const unread = "Not judged: policy 1. The relay could not read the schedule, so nobody can tell whether it is over."
	for name, x := range map[string]struct {
		first    string // more fields of policy 1
		hidden   string
		findings string
		says     string
		unclear  bool
		leaveOut string // the path whose first entry comes without its name
	}{
		"over":                          {`"schedule":"past"`, "", over, "Its schedule past ended on " + day(past) + ".", false, ""},
		"not yet":                       {`"schedule":"future"`, "", open, "only during its schedule, future, which ends on " + day(future) + ".", false, ""},
		"no time sent":                  {`"schedule":"no time"`, "", open, "only during its schedule, no time.", true, ""},
		"no end":                        {`"schedule":"office-hours"`, "", open, "only during its schedule, office-hours.", false, ""},
		"group is over":                 {`"schedule":"all past"`, "", over, "Its schedule all past ended on " + day(past) + ".", false, ""},
		"group ends with its last":      {`"schedule":"both"`, "", open, "only during its schedule, both, which ends on " + day(future) + ".", false, ""},
		"group without a time":          {`"schedule":"unclear"`, "", open, "only during its schedule, unclear.", true, ""},
		"group with a recurring one":    {`"schedule":"endless"`, "", open, "only during its schedule, endless.", false, ""},
		"empty group":                   {`"schedule":"empty"`, "", open, "only during its schedule, empty.", true, ""},
		"schedules not read":            {`"schedule":"past"`, fortigate.PathSchedules, second, unread, false, ""},
		"groups not read":               {`"schedule":"all past"`, fortigate.PathScheduleGroups, second, unread, false, ""},
		"recurring, without the groups": {`"schedule":"office-hours"`, fortigate.PathScheduleGroups, second, unread, false, ""}, // it could be a group
		"not yet, without the groups":   {`"schedule":"future"`, fortigate.PathScheduleGroups, open, "schedules could not be read completely", false, ""},
		"no schedules, not needed":      {`"schedule":"always"`, fortigate.PathSchedules, open + ", FGT-006 2", "", false, ""},
		"over without the groups":       {`"schedule":"past"`, fortigate.PathScheduleGroups, over, "schedules could not be read completely", false, ""},
		"end date is over":              {`"schedule":"always",` + utc(past), "", over, "Its end date was " + day(past) + ".", false, ""},
		"end date is to come":           {`"schedule":"always",` + utc(future), "", open, "Its end date is " + day(future) + ".", false, ""},
		"end date only local":           {`"schedule":"always","policy-expiry":"enable","policy-expiry-date":"2020-01-01 00:00:00"`, "", open, "", true, ""},
		"end date missing":              {`"schedule":"always","policy-expiry":"enable"`, "", open, "", true, ""},
		"end date switched off":         {strings.Replace(`"schedule":"always",`+utc(past), "enable", "disable", 1), "", open + ", FGT-006 2", "", false, ""},
		"group, member without name":    {`"schedule":"nameless member"`, "", open, "only during its schedule, nameless member.", true, ""},
		"schedule without name":         {`"schedule":"past"`, "", open, "only during its schedule, past.", true, fortigate.PathSchedules},
		"group without name":            {`"schedule":"all past"`, "", open, "only during its schedule, all past.", true, fortigate.PathScheduleGroups},
	} {
		conn, m := lab(t, now)
		var policies []json.RawMessage
		for i, more := range []string{x.first, `"schedule":"always"`} {
			policies = append(policies, json.RawMessage(fmt.Sprintf(`{"policyid":%d,"status":"enable","action":"accept","srcintf":[{"name":"port2"}],"dstintf":[{"name":"port3"}],"srcaddr":[{"name":"all"}],"dstaddr":[{"name":"all"}],"service":[{"name":"ALL"}],"logtraffic":"all",%s}`, i+1, more)))
		}
		var groups []any
		for group, members := range map[string][]string{"all past": {"past"}, "both": {"past", "future", "past"}, "nameless member": {"past", ""}, "unclear": {"past", "no time"}, "endless": {"past", "office-hours"}, "empty": {}} {
			list := []map[string]string{}
			for _, member := range members {
				list = append(list, map[string]string{"name": member})
			}
			if group == "all past" && x.leaveOut == fortigate.PathScheduleGroups {
				group = ""
			}
			groups = append(groups, map[string]any{"name": group, "member": list})
		}
		once := "past"
		if x.leaveOut == fortigate.PathSchedules {
			once = ""
		}
		if err := errors.Join(m.SetResults(fortigate.PathPolicies, policies), m.SetResults(fortigate.PathPolicyHits, []any{}), m.SetResults(fortigate.PathScheduleGroups, groups),
			m.SetResults(fortigate.PathSchedules, []map[string]string{{"name": once, "end-utc": fmt.Sprint(past.Unix())}, {"name": "future", "end-utc": fmt.Sprint(future.Unix())}, {"name": "no time", "end": "18:00 2020/11/06"}})); err != nil {
			t.Fatal(err)
		}
		m.Hidden[x.hidden] = true
		d, _ := conn.Device("")
		rep, err := conn.Review(t.Context(), d)
		if err != nil {
			t.Fatal(err)
		}
		var found []string
		for _, f := range rep.Findings {
			if f.PolicyID > 0 {
				found = append(found, fmt.Sprintf("%s %d", f.ID, f.PolicyID))
			}
		}
		slices.Sort(found)
		text := rep.Markdown()
		if strings.Join(found, ", ") != x.findings || !strings.Contains(text, x.says) || strings.Contains(text, notJudged) != x.unclear {
			t.Errorf("%s: %v\n%s", name, found, text)
		}
		if not := map[bool]int{true: 10}[x.says == unread]; strings.Count(text, unread) != not {
			t.Errorf("%s: %d checks say that policy 1 is not judged, want %d: %s", name, strings.Count(text, unread), not, text)
		}
		// One that has run out hides nothing, so there is nothing to ask about it either.
		if x.findings == over && strings.Contains(text, "hides later ones") {
			t.Errorf("%s: %s", name, text)
		}
		list, err := d.Policies(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if want := map[string]string{"end date is over": past.UTC().Format("2006-01-02 15:04:05 UTC"), "end date only local": "2020-01-01 00:00:00", "end date missing": "(date unknown)"}[name]; want != "" && list[0].Expires != want {
			t.Errorf("%s: the list says %q, want %q", name, list[0].Expires, want)
		}
	}
}

// Without the schedules and the hit counters, the report gives both reasons, and only what is certain about a policy.
func TestNoSchedulesAndNoHits(t *testing.T) {
	t.Parallel()
	conn, m := lab(t, time.Now())
	var policies []json.RawMessage
	for i, more := range []string{`"action":"accept","schedule":"work"`, `"action":"deny","schedule":"work"`,
		`"action":"accept","schedule":"work","policy-expiry":"enable","policy-expiry-date-utc":"1577836800"`, `"action":"accept","schedule":"always"`} {
		policies = append(policies, json.RawMessage(fmt.Sprintf(`{"policyid":%d,"status":"enable","srcintf":[{"name":"port2"}],"dstintf":[{"name":"port3"}],"srcaddr":[{"name":"all"}],"dstaddr":[{"name":"all"}],"service":[{"name":"ALL"}],"logtraffic":"all",%s}`, i+1, more)))
	}
	if err := m.SetResults(fortigate.PathPolicies, policies); err != nil {
		t.Fatal(err)
	}
	m.Hidden[fortigate.PathSchedules], m.Hidden[fortigate.PathPolicyHits] = true, true
	d, _ := conn.Device("")
	rep, err := conn.Review(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}
	var found []string
	for _, f := range rep.Findings {
		if f.PolicyID > 0 {
			found = append(found, fmt.Sprintf("%s %d", f.ID, f.PolicyID))
		}
	}
	slices.Sort(found)
	if got := strings.Join(found, ", "); got != "FGT-001 4, FGT-009 3" || rep.PoliciesEnabled == nil || *rep.PoliciesEnabled != 4 {
		t.Errorf("found %s, %+v", got, rep.PoliciesEnabled)
	}
	const unread = "Not judged: policies 1, 2. The relay could not read the schedule, so nobody can tell whether it is over."
	reasons := map[string]string{}
	for _, n := range rep.NotChecked {
		reasons[n.ID] = n.Reason
	}
	for id, want := range map[string]string{"FGT-001": unread, "FGT-009": unread, "FGT-007": "The hit counters could not be read. " + unread, "FGT-008": "The hit counters could not be read. " + unread} {
		if reasons[id] != want {
			t.Errorf("%s: %q, want %q", id, reasons[id], want)
		}
	}
}

// A policy that applies at some hours only is still a finding, and what it opens, logs or inspects
// and how it is used comes with the schedule.
func TestScheduleIsNamed(t *testing.T) {
	t.Parallel()
	list := func(name string) []map[string]string { return []map[string]string{{"name": name}} }
	for _, schedule := range []string{"office-hours", "always"} {
		conn, m := lab(t, time.Now())
		var policies []map[string]any
		for i, way := range [][2]string{{"port2", "port1"}, {"port1", "port2"}, {"port2", "port1"}, {"port2", "port1"}} { // the last two are hidden by the first
			policies = append(policies, map[string]any{"policyid": i + 1, "status": "enable", "action": "accept", "srcintf": list(way[0]), "dstintf": list(way[1]),
				"srcaddr": list("all"), "dstaddr": list("all"), "service": list("ALL"), "schedule": schedule, "logtraffic": []string{"disable", "utm", "disable", "all"}[i], "utm-status": []string{"disable", "disable", "disable", "enable"}[i], "av-profile": "x", "ssl-ssh-profile": "no-inspection"})
		}
		if err := errors.Join(m.SetResults(fortigate.PathPolicies, policies),
			m.SetResults(fortigate.PathPolicyHits, []map[string]any{{"policyid": 1, "hit_count": 0}, {"policyid": 2, "hit_count": 1, "last_used": 1}})); err != nil {
			t.Fatal(err)
		}
		d, _ := conn.Device("")
		r, err := conn.Review(t.Context(), d)
		if err != nil {
			t.Fatal(err)
		}
		checked := map[string]bool{}
		for _, f := range r.Findings {
			checked[f.ID] = true
			if want := schedule != "always" && f.PolicyID != 0 && f.ID != "FGT-006"; strings.Contains(f.Detail, "only during its schedule, "+schedule) != want {
				t.Errorf("schedule %s: %s says %q", schedule, f.ID, f.Detail)
			}
		}
		if len(checked) != 9 { // all but the one about policies that are switched off
			t.Errorf("schedule %s: findings of %v", schedule, checked)
		}
	}
}

// Up to FortiOS 7.2.0, the switch for "everything but these addresses" is one for IPv4 and IPv6. From
// 7.2.1 on each has its own. A FortiGate and its backup say the same.
func TestOneSwitchForBothVersionsOfIP(t *testing.T) {
	t.Parallel()
	const (
		one  = "one switch"
		both = "a switch each"
	)
	for version, kind := range map[string]string{"6.4.15": one, "7.0.17": one, "7.2.0": one, "7.2.1": both, "7.2.12": both, "7.4.14": both, "8.0.0": both, "": both} {
		for _, x := range []struct {
			api, file string
			leads     map[string]string // where RDP is open to everybody
			doubt     map[string]bool
		}{
			{`"srcaddr6":[{"name":"all"}],"dstaddr6":[{"name":"LAN6"}],"dstaddr-negate":"enable"`, "set srcaddr6 \"all\"\nset dstaddr6 \"LAN6\"\nset dstaddr-negate enable\n",
				map[string]string{one: "everything but LAN6", both: "LAN6"}, nil},
			{`"srcaddr6":[{"name":"LAN6"}],"dstaddr6":[{"name":"all"}],"srcaddr-negate":"enable"`, "set srcaddr6 \"LAN6\"\nset dstaddr6 \"all\"\nset srcaddr-negate enable\n",
				nil, map[string]bool{one: true}},
			// Without addresses for IPv6 the policy isn't for IPv6 at all.
			{`"srcaddr":[{"name":"all"}],"dstaddr":[{"name":"LAN"}],"dstaddr-negate":"enable"`, "set srcaddr \"all\"\nset dstaddr \"LAN\"\nset dstaddr-negate enable\n",
				map[string]string{one: "everything but LAN", both: "everything but LAN"}, nil},
		} {
			conn, m := lab(t, time.Now())
			if m.Version = "v" + version; version == "" {
				m.Version = ""
			}
			if kind == one {
				m.LeaveOut = map[string][]string{fortigate.PathPolicies: {"srcaddr6-negate", "dstaddr6-negate"}}
			}
			if err := errors.Join(m.SetResults(fortigate.PathAddresses, raw(`{"name":"LAN","type":"ipmask","subnet":"10.0.0.0 255.0.0.0"}`)),
				m.SetResults(fortigate.PathAddresses6, raw(`{"name":"LAN6","type":"ipprefix","ip6":"fd00::/8"}`)),
				m.SetResults(fortigate.PathPolicies, raw(`{"policyid":1,"status":"enable","action":"accept","srcintf":[{"name":"port1"}],"dstintf":[{"name":"port2"}],"service":[{"name":"RDP"}],"schedule":"always","logtraffic":"all",`+x.api+`}`))); err != nil {
				t.Fatal(err)
			}
			d, _ := conn.Device("")
			live, err := conn.Review(t.Context(), d)
			if err != nil {
				t.Fatal(err)
			}
			reports := map[string]*fortigate.Report{"FortiGate": live}
			if version != "" { // a backup always has one
				if reports["backup"], err = reviewBackup(t, strings.Replace(backupHead, "7.4.14", version, 1)+`config system interface
edit "port1"
set vdom "root"
set role wan
next
edit "port2"
set vdom "root"
set role lan
next
end
config firewall address
edit "LAN"
set subnet 10.0.0.0 255.0.0.0
next
end
config firewall address6
edit "LAN6"
set ip6 fd00::/8
next
end
config firewall policy
edit 1
set srcintf "port1"
set dstintf "port2"
set action accept
set schedule "always"
set service "RDP"
set logtraffic all
`+x.file+"next\nend\n"); err != nil {
					t.Fatal(err)
				}
			}
			for from, rep := range reports {
				leads := x.leads[kind]
				if detail := opensRDP(rep); (detail == "") != (leads == "") || leads != "" && !strings.Contains(detail, "is allowed to "+leads+" on RDP.") || notJudged(rep) != x.doubt[kind] {
					t.Errorf("%s with %q, %s: want %q, not judged %t: %q, %v", from, version, x.api, leads, x.doubt[kind], detail, rep.NotChecked)
				}
			}
		}
	}
}

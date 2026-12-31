// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate_test

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/connectors/fortigate"
)

// "Security events" and security profiles do something only together with what they need: a
// profile that finds events, and one that opens encrypted traffic.
func TestLogsAndProfiles(t *testing.T) {
	t.Parallel()
	const av, deep = `"utm-status":"enable","av-profile":"x"`, `"ssl-ssh-profile":"deep-inspection"`
	type policy struct {
		name, fields       string
		leaveOut           string
		found, open        string // which of FGT-004 and FGT-005 are found, and which are not checked
		says, note, notYet string // in a finding, in the notes, in what was not checked
	}
	policies := []policy{
		{name: "all is logged and read", fields: `"logtraffic":"all",` + av + `,` + deep},
		{name: "events of a profile are logged", fields: `"logtraffic":"utm",` + av + `,` + deep},
		{name: "events, but no profile", fields: `"logtraffic":"utm","utm-status":"disable"`, found: "FGT-004 FGT-005", says: "It logs security events only, and those come from security profiles, but it has no security profile"},
		{name: "a profile that is switched off", fields: `"logtraffic":"utm","utm-status":"disable","av-profile":"x"`, found: "FGT-004 FGT-005"},
		{name: "profiles on, none chosen", fields: `"logtraffic":"utm","utm-status":"enable"`, found: "FGT-004 FGT-005", says: "security profiles are switched on, but none is chosen"},
		{name: "all is logged, none chosen", fields: `"logtraffic":"all","utm-status":"enable"`, found: "FGT-005", says: "security profiles are switched on, but none is chosen"},
		{name: "nothing is logged", fields: `"logtraffic":"disable",` + av + `,` + deep, found: "FGT-004"},
		{name: "profile group", fields: `"logtraffic":"utm","utm-status":"enable","profile-type":"group","profile-group":"office"`, open: "FGT-004 FGT-005", notYet: "policy 1 (Out) with office"},
		{name: "profile group, nothing encrypted", fields: `"logtraffic":"utm","utm-status":"enable","profile-type":"group","profile-group":"office","service":[{"name":"DNS"}]`, open: "FGT-004 FGT-005"},
		{name: "profile group, to a server inside", fields: `"logtraffic":"utm","utm-status":"enable","profile-type":"group","profile-group":"office","dstintf":[{"name":"port3"}]`, open: "FGT-004"},
		{name: "profile group, all is logged", fields: `"logtraffic":"all","utm-status":"enable","profile-type":"group","profile-group":"office"`, open: "FGT-005"},
		{name: "profile group without a name", fields: `"logtraffic":"utm","utm-status":"enable","profile-type":"group","av-profile":"x"`, found: "FGT-004 FGT-005"},
		{name: "encrypted traffic is not read", fields: `"logtraffic":"all",` + av, found: "FGT-005", says: "Encrypted internet traffic in policy 1 (Out) is not inspected"},
		{name: "no way to read encrypted traffic", fields: `"logtraffic":"all","ssl-ssh-profile":"",` + av, found: "FGT-005", says: "no SSL inspection"},
		{name: "only names of servers", fields: `"logtraffic":"all","ssl-ssh-profile":"certificate-inspection",` + av, note: "In policy 1 (Out) the security profiles see which server"},
		{name: "own profile for encrypted traffic", fields: `"logtraffic":"all","ssl-ssh-profile":"ours",` + av, open: "FGT-005", notYet: "policy 1 (Out) with ours"},
		{name: "nothing encrypted", fields: `"logtraffic":"all","service":[{"name":"DNS"},{"name":"NTP"}],` + av},
		{name: "all but what is never encrypted", fields: `"logtraffic":"all","service":[{"name":"DNS"}],"service-negate":"enable",` + av, found: "FGT-005"},
		{name: "to a service of the internet", fields: `"logtraffic":"all","dstaddr":[],"service":[],"internet-service":"enable","internet-service-name":[{"name":"Google-DNS"}],` + av, found: "FGT-005"},
		{name: "to a server inside", fields: `"logtraffic":"all","dstintf":[{"name":"port3"}]`},
		{name: "a policy that blocks", fields: `"logtraffic":"utm","action":"deny"`},
		{name: "not sent whether profiles are on", fields: `"logtraffic":"utm"`, leaveOut: "utm-status", open: "FGT-004 FGT-005", notYet: "policy 1 (Out)"},
		{name: "not sent, but it logs nothing anyway", fields: `"logtraffic":"disable",` + deep, leaveOut: "utm-status", found: "FGT-004", open: "FGT-005", notYet: "policy 1 (Out)"},
		{name: "not sent which profile", fields: `"logtraffic":"utm","utm-status":"enable"`, leaveOut: "ips-sensor", open: "FGT-004 FGT-005", notYet: "policy 1 (Out)"},
		{name: "not sent which profile, but they are off", fields: `"logtraffic":"utm","utm-status":"disable"`, leaveOut: "ips-sensor", found: "FGT-004 FGT-005"},
		{name: "not sent how it reads encrypted traffic", fields: `"logtraffic":"all",` + av, leaveOut: "ssl-ssh-profile", open: "FGT-005", notYet: "policy 1 (Out)"},
	}
	// Each kind of security profile counts.
	for _, kind := range strings.Fields(`av-profile webfilter-profile ips-sensor application-list dnsfilter-profile emailfilter-profile file-filter-profile
		dlp-profile videofilter-profile waf-profile icap-profile voip-profile ips-voip-filter ssh-filter-profile cifs-profile casb-profile
		sctp-filter-profile diameter-filter-profile virtual-patch-profile`) {
		policies = append(policies, policy{name: "only " + kind, fields: `"logtraffic":"utm","utm-status":"enable","` + kind + `":"x",` + deep})
	}
	for _, c := range policies {
		conn, m := lab(t, time.Now())
		policy := map[string]any{}
		for _, part := range []string{`"policyid":1,"name":"Out","status":"enable","action":"accept","srcintf":[{"name":"port2"}],"dstintf":[{"name":"port1"}],"srcaddr":[{"name":"LAN-Net"}],"dstaddr":[{"name":"all"}],"service":[{"name":"HTTPS"}],"schedule":"always"`, c.fields} {
			if err := json.Unmarshal([]byte("{"+part+"}"), &policy); err != nil {
				t.Fatal(err)
			}
		}
		if err := m.SetResults(fortigate.PathPolicies, []any{policy}); err != nil {
			t.Fatal(err)
		}
		m.LeaveOut = map[string][]string{fortigate.PathPolicies: {c.leaveOut}}
		d, _ := conn.Device("")
		r, err := conn.Review(t.Context(), d)
		if err != nil {
			t.Fatal(err)
		}
		var found, open []string
		text, notYet := "", ""
		for _, f := range r.Findings {
			if f.ID == "FGT-004" || f.ID == "FGT-005" {
				found = append(found, f.ID)
				text += f.Title + ". " + f.Detail
			}
		}
		for _, g := range r.NotChecked {
			if g.ID == "FGT-004" || g.ID == "FGT-005" {
				open = append(open, g.ID)
				notYet += g.Reason
			}
		}
		slices.Sort(found)
		slices.Sort(open)
		notes := strings.Join(r.Notes, "\n")
		if strings.Join(found, " ") != c.found || !strings.Contains(text, c.says) || strings.Join(open, " ") != c.open || !strings.Contains(notYet, c.notYet) ||
			strings.Contains(notes, "which server encrypted") != (c.note != "") || !strings.Contains(notes, c.note) {
			t.Errorf("%s: found %v %q, not checked %v %q, notes %q", c.name, found, text, open, notYet, fmt.Sprint(r.Notes))
		}
	}
}

// With many policies the sentence holds only their numbers, and nothing of the names is left behind.
func TestManyPoliciesNotChecked(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		fields string
		gaps   int
		few    string
	}{
		{`"logtraffic":"utm","profile-type":"group","profile-group":"office"`, 2, "policies 1 (Out1) with office, 2 (Out2) with office"},
		{`"logtraffic":"all","av-profile":"x","ssl-ssh-profile":"ours"`, 1, "policies 1 (Out1) with ours, 2 (Out2) with ours"},
	} {
		for n, want := range map[int]string{2: c.few, 6: "policies 1, 2, 3, 4, 5, 6"} {
			conn, m := lab(t, time.Now())
			var policies []json.RawMessage
			for i := 1; i <= n; i++ {
				policies = append(policies, json.RawMessage(fmt.Sprintf(`{"policyid":%d,"name":"Out%d","status":"enable","action":"accept","srcintf":[{"name":"port2"}],"dstintf":[{"name":"port1"}],
					"srcaddr":[{"name":"LAN-Net"}],"dstaddr":[{"name":"all"}],"service":[{"name":"HTTPS"}],"schedule":"always","utm-status":"enable",%s}`, i, i, c.fields)))
			}
			if err := m.SetResults(fortigate.PathPolicies, policies); err != nil {
				t.Fatal(err)
			}
			d, _ := conn.Device("")
			r, err := conn.Review(t.Context(), d)
			if err != nil {
				t.Fatal(err)
			}
			gaps := 0
			for _, g := range r.NotChecked {
				if g.ID == "FGT-004" || g.ID == "FGT-005" {
					gaps++
					if !strings.Contains(g.Reason, " in "+want+". ") {
						t.Errorf("%d policies: %q, want %q", n, g.Reason, want)
					}
				}
			}
			if gaps != c.gaps {
				t.Errorf("%d policies with %s: %d gaps, want %d", n, c.fields, gaps, c.gaps)
			}
		}
	}
}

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
	"github.com/besfort-ai/besfort/mock/fortios"
)

// serverLab has one policy from the internet to a server, for everybody, without a security profile.
func serverLab(t *testing.T, more string) (*fortigate.Connector, *fortios.Server) {
	t.Helper()
	conn, m := lab(t, time.Now())
	policy := map[string]any{}
	for _, s := range []string{`{"policyid":7,"name":"Web","status":"enable","action":"accept","srcintf":[{"name":"wan1"}],"dstintf":[{"name":"dmz"}],"srcaddr":[{"name":"all"}],"dstaddr":[{"name":"Server"}],
		"service":[{"name":"HTTPS"}],"schedule":"always","logtraffic":"all","utm-status":"disable"}`, "{" + more + "}"} {
		if err := json.Unmarshal([]byte(s), &policy); err != nil {
			t.Fatal(more, err)
		}
	}
	if err := errors.Join(m.SetResults(fortigate.PathPolicies, []any{policy}),
		m.SetResults(fortigate.PathInterfaces, raw(`{"name":"wan1","role":"wan"}`, `{"name":"dmz","role":"dmz"}`, `{"name":"lan","role":"lan"}`, `{"name":"nobody","role":null}`)),
		m.SetResults(fortigate.PathZones, raw(`{"name":"Own","interface":[{"interface-name":"dmz"},{"interface-name":"lan"}]}`, `{"name":"Outer","interface":[{"interface-name":"wan1"}]}`,
			`{"name":"Mixed","interface":[{"interface-name":"wan1"},{"interface-name":"lan"}]}`, `{"name":"Unclear","interface":[{"interface-name":"nobody"}]}`, `{"name":"Half","interface":[{"interface-name":"lan"},{}]}`)),
		m.SetResults(fortigate.PathSDWAN, json.RawMessage(`{"zone":[{"name":"virtual-wan-link"}],"members":[{"interface":"wan1","zone":"virtual-wan-link"}]}`)),
		m.SetResults(fortigate.PathAddresses, raw(`{"name":"all","type":"ipmask","subnet":"0.0.0.0 0.0.0.0"}`, `{"name":"Server","type":"ipmask","subnet":"192.0.2.10 255.255.255.255"}`,
			`{"name":"World","type":"iprange","start-ip":"0.0.0.0","end-ip":"255.255.255.255"}`, `{"name":"CH","type":"geography","country":"CH"}`)),
		m.SetResults(fortigate.PathAddrGroups, raw(`{"name":"Everybody","member":[{"name":"World"}],"exclude":"disable"}`, `{"name":"Most","member":[{"name":"all"}],"exclude":"enable","exclude-member":[{"name":"CH"}]}`)),
		m.SetResults(fortigate.PathServices, raw(`{"name":"HTTPS","protocol":"TCP/UDP/SCTP","tcp-portrange":"443"}`, `{"name":"PING","protocol":"ICMP","icmptype":8}`, `{"name":"IKE","protocol":"TCP/UDP/SCTP","udp-portrange":"500 4500"}`,
			`{"name":"ESP","protocol":"IP","protocol-number":50}`, `{"name":"Game","protocol":"TCP/UDP/SCTP","udp-portrange":"400-600"}`, `{"name":"OpenVPN","protocol":"TCP/UDP/SCTP","udp-portrange":"1194"}`, `{"name":"Every UDP","protocol":"IP","protocol-number":17}`,
			`{"name":"Only there","protocol":"TCP/UDP/SCTP","tcp-portrange":"443","iprange":"192.0.2.10"}`, `{"name":"Apps","protocol":"TCP/UDP/SCTP","tcp-portrange":"443","app-service-type":"app-id","application":[{"id":7}]}`,
			`{"name":"NONE","protocol":"TCP/UDP/SCTP","tcp-portrange":"0","udp-portrange":"0:0"}`, `{"name":"Phone","protocol":"TCP/UDP/SCTP","sctp-portrange":"2905"}`, `{"name":"Lite","protocol":"TCP/UDP/UDP-Lite/SCTP","udplite-portrange":"5004"}`, `{"name":"GRE","protocol":"IP","protocol-number":47}`, `{"name":"AH","protocol":"IP","protocol-number":51}`, `{"name":"Ping by number","protocol":"IP","protocol-number":1}`, `{"name":"First 20","protocol":"TCP/UDP/SCTP","tcp-portrange":"0-20"}`, `{"name":"Odd","protocol":"TCP/UDP/SCTP","tcp-portrange":"what"}`, `{"name":"Proxy","protocol":"ALL","proxy":"enable"}`)),
		m.SetResults(fortigate.PathServiceGroups, raw(`{"name":"VPN","member":[{"name":"IKE"},{"name":"ESP"}]}`, `{"name":"Both","member":[{"name":"VPN"},{"name":"HTTPS"}]}`, `{"name":"Circle","member":[{"name":"Circle"},{"name":"PING"}]}`)),
	); err != nil {
		t.Fatal(err)
	}
	return conn, m
}

func TestServerOpenToTheInternet(t *testing.T) {
	t.Parallel()
	const on = `"utm-status":"enable",`
	for name, x := range map[string]struct {
		more     string
		found    bool
		gap      string // what stands under not checked for FGT-011 about this policy, nothing when empty
		leaveOut string // a field of the policy
	}{
		"no profile":                     {found: true},
		"only antivirus":                 {more: on + `"av-profile":"default"`, found: true},
		"on, but none chosen":            {more: on + `"av-profile":""`, found: true},
		"IPS that is switched off":       {more: `"ips-sensor":"default"`, found: true},
		"IPS":                            {more: on + `"ips-sensor":"default"`},
		"a web application firewall":     {more: on + `"waf-profile":"default"`},
		"a group of profiles":            {more: on + `"profile-type":"group","profile-group":"office"`, gap: "policy 7 (Web) with office"},
		"ips-sensor left out":            {more: on + `"av-profile":"default"`, leaveOut: "ips-sensor", gap: "security profiles of policy 7"},
		"left out, but switched off":     {leaveOut: "ips-sensor", found: true},
		"utm-status left out":            {leaveOut: "utm-status", gap: "utm-status of policy 7"},
		"srcaddr left out":               {leaveOut: "srcaddr", gap: "srcaddr of policy 7"},
		"switched off":                   {more: `"status":"disable"`},
		"it blocks":                      {more: `"action":"deny"`},
		"run out":                        {more: `"policy-expiry":"enable","policy-expiry-date-utc":"1577836800"`},
		"to everything":                  {more: `"dstaddr":[{"name":"all"}]`, found: true},
		"to a virtual IP":                {more: `"dstaddr":[{"name":"VIP"}]`, found: true},
		"to nothing":                     {more: `"dstaddr":[]`},
		"from everywhere, as a range":    {more: `"srcaddr":[{"name":"Everybody"}]`, found: true},
		"from one network":               {more: `"srcaddr":[{"name":"Server"}]`},
		"from one country":               {more: `"srcaddr":[{"name":"CH"}]`},
		"from everywhere but one":        {more: `"srcaddr":[{"name":"CH"}],"srcaddr-negate":"enable"`, gap: "Not judged: policy 7 (Web). How open it is"},
		"a group that leaves some out":   {more: `"srcaddr":[{"name":"Most"}]`, gap: "Not judged: policy 7 (Web). How open it is"},
		"for certain users":              {more: `"groups":[{"name":"Staff"}]`, gap: "Not judged: policy 7 (Web). How open it is"},
		"over IPv6":                      {more: `"srcaddr":[],"dstaddr":[],"srcaddr6":[{"name":"all"}],"dstaddr6":[{"name":"Server6"}]`, found: true},
		"from any":                       {more: `"srcintf":[{"name":"any"}]`, found: true},
		"to any":                         {more: `"dstintf":[{"name":"any"}]`, found: true},
		"from the lan":                   {more: `"srcintf":[{"name":"lan"}]`},
		"to the internet":                {more: `"srcintf":[{"name":"lan"}],"dstintf":[{"name":"wan1"}]`},
		"back out":                       {more: `"dstintf":[{"name":"wan1"}]`},
		"from SD-WAN":                    {more: `"srcintf":[{"name":"virtual-wan-link"}]`, found: true},
		"from a zone":                    {more: `"srcintf":[{"name":"Outer"}],"dstintf":[{"name":"Own"}]`, found: true},
		"to a zone with both":            {more: `"dstintf":[{"name":"Mixed"}]`, found: true},
		"to a zone of the internet":      {more: `"dstintf":[{"name":"Outer"}]`},
		"from a zone nobody knows":       {more: `"srcintf":[{"name":"Unclear"}]`, gap: "Not judged: policy 7 (Web). No protection"},
		"from a zone with a gap":         {more: `"srcintf":[{"name":"Half"}]`, gap: "Not judged: policy 7 (Web). No protection"},
		"from nobody knows where":        {more: `"srcintf":[{"name":"nobody"}]`, gap: "Not judged: policy 7 (Web). No protection"},
		"to nobody knows where":          {more: `"dstintf":[{"name":"nobody"}]`, gap: "Not judged: policy 7 (Web). No protection"},
		"unclear, and wide open":         {more: `"srcintf":[{"name":"nobody"}],"dstaddr":[{"name":"all"}],"service":[{"name":"ALL"}]`}, // FGT-001 names it
		"unclear, but with IPS":          {more: on + `"ips-sensor":"default","srcintf":[{"name":"nobody"}]`},
		"unclear, for users":             {more: `"srcintf":[{"name":"nobody"}],"groups":[{"name":"Staff"}]`, gap: "Not judged: policy 7 (Web). No protection|Not judged: policy 7 (Web). How open it is"},
		"ping":                           {more: `"service":[{"name":"PING"}]`},
		"a VPN":                          {more: `"service":[{"name":"VPN"},{"name":"PING"}]`},
		"the service NONE":               {more: `"service":[{"name":"NONE"}]`},
		"NONE and another one":           {more: `"service":[{"name":"NONE"},{"name":"OpenVPN"}]`, found: true},
		"only SCTP":                      {more: `"service":[{"name":"Phone"}]`, gap: "policy 7 (Web) with Phone. The relay cannot tell"},
		"only UDP-Lite":                  {more: `"service":[{"name":"Lite"}]`, gap: "policy 7 (Web) with Lite. The relay cannot tell"},
		"another protocol":               {more: `"service":[{"name":"GRE"}]`, gap: "policy 7 (Web) with GRE. The relay cannot tell"},
		"a group of profiles, for users": {more: on + `"profile-type":"group","profile-group":"office","groups":[{"name":"Staff"}]`, gap: "policy 7 (Web) with office|Not judged: policy 7 (Web). How open it is"},
		"a group of profiles, from nobody knows where":   {more: on + `"profile-type":"group","profile-group":"office","srcintf":[{"name":"nobody"}]`, gap: "policy 7 (Web) with office|Not judged: policy 7 (Web). No protection"},
		"a group of profiles and an unknown service":     {more: on + `"profile-type":"group","profile-group":"office","service":[{"name":"Gone"}]`, gap: "policy 7 (Web) with office|policy 7 (Web) with Gone. The relay cannot tell"},
		"a group of profiles, without the field for IPS": {more: on + `"profile-type":"group","profile-group":"office"`, leaveOut: "ips-sensor", gap: "policy 7 (Web) with office"},
		"profiles left out, for users":                   {more: on + `"av-profile":"default","groups":[{"name":"Staff"}]`, leaveOut: "ips-sensor", gap: "security profiles of policy 7|Not judged: policy 7 (Web). How open it is"},
		"sure for IPv4, not for IPv6":                    {more: `"srcaddr6":[{"name":"One6"}],"dstaddr6":[{"name":"Server6"}],"srcaddr6-negate":"enable"`, found: true, gap: "Not judged: policy 7 (Web). How open it is"},
		"the header of IPsec":                            {more: `"service":[{"name":"AH"}]`},
		"ping by its number":                             {more: `"service":[{"name":"Ping by number"}]`},
		"ports from 0 on":                                {more: `"service":[{"name":"First 20"}]`, found: true},
		"a group with one more":                          {more: `"service":[{"name":"Both"}]`, found: true},
		"UDP around the VPN":                             {more: `"service":[{"name":"Game"}]`, found: true},
		"one UDP port":                                   {more: `"service":[{"name":"OpenVPN"}]`, found: true},
		"risky as well":                                  {more: `"service":[{"name":"HTTPS"},{"name":"RDP"}]`},    // FGT-003 names it
		"every UDP port":                                 {more: `"service":[{"name":"Every UDP"}]`, found: false}, // FGT-003 names it
		"for one destination":                            {more: `"service":[{"name":"Only there"}]`, gap: "policy 7 (Web) with Only there. The relay cannot tell"},
		"for one, and all may go":                        {more: `"service":[{"name":"Only there"}],"dstaddr":[{"name":"all"}]`, found: true},
		"for applications":                               {more: `"service":[{"name":"Apps"}]`, gap: "policy 7 (Web) with Apps. The relay cannot tell"},
		"a port nobody can read":                         {more: `"service":[{"name":"Odd"}]`, gap: "policy 7 (Web) with Odd. The relay cannot tell"},
		"a service nobody knows":                         {more: `"service":[{"name":"Gone"}]`, gap: "policy 7 (Web) with Gone. The relay cannot tell"},
		"for a proxy":                                    {more: `"service":[{"name":"Proxy"}]`, gap: "policy 7 (Web) with Proxy. The relay cannot tell"},
		"a group inside itself":                          {more: `"service":[{"name":"Circle"}]`, gap: "policy 7 (Web) with Circle. The relay cannot tell"},
		"two reasons":                                    {more: `"service":[{"name":"Gone"}],"srcaddr":[{"name":"CH"}],"srcaddr-negate":"enable"`, gap: "Not judged: policy 7 (Web). How open it is|policy 7 (Web) with Gone. The relay cannot tell"},
		"known and unknown":                              {more: `"service":[{"name":"Gone"},{"name":"HTTPS"}]`, found: true},
		"every service but one":                          {more: `"service":[{"name":"PING"}],"service-negate":"enable"`, gap: "Not judged: policy 7 (Web). How open it is"},
	} {
		conn, m := serverLab(t, x.more)
		if x.leaveOut != "" {
			m.LeaveOut = map[string][]string{fortigate.PathPolicies: {x.leaveOut}}
		}
		found, gaps := servers(t, conn)
		want := strings.Split(x.gap, "|")
		if found != x.found || (gaps == "") != (x.gap == "") || slices.ContainsFunc(want, func(w string) bool { return !strings.Contains(gaps, w) }) {
			t.Errorf("%s: found %t, want %t, not checked %q, want %q", name, found, x.found, gaps, want)
		}
		if left := "security profiles of policy"; strings.Contains(gaps, left) != strings.Contains(x.gap, left) {
			t.Errorf("%s: %q", name, gaps)
		}
	}
}

// Each reason why nobody can tell stands in the report, whatever other reasons there are.
func TestServerWithSeveralReasons(t *testing.T) {
	t.Parallel()
	const open, group = "Not judged: policy 7 (Web). How open it is", "policy 7 (Web) with office"
	reasons := []struct{ more, leaveOut, gap string }{
		{more: `"profile-type":"group","profile-group":"office"`, gap: group},
		{leaveOut: "ips-sensor", gap: "security profiles of policy 7"},
		{leaveOut: "utm-status", gap: "utm-status of policy 7"},
		{more: `"groups":[{"name":"Staff"}]`, gap: open},
		{more: `"srcaddr6":[{"name":"One6"}],"dstaddr6":[{"name":"Server6"}],"srcaddr6-negate":"enable"`, gap: open},
		{more: `"srcintf":[{"name":"nobody"}]`, gap: "Not judged: policy 7 (Web). No protection"},
		{more: `"service":[{"name":"Gone"}]`, gap: "policy 7 (Web) with Gone. The relay cannot tell"},
	}
	for mix := 1; mix < 1<<len(reasons); mix++ {
		more, leaveOut, want := []string{`"utm-status":"enable","av-profile":"default"`}, []string(nil), []string(nil)
		for i, r := range reasons {
			if mix>>i&1 == 0 {
				continue
			}
			if r.more != "" {
				more = append(more, r.more)
			}
			if r.leaveOut != "" {
				leaveOut = append(leaveOut, r.leaveOut)
			}
			// With a group, the policy's own profiles don't count. Without utm-status nobody knows
			// whether any profile counts, so that alone stands for all of them.
			switch {
			case i == 0 && mix&4 != 0, i == 1 && mix&5 != 0:
			default:
				want = append(want, r.gap)
			}
		}
		conn, m := serverLab(t, strings.Join(more, ","))
		m.LeaveOut = map[string][]string{fortigate.PathPolicies: leaveOut}
		found, gaps := servers(t, conn)
		if onlyIPv6 := mix == 1<<4; found != onlyIPv6 { // it is open for sure over IPv4
			t.Errorf("%q, without %q: found %t", more, leaveOut, found)
		}
		for _, r := range reasons {
			if strings.Contains(gaps, r.gap) != slices.Contains(want, r.gap) {
				t.Errorf("%q, without %q: not checked %q, want %q", more, leaveOut, gaps, want)
			}
		}
	}
}

// servers reviews the lab and says whether FGT-011 names policy 7, and what stands under not checked about it there.
func servers(t *testing.T, conn *fortigate.Connector) (found bool, gaps string) {
	t.Helper()
	d, _ := conn.Device("")
	rep, err := conn.Review(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range rep.Findings {
		if f.ID == "FGT-011" {
			found = true
			if f.PolicyID != 7 || !strings.HasPrefix(f.Title, "Policy 7 (Web) lets the whole internet reach ") || !strings.HasSuffix(f.Title, " without IPS") {
				t.Errorf("a finding %+v", f)
			}
		}
	}
	for _, g := range rep.NotChecked {
		if g.ID == "FGT-011" {
			for _, sentence := range strings.SplitAfter(g.Reason, ". ") {
				gaps += sentence
			}
		}
	}
	if !strings.Contains(gaps, "policy 7") {
		return found, ""
	}
	return found, gaps
}

// Without the services, FortiOS's own still count by their names.
func TestServerWithoutTheServices(t *testing.T) {
	t.Parallel()
	for service, want := range map[string]string{"HTTPS": "found", "SMTP": "found", "PING": "", "IKE": "", "NONE": "", "GRE": "gap", "Own": "gap", "ALL": ""} { // FGT-001 or FGT-003 names ALL
		conn, m := serverLab(t, `"service":[{"name":"`+service+`"}]`)
		m.Hidden[fortigate.PathServices] = true
		found, gaps := servers(t, conn)
		got := ""
		if found {
			got = "found"
		}
		if gaps != "" {
			got += "gap"
			if !strings.Contains(gaps, "The services could not be read.") {
				t.Errorf("%s: %s", service, gaps)
			}
		}
		if got != want {
			t.Errorf("%s: %q, want %q: %s", service, got, want, gaps)
		}
	}
}

// Every reason that is true stands there, in any mix of what can't be read.
func TestServerWithSeveralRefused(t *testing.T) {
	t.Parallel()
	parts := []struct{ path, says string }{{fortigate.PathInterfaces, "may not read the interfaces"}, {fortigate.PathAddresses, "address objects for IPv4 could not be read"}, {fortigate.PathZones, "zones outside SD-WAN could not be read"}, {fortigate.PathSDWAN, "SD-WAN zones could not be read"}}
	for mix := range 1 << len(parts) {
		conn, m := serverLab(t, ``)
		if err := errors.Join(m.SetResults(fortigate.PathZones, raw()), m.SetResults(fortigate.PathInterfaces, raw(`{"name":"wan1","role":"wan"}`, `{"name":"dmz","role":"dmz"}`))); err != nil {
			t.Fatal(err)
		}
		var refused []string
		for i, p := range parts {
			if mix&(1<<i) != 0 {
				m.Hidden[p.path] = true
				refused = append(refused, p.path)
			}
		}
		d, _ := conn.Device("")
		rep, err := conn.Review(t.Context(), d)
		if err != nil {
			t.Fatal(err)
		}
		reasons := ""
		for _, g := range rep.NotChecked {
			if g.ID == "FGT-011" {
				reasons += g.Reason
			}
		}
		all := reasons + strings.Join(rep.Notes, " ")
		for i, p := range parts {
			together := mix&12 == 12 && i >= 2 && strings.Contains(all, "zones could not be read") // one sentence for both kinds of zones
			if !together && (mix&(1<<i) != 0) != strings.Contains(all, p.says) {
				t.Errorf("refused %v: %q said %t: %s", refused, p.says, strings.Contains(all, p.says), all)
			}
		}
		found := slices.ContainsFunc(rep.Findings, func(f fortigate.Finding) bool { return f.ID == "FGT-011" })
		if interfaces := mix&1 != 0; found == interfaces || (reasons == "") != (mix == 0) {
			t.Errorf("refused %v: found %t, not checked %q", refused, found, reasons)
		}
	}
}

// A field of the lists or the limits that is left out is the only reason in the report. How open the policy is
// follows from it.
func TestServerWithAFieldLeftOut(t *testing.T) {
	t.Parallel()
	for _, field := range []string{"srcaddr", "dstaddr", "groups"} {
		conn, m := serverLab(t, "")
		m.LeaveOut = map[string][]string{fortigate.PathPolicies: {field}}
		if found, gaps := servers(t, conn); found || !strings.Contains(gaps, field+" of policy 7") || strings.Contains(gaps, "Not judged: policy 7") {
			t.Errorf("without %s: found %t, not checked %q", field, found, gaps)
		}
	}
}

// A finding says first what an address object holds, and then when the policy applies.
func TestServerWithTwoRemarks(t *testing.T) {
	t.Parallel()
	conn, _ := serverLab(t, `"srcaddr":[{"name":"World"}],"schedule":"office"`)
	d, _ := conn.Device("")
	rep, err := conn.Review(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range rep.Findings {
		if f.ID == "FGT-011" && strings.Contains(f.Detail, " (World) hold every address. It applies only during its schedule, office") {
			return
		}
	}
	t.Errorf("no such finding in %+v", rep.Findings)
}

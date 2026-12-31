// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/connectors/fortigate"
	"github.com/besfort-ai/besfort/mock/fortios"
)

// openAfter has several policies from the internet to a server, each with something else in it, and gives back the list in
// one line for each entry, without the policy that opens it when that is the last one.
func openAfter(t *testing.T, set func(*fortios.Server) error, all ...string) (list []string, note string) {
	t.Helper()
	conn, m := serverLab(t, "")
	policies := []map[string]any{}
	for i, more := range all {
		p := map[string]any{}
		for _, s := range []string{fmt.Sprintf(`{"policyid":%d,"status":"enable","action":"accept","srcintf":[{"name":"wan1"}],"dstintf":[{"name":"dmz"}],"srcaddr":[{"name":"all"}],"dstaddr":[{"name":"Server"}],"service":[{"name":"HTTPS"}],"schedule":"always","logtraffic":"all"}`, i+1), "{" + more + "}"} {
			if err := json.Unmarshal([]byte(s), &p); err != nil {
				t.Fatal(more, err)
			}
		}
		policies = append(policies, p)
	}
	service := func(name, ports string) string {
		return fmt.Sprintf(`{"name":%q,"protocol":"TCP/UDP/SCTP",%s}`, name, ports)
	}
	if err := errors.Join(m.SetResults(fortigate.PathPolicies, policies),
		m.SetResults(fortigate.PathInterfaces, raw(`{"name":"wan1","role":"wan"}`, `{"name":"wan2","role":"wan"}`, `{"name":"dmz","role":"dmz"}`, `{"name":"lan","role":"lan"}`)),
		m.SetResults(fortigate.PathZones, raw(`{"name":"Lines","interface":[{"interface-name":"wan1"},{"interface-name":"wan2"}]}`)),
		m.SetResults(fortigate.PathSDWAN, json.RawMessage(`{"zone":[{"name":"virtual-wan-link"}],"members":[]}`)),
		m.SetResults(fortigate.PathAddresses, raw(`{"name":"all","type":"ipmask","subnet":"0.0.0.0 0.0.0.0"}`, `{"name":"Server","type":"ipmask","subnet":"192.0.2.10 255.255.255.255"}`, `{"name":"Twin","type":"ipmask","subnet":"192.0.2.10 255.255.255.255"}`,
			`{"name":"Other","type":"ipmask","subnet":"192.0.2.20 255.255.255.255"}`, `{"name":"Range","type":"iprange","start-ip":"192.0.2.10","end-ip":"192.0.2.12"}`, `{"name":"Low","type":"ipmask","subnet":"0.0.0.0 128.0.0.0"}`, `{"name":"High","type":"ipmask","subnet":"128.0.0.0 128.0.0.0"}`,
			`{"name":"Quarter 1","type":"ipmask","subnet":"0.0.0.0 192.0.0.0"}`, `{"name":"Quarter 2","type":"ipmask","subnet":"64.0.0.0 192.0.0.0"}`, `{"name":"Quarter 3","type":"ipmask","subnet":"128.0.0.0 192.0.0.0"}`,
			`{"name":"Bad","type":"ipmask","subnet":"198.51.100.0 255.255.255.0"}`, `{"name":"CH","type":"geography","country":"CH"}`, `{"name":"LI","type":"geography","country":"LI"}`, `{"name":"Odd","type":"new"}`, `{"name":"Hostname","type":"fqdn","fqdn":"shop.example"}`)),
		m.SetResults(fortigate.PathAddresses6, raw(`{"name":"all","type":"ipprefix","ip6":"::/0"}`, `{"name":"Server6","type":"ipprefix","ip6":"2001:db8::10/128"}`)),
		m.SetResults(fortigate.PathAddrGroups6, raw(`{"name":"Servers","member":[{"name":"Server6"}],"exclude":"disable"}`)),
		m.SetResults(fortigate.PathAddrGroups, raw(`{"name":"Servers","member":[{"name":"Server"},{"name":"Other"}],"exclude":"disable"}`, `{"name":"Countries","member":[{"name":"CH"},{"name":"LI"},{"name":"Bad"}],"exclude":"disable"}`, `{"name":"Part","member":[{"name":"Servers"}],"exclude":"enable","exclude-member":[{"name":"Other"}]}`)),
		m.SetResults(fortigate.PathServices, raw(service("HTTPS", `"tcp-portrange":"443"`), service("RDP", `"tcp-portrange":"3389","udp-portrange":"3389"`), service("Every TCP", `"tcp-portrange":"1-65535"`), service("Desk", `"tcp-portrange":"3389"`),
			service("From below", `"tcp-portrange":"443:1-1023"`), service("Low part", `"tcp-portrange":"400-500"`), service("High part", `"tcp-portrange":"501-600"`), service("Both parts", `"tcp-portrange":"450-550"`),
			service("Only there", `"tcp-portrange":"3389","iprange":"192.0.2.10"`), service("Only by name", `"tcp-portrange":"443","fqdn":"shop.example"`), `{"name":"ALL","protocol":"IP","protocol-number":0}`)),
		m.SetResults(fortigate.PathServiceGroups, raw(`{"name":"Web","member":[{"name":"HTTPS"},{"name":"Desk"}]}`, `{"name":"Some there","member":[{"name":"HTTPS"},{"name":"Only there"}]}`)),
	); err != nil {
		t.Fatal(err)
	}
	if set != nil {
		if err := set(m); err != nil {
			t.Fatal(err)
		}
	}
	r, _ := openPage(t, conn, `{}`)
	for _, o := range r.OpenToInternet {
		list = append(list, strings.TrimSuffix(opened(o), fmt.Sprintf("|policy %d", len(all))))
	}
	return list, r.OpenNote
}

const (
	partly = "an earlier policy blocks a part of this"
	deny   = `"action":"deny"`
	six    = `"srcaddr6":[{"name":"all"}],"dstaddr6":[{"name":"Server6"}]`
)

// Before the last policy comes one that blocks, or several. In doubt means that the note names the last one.
func TestOpenToInternetAfterAnotherPolicy(t *testing.T) {
	t.Parallel()
	const server = "Server|192.0.2.10|||HTTPS"
	for name, x := range map[string]struct {
		first []string
		last  string
		want  string
		doubt bool
		set   func(*fortios.Server) error
	}{
		"the same":                    {first: []string{deny}},
		"into a VPN":                  {first: []string{`"action":"ipsec"`}},
		"a group with it":             {first: []string{deny + `,"dstaddr":[{"name":"Servers"}]`}},
		"a range with it":             {first: []string{deny + `,"dstaddr":[{"name":"Range"}]`}},
		"another name for it":         {first: []string{deny + `,"dstaddr":[{"name":"Twin"}]`}},
		"a group of services":         {first: []string{deny + `,"service":[{"name":"Web"}]`}},
		"every TCP port":              {first: []string{deny + `,"service":[{"name":"Every TCP"}]`}},
		"two halves of the internet":  {first: []string{deny + `,"srcaddr":[{"name":"Low"}]`, deny + `,"srcaddr":[{"name":"High"}]`}},
		"two parts of the ports":      {first: []string{deny + `,"service":[{"name":"Low part"}]`, deny + `,"service":[{"name":"High part"}]`}, last: `"service":[{"name":"Both parts"}]`},
		"each server on its own":      {first: []string{deny, deny + `,"dstaddr":[{"name":"Other"}]`}, last: `"dstaddr":[{"name":"Servers"}]`},
		"each line on its own":        {first: []string{deny, deny + `,"srcintf":[{"name":"wan2"}]`}, last: `"srcintf":[{"name":"wan1"},{"name":"wan2"}]`},
		"a zone with the line":        {first: []string{deny + `,"srcintf":[{"name":"Lines"}]`}},
		"on every interface":          {first: []string{deny + `,"srcintf":[{"name":"wan1"},{"name":"wan2"}]`}, last: `"srcintf":[{"name":"any"}]`},
		"any interface on both sides": {first: []string{`"srcintf":[{"name":"any"}],"dstintf":[{"name":"any"}],"service":[{"name":"RDP"}]`, deny + `,"srcintf":[{"name":"wan1"},{"name":"wan2"}],"dstintf":[{"name":"any"}]`}, last: `"srcintf":[{"name":"any"}],"dstintf":[{"name":"any"}]`, want: "Server|192.0.2.10|||RDP|policy 1"},
		"a virtual IP":                {first: []string{deny + `,"dstaddr":[{"name":"VIP"},{"name":"Other"}]`}, last: `"dstaddr":[{"name":"VIP"}]`},
		"every virtual IP":            {first: []string{deny + `,"dstaddr":[{"name":"all"}]`}, last: `"dstaddr":[{"name":"VIP"}]`},
		"everything but another":      {first: []string{deny + `,"dstaddr":[{"name":"Other"}],"dstaddr-negate":"enable"`}},
		"IPv4 and IPv6":               {first: []string{deny + "," + six}, last: six},
		"the server a service is for": {first: []string{deny + `,"service":[{"name":"Desk"}]`}, last: `"dstaddr":[{"name":"all"}],"service":[{"name":"Only there"}]`},

		"until a day to come":          {first: []string{deny + `,"policy-expiry":"enable","policy-expiry-date-utc":"4102444800"`}, doubt: true},
		"at some hours":                {first: []string{deny + `,"schedule":"office"`}, doubt: true},
		"for certain users":            {first: []string{deny + `,"groups":[{"name":"Staff"}]`}, doubt: true},
		"sources nobody can read":      {first: []string{deny + `,"srcaddr":[{"name":"Odd"}]`}, doubt: true},
		"a server nobody can read":     {first: []string{deny + `,"dstaddr":[{"name":"Odd"}]`}, doubt: true},
		"a service nobody can read":    {first: []string{deny + `,"service":[{"name":"Gone"}]`}, doubt: true},
		"for a DNS name":               {first: []string{deny + `,"dstaddr":[{"name":"Hostname"}]`}, doubt: true},
		"half of the internet":         {first: []string{deny + `,"srcaddr":[{"name":"Low"}]`}, doubt: true},
		"all but one network":          {first: []string{deny + `,"srcaddr":[{"name":"Bad"}],"srcaddr-negate":"enable"`}, doubt: true},
		"all but one country":          {first: []string{deny + `,"srcaddr":[{"name":"CH"}],"srcaddr-negate":"enable"`}, doubt: true},
		"halves, one of them not sure": {first: []string{deny + `,"srcaddr":[{"name":"Low"}]`, deny + `,"srcaddr":[{"name":"High"}],"schedule":"office"`}, doubt: true},
		"certain ports of the sender":  {first: []string{deny + `,"service":[{"name":"From below"}]`}, doubt: true},
		"where a virtual IP may lead":  {first: []string{deny}, last: `"dstaddr":[{"name":"VIP"}]`, doubt: true},
		"an action nobody knows":       {first: []string{`"action":null`}, doubt: true},
		"three quarters, each alone":   {first: []string{deny + `,"srcaddr":[{"name":"Quarter 1"}]`, deny + `,"srcaddr":[{"name":"Quarter 2"}]`, deny + `,"srcaddr":[{"name":"Quarter 3"}]`}, doubt: true},
		"everything but this port":     {first: []string{deny + `,"service":[{"name":"HTTPS"}],"service-negate":"enable"`}, doubt: true},
		"its service is left out":      {first: []string{deny + `,"service":null`}, doubt: true},
		"no address objects": {first: []string{deny + `,"dstaddr":[{"name":"Twin"}]`}, doubt: true, set: func(m *fortios.Server) error {
			m.Hidden[fortigate.PathAddresses] = true
			return nil
		}},

		"off":                         {first: []string{deny + `,"status":"disable"`}, want: server},
		"over":                        {first: []string{deny + `,"policy-expiry":"enable","policy-expiry-date-utc":"1577836800"`}, want: server},
		"countries and a bad network": {first: []string{deny + `,"srcaddr":[{"name":"Countries"}],"dstaddr":[{"name":"all"}],"service":[{"name":"ALL"}]`, deny + `,"srcaddr":[{"name":"LI"},{"name":"List from the internet"}]`}, want: server},
		"another server":              {first: []string{deny + `,"dstaddr":[{"name":"Other"}]`}, want: server},
		"another port":                {first: []string{deny + `,"service":[{"name":"RDP"}]`}, want: server},
		"on another line":             {first: []string{deny + `,"srcintf":[{"name":"wan2"}]`}, want: server},
		"only one of two lines":       {first: []string{deny}, last: `"srcintf":[{"name":"wan1"},{"name":"wan2"}]`, want: server},
		"to another place":            {first: []string{deny + `,"dstintf":[{"name":"lan"}]`}, want: server},
		"everything but this one":     {first: []string{deny + `,"dstaddr":[{"name":"Server"}],"dstaddr-negate":"enable"`}, want: server},
		"only IPv4":                   {first: []string{deny}, last: six, want: "Server6|2001:db8::10|||HTTPS"},
		"one of two services":         {first: []string{deny + `,"service":[{"name":"RDP"}]`}, last: `"service":[{"name":"HTTPS"},{"name":"RDP"}]`, want: server},
		"one of a group of services":  {first: []string{deny + `,"service":[{"name":"RDP"}]`}, last: `"service":[{"name":"Web"}]`, want: "Server|192.0.2.10|||Web (without TCP 3389)"},
		"one port of all":             {first: []string{deny + `,"service":[{"name":"RDP"}]`}, last: `"service":[{"name":"ALL"}]`, want: "Server|192.0.2.10|||ALL (without TCP 3389, UDP 3389)"},
		"one of a group":              {first: []string{deny}, last: `"dstaddr":[{"name":"Servers"}]`, want: "Servers||Other|" + partly + "|HTTPS"},
		"one address of a range":      {first: []string{deny}, last: `"dstaddr":[{"name":"Range"}]`, want: "Range|192.0.2.10 to 192.0.2.12||" + partly + "|HTTPS"},
		"one server of all":           {first: []string{deny}, last: `"dstaddr":[{"name":"all"}]`, want: "everything behind dmz|||" + partly + "|HTTPS"},
		"a DNS name of all":           {first: []string{deny + `,"dstaddr":[{"name":"Hostname"}]`}, last: `"dstaddr":[{"name":"all"}]`, want: "everything behind dmz|||" + partly + "|HTTPS"},
		"one port, and one in doubt":  {first: []string{deny + `,"service":[{"name":"Desk"}],"schedule":"office"`}, last: `"service":[{"name":"HTTPS"},{"name":"Desk"}]`, want: server, doubt: true},
		"one port of all, in doubt":   {first: []string{deny + `,"service":[{"name":"Desk"}],"schedule":"office"`}, last: `"service":[{"name":"Every TCP"}]`, want: "Server|192.0.2.10|||Every TCP (FTP, SSH, TELNET, NetBIOS, SNMP, LDAP, SMB, MS-SQL, WINS, MYSQL, VNC; without TCP 3389)", doubt: true},
		"some of what is left out":    {first: []string{deny}, last: `"dstaddr":[{"name":"Part"}]`, doubt: true},
		"perhaps on a second line":    {first: []string{deny + `,"service":[{"name":"RDP"}]`, deny + `,"service":[{"name":"RDP"}],"dstintf":[{"name":"wan2"}],"schedule":"office"`}, last: `"service":[{"name":"HTTPS"},{"name":"RDP"}],"dstintf":[{"name":"dmz"},{"name":"wan2"}]`, want: server, doubt: true},
		"a line, and one unknown":     {first: []string{deny + `,"srcintf":[{"name":"wan1"},{"name":"Gone"}]`}},
		"an unknown line, another":    {first: []string{deny + `,"srcintf":[{"name":"Gone"},{"name":"wan2"}]`}, doubt: true},
		"it was let in before":        {first: []string{`"action":"accept"`}, want: server + "|policy 1"},
	} {
		list, note := openAfter(t, x.set, append(x.first, x.last)...)
		if got := strings.Join(list, ";"); got != x.want {
			t.Errorf("%s: %q, want %q", name, got, x.want)
		}
		if named := strings.Contains(note, fmt.Sprintf(" policy %d.", len(x.first)+1)); named != x.doubt {
			t.Errorf("%s: in doubt %t, want %t: %s", name, named, x.doubt, note)
		}
	}
}

// A usual firewall blocks some countries first, and the rest of the list stays as useful as before.
func TestOpenToInternetAfterCountries(t *testing.T) {
	t.Parallel()
	list, note := openAfter(t, nil, deny+`,"srcaddr":[{"name":"Countries"}],"srcintf":[{"name":"any"}],"dstintf":[{"name":"any"}],"dstaddr":[{"name":"all"}],"service":[{"name":"ALL"}]`,
		`"service":[{"name":"RDP"}]`, `"dstaddr":[{"name":"VIP"}]`, `"dstaddr":[{"name":"Servers"}]`)
	want := []string{"Server|192.0.2.10|||RDP|policy 2", "VIP|||" + virtual + "|HTTPS|policy 3", "Servers||Server,Other||HTTPS"}
	if strings.Join(list, ";") != strings.Join(want, ";") || strings.Contains(note, "not complete") || !strings.Contains(note, "such as a country") {
		t.Errorf("%q: %s", list, note)
	}
	// So many of them can be nearly everybody.
	var world, names []string
	for i := range 100 {
		names = append(names, fmt.Sprint("Land ", i))
		world = append(world, fmt.Sprintf(`{"name":"Land %d","type":"geography","country":"%d"}`, i, i))
	}
	list, note = openAfter(t, func(m *fortios.Server) error {
		return m.SetResults(fortigate.PathAddresses, raw(append(world, `{"name":"Server","type":"ipmask","subnet":"192.0.2.10 255.255.255.255"}`)...))
	}, deny+`,"srcaddr":`+refList(names[:60]), deny+`,"srcaddr":`+refList(names[50:]), "")
	if len(list) != 0 || !strings.Contains(note, ": policy 3.") {
		t.Errorf("most countries are blocked: %q, %s", list, note)
	}
}

// A service can be only for certain destinations, also in a policy for all of them.
func TestOpenToInternetOnlyThere(t *testing.T) {
	t.Parallel()
	const all, only = `"dstaddr":[{"name":"all"}],`, "the service is only for this destination"
	for name, x := range map[string]struct{ policy, want string }{
		"an address":              {all + `"service":[{"name":"Only there"}]`, "|192.0.2.10||" + only + "|Only there (RDP)"},
		"a DNS name":              {all + `"service":[{"name":"Only by name"}]`, "shop.example|||" + only + "|Only by name"},
		"with one for everything": {all + `"service":[{"name":"HTTPS"},{"name":"Only there"}]`, "|192.0.2.10||" + only + "|Only there (RDP);everything behind dmz||||HTTPS"},
		"in a group":              {all + `"service":[{"name":"Some there"}]`, "|192.0.2.10||" + only + "|Some there (RDP in Only there);everything behind dmz||||Some there"},
	} {
		if list, note := openAfter(t, nil, x.policy); strings.Join(list, ";") != x.want || strings.Contains(note, "not complete") {
			t.Errorf("%s: %q, want %q: %s", name, list, x.want, note)
		}
	}
	for service, want := range map[string]string{"Only there": "", "Some there": "Server|192.0.2.10|||Some there"} {
		if list, note := openAfter(t, nil, `"service":[{"name":"`+service+`"}]`); strings.Join(list, ";") != want || !strings.Contains(note, ": policy 1.") {
			t.Errorf("%s for one server: %q, %s", service, list, note)
		}
	}
}

// The answer never says that there is nothing while FGT-003 names a policy.
func TestOpenToInternetNeverNothing(t *testing.T) {
	t.Parallel()
	const desk, says = `"service":[{"name":"RDP"}]`, "FGT-003 also names a policy"
	for name, x := range map[string]struct {
		policies []string
		nothing  bool
		blocked  bool
		doubt    bool
	}{
		"nothing from the internet":   {policies: []string{`"srcintf":[{"name":"lan"}]`}, nothing: true},
		"to the second line":          {policies: []string{desk + `,"dstintf":[{"name":"wan2"}]`}, doubt: true},
		"to both lines":               {policies: []string{desk + `,"dstintf":[{"name":"Lines"}]`}, doubt: true},
		"to SD-WAN":                   {policies: []string{desk + `,"dstintf":[{"name":"virtual-wan-link"}]`}, doubt: true},
		"blocked by one before":       {policies: []string{deny + "," + desk, desk}, blocked: true},
		"blocked by two before":       {policies: []string{deny + `,"srcaddr":[{"name":"Low"}],` + desk, deny + `,"srcaddr":[{"name":"High"}],` + desk, desk}, blocked: true},
		"to it, blocked by two":       {policies: []string{deny + `,"srcaddr":[{"name":"Low"}],"dstintf":[{"name":"wan2"}],` + desk, deny + `,"srcaddr":[{"name":"High"}],"dstintf":[{"name":"wan2"}],` + desk, desk + `,"dstintf":[{"name":"wan2"}]`}, blocked: true},
		"to the second line, blocked": {policies: []string{deny + `,"dstintf":[{"name":"wan2"}],` + desk, desk + `,"dstintf":[{"name":"wan2"}]`}, blocked: true},
	} {
		list, note := openAfter(t, nil, x.policies...)
		if len(list) != 0 || strings.Contains(note, "found nothing") != x.nothing || strings.Contains(note, says) != x.blocked || strings.Contains(note, fmt.Sprintf(": policy %d.", len(x.policies))) != x.doubt {
			t.Errorf("%s: %q, %s", name, list, note)
		}
	}
}

// A policy can lead to a second line as well. When more is open there than the list shows, the policy counts as not sure.
func TestOpenToInternetBehindASecondLine(t *testing.T) {
	t.Parallel()
	const (
		desk, two   = deny + `,"service":[{"name":"RDP"}]`, `"dstintf":[{"name":"dmz"},{"name":"wan2"}],"service":[{"name":"HTTPS"},{"name":"RDP"}]`
		server, all = "Server|192.0.2.10|||HTTPS", "everything behind dmz, wan2|||"
		later, any  = `,"schedule":"office"`, `"dstaddr":[{"name":"all"}],"dstintf":[{"name":"any"}]`
	)
	for name, x := range map[string]struct {
		first, last string
		want        string
		doubt       bool
	}{
		"one of two services":              {desk, two, server, true},
		"of everything":                    {desk + `,"dstaddr":[{"name":"all"}]`, two + `,"dstaddr":[{"name":"all"}]`, all + "|HTTPS", true},
		"one server of everything":         {desk, two + `,"dstaddr":[{"name":"all"}]`, all + partly + "|HTTPS,RDP", true},
		"one of a group":                   {deny, `"dstintf":[{"name":"dmz"},{"name":"wan2"}],"dstaddr":[{"name":"Servers"}]`, "Servers||Other|" + partly + "|HTTPS", true},
		"the only service":                 {desk, `"dstintf":[{"name":"dmz"},{"name":"wan2"}],"service":[{"name":"RDP"}]`, "", true},
		"perhaps there":                    {desk + later + `,"dstintf":[{"name":"wan2"}]`, two, server + ",RDP", false},
		"blocked there, too":               {desk + `,"dstintf":[{"name":"dmz"},{"name":"wan2"}]`, two, server, false},
		"blocked there, perhaps":           {desk + `,"dstintf":[{"name":"wan2"}]`, two, server + ",RDP", false},
		"one of a group, there too":        {deny + `,"dstintf":[{"name":"any"}]`, `"dstintf":[{"name":"dmz"},{"name":"wan2"}],"dstaddr":[{"name":"Servers"}]`, "Servers||Other|" + partly + "|HTTPS", false},
		"any interface, nothing before":    {`"status":"disable"`, any, "everything behind any interface||||HTTPS", false},
		"any interface, one server is not": {deny, any, "everything behind any interface|||" + partly + "|HTTPS", true},
		"any interface, blocked inside":    {deny + `,"srcintf":[{"name":"any"}],"dstintf":[{"name":"dmz"},{"name":"lan"}]`, `"srcintf":[{"name":"any"}],"dstintf":[{"name":"any"}]`, "", true},
	} {
		list, note := openAfter(t, nil, x.first, x.last)
		if named := strings.Contains(note, ": policy 2."); strings.Join(list, ";") != x.want || named != x.doubt {
			t.Errorf("%s: %q, want %q, in doubt %t: %s", name, list, x.want, named, note)
		}
	}
}

// What a finding names, but earlier policies block, is only worth a sentence when the list is empty.
func TestOpenToInternetBlockedAndOpen(t *testing.T) {
	t.Parallel()
	const desk = `"service":[{"name":"RDP"}]`
	if list, note := openAfter(t, nil, deny+","+desk, desk, ""); len(list) != 1 || strings.Contains(note, "FGT-003 also names a policy") {
		t.Errorf("%q, %s", list, note)
	}
}

// Two groups with the same name, for IPv4 and for IPv6, are not the same.
func TestOpenToInternetInBothVersions(t *testing.T) {
	t.Parallel()
	const both = `"srcaddr6":[{"name":"all"}],"dstaddr":[{"name":"Servers"}],"dstaddr6":[{"name":"Servers"}]`
	list, _ := openAfter(t, nil, both)
	if want := "Servers||Server,Other||HTTPS;Servers||Server6||HTTPS"; strings.Join(list, ";") != want {
		t.Errorf("%q, want %q", list, want)
	}
	// What is blocked in one of them only is still open in the other.
	const all = `"dstaddr":[{"name":"all"}],"srcaddr6":[{"name":"all"}],"dstaddr6":[{"name":"all"}],"service":[{"name":"HTTPS"},{"name":"RDP"}]`
	list, _ = openAfter(t, nil, deny+`,"dstaddr":[{"name":"all"}],"service":[{"name":"RDP"}]`, all)
	if want := "everything behind dmz|||over IPv6|HTTPS,RDP;everything behind dmz|||over IPv4|HTTPS"; strings.Join(list, ";") != want {
		t.Errorf("%q, want %q", list, want)
	}
}

// The names of an entry say what they stand for, and how many there are.
func TestOpenToInternetNames(t *testing.T) {
	t.Parallel()
	var names, objects []string
	for i := range 12 {
		names = append(names, fmt.Sprint("S", i))
		objects = append(objects, fmt.Sprintf(`{"name":"S%d","type":"ipmask","subnet":"192.0.2.%d 255.255.255.255"}`, i, i))
	}
	for name, want := range map[string]string{
		"Odd":  "Odd|||" + unread + "|HTTPS",
		"Part": "Part||Servers|a group that leaves some of its members out again|HTTPS",
		"Many": "Many||S0,S1,S2,S3,S4,S5,S6,S7,S8,S9,and 2 more||HTTPS",
	} {
		list, _ := openAfter(t, func(m *fortios.Server) error {
			if name != "Many" {
				return nil
			}
			return errors.Join(m.SetResults(fortigate.PathAddresses, raw(objects...)), m.SetResults(fortigate.PathAddrGroups, raw(`{"name":"Many","member":`+refList(names)+`,"exclude":"disable"}`)))
		}, `"dstaddr":[{"name":"`+name+`"}]`)
		if len(list) != 1 || list[0] != want {
			t.Errorf("%s: %q, want %q", name, list, want)
		}
	}
}

// Long names and many of them leave room for the findings. What has no room is counted.
func TestOpenToInternetLeavesRoom(t *testing.T) {
	t.Parallel()
	for _, long := range []int{79, 990} {
		var names, services, all []string
		for i := range 11 {
			services = append(services, fmt.Sprintf("%0*d", long, i))
		}
		for i := range 25 {
			names = append(names, fmt.Sprintf("%0*d", long, i))
		}
		for i := range 30 {
			all = append(all, fmt.Sprintf(`"name":"%0*d","dstaddr":%s,"service":%s`, long, i, refList(names[i%5:i%5+20]), refList(services)))
		}
		for i := range 9 {
			all = append(all, fmt.Sprintf(`"name":"%0*d","schedule":"office"`, long, i))
		}
		list, note := openAfter(t, func(m *fortios.Server) error {
			var made []string
			for _, s := range services {
				made = append(made, fmt.Sprintf(`{"name":%q,"protocol":"TCP/UDP/SCTP","tcp-portrange":"443"}`, s))
			}
			return m.SetResults(fortigate.PathServices, raw(made...))
		}, all...)
		if size := len(strings.Join(list, "")); len(list) < 4 || len(list) >= 20 || size > 16<<10 || len(note) > 3000 {
			t.Errorf("names of %d letters: %d entries with %d bytes, a note with %d", long, len(list), size, len(note))
		}
	}
}

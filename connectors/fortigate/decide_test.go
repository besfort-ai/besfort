// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate_test

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/connectors/fortigate"
	"github.com/besfort-ai/besfort/internal/nextcall"
	"github.com/besfort-ai/besfort/mock/fortios"
)

type decided struct {
	Result string `json:"result"`
	From   string `json:"from_interface"`
	To     string `json:"to_interface"`
	Rule   *struct {
		ID int `json:"id"`
	} `json:"rule"`
	Place  int `json:"place"`
	Before []struct {
		ID     int      `json:"id"`
		Unsure []string `json:"unsure"`
	} `json:"may_come_first"`
	More int `json:"more_may_come_first"`
	Near []struct {
		ID  int    `json:"id"`
		Why string `json:"why"`
	} `json:"nearly"`
	Checked int    `json:"rules_checked"`
	Note    string `json:"decision_note"`
}

// String is the result, the rule, the ones that may come first and why, and those that nearly fit.
func (d decided) String() string {
	out := d.Result
	if d.Rule != nil {
		out += fmt.Sprintf(" by %d", d.Rule.ID)
	}
	for _, b := range d.Before {
		out += fmt.Sprintf(", first %d?%s", b.ID, strings.Join(b.Unsure, "+"))
	}
	for _, n := range d.Near {
		why := strings.TrimPrefix(n.Why, "everything fits but ")
		if why == n.Why {
			why = "late"
		}
		out += fmt.Sprintf(", nearly %d %s", n.ID, why)
	}
	return out
}

func decide(t *testing.T, conn *fortigate.Connector, args string) (d decided, err error) {
	t.Helper()
	got, err := toolByName(t, conn, "find_deciding_rule").Call(t.Context(), json.RawMessage(args))
	if err != nil {
		return d, err
	}
	raw, _ := json.Marshal(got)
	if err := json.Unmarshal(raw, &d); err != nil {
		t.Fatal(err)
	}
	return d, nil
}

// branch is a small office. Its rules are the text of each, with number 1 first.
func branch(t *testing.T, policies ...string) (*fortigate.Connector, *fortios.Server) {
	t.Helper()
	conn, m := lab(t, time.Now())
	all := []json.RawMessage{}
	for i, p := range policies {
		var given map[string]any
		if err := json.Unmarshal([]byte("{"+p+"}"), &given); err != nil {
			t.Fatal(p, err)
		}
		rule := map[string]any{"policyid": i + 1, "status": "enable", "action": "accept", "srcintf": names("sales"), "dstintf": names("print"), "srcaddr": names("all"), "dstaddr": names("all"), "service": names("ALL"), "schedule": "always"}
		for k, v := range given {
			rule[k] = v
		}
		raw, _ := json.Marshal(rule)
		all = append(all, raw)
	}
	if err := errors.Join(
		m.SetResults(fortigate.PathPolicies, all),
		m.SetResults(fortigate.PathInterfaces, raw(`{"name":"sales","ip":"10.0.10.1 255.255.255.0","type":"physical"}`, `{"name":"print","ip":"10.0.40.1 255.255.255.0","type":"physical"}`,
			`{"name":"big","ip":"10.0.0.1 255.255.0.0","type":"physical"}`, `{"name":"wan","ip":"203.0.113.2 255.255.255.0","type":"physical"}`, `{"name":"twin1","ip":"10.9.0.1 255.255.255.0","type":"physical"}`, `{"name":"twin2","ip":"10.9.0.2 255.255.255.0","type":"physical"}`)),
		m.SetResults(fortigate.PathZones, raw(`{"name":"offices","interface":[{"interface-name":"sales"},{"interface-name":"twin1"}]}`)),
		m.SetResults(fortigate.PathSDWAN, json.RawMessage(`{"status":"disable","zone":[{"name":"virtual-wan-link"}],"members":[]}`)),
		m.SetResults(fortigate.PathAddresses, raw(`{"name":"PC","type":"ipmask","subnet":"10.0.10.5 255.255.255.255"}`, `{"name":"Printer","type":"ipmask","subnet":"10.0.40.11 255.255.255.255"}`, `{"name":"Named","type":"fqdn","fqdn":"printer.example"}`)),
		m.SetResults(fortigate.PathAddrGroups, raw()), m.SetResults(fortigate.PathAddresses6, raw()), m.SetResults(fortigate.PathAddrGroups6, raw()),
		m.SetResults(fortigate.PathVIPs, raw(`{"name":"Desk","type":"static-nat","extip":"203.0.113.9","extintf":"wan","mappedip":[{"range":"10.0.40.12"}]}`)), m.SetResults(fortigate.PathVIPGroups, raw()),
		m.SetResults(fortigate.PathVIPs6, raw()), m.SetResults(fortigate.PathVIPGroups6, raw()),
		m.SetResults(fortigate.PathServices, raw(`{"name":"ALL","protocol":"IP","protocol-number":0}`, `{"name":"Print","protocol":"TCP/UDP/SCTP","tcp-portrange":"9100 515:1024-65535","udp-portrange":"161-162"}`, `{"name":"Web","protocol":"TCP/UDP/SCTP","tcp-portrange":"80 443"}`,
			`{"name":"Only","protocol":"TCP/UDP/SCTP","tcp-portrange":"9100","iprange":"10.0.40.11"}`, `{"name":"TCP","protocol":"IP","protocol-number":6}`, `{"name":"UDP","protocol":"IP","protocol-number":17}`, `{"name":"PING","protocol":"ICMP"}`, `{"name":"Proxy","protocol":"ALL"}`)),
		m.SetResults(fortigate.PathServiceGroups, raw(`{"name":"Office","member":[{"name":"Web"},{"name":"Inner"}]}`, `{"name":"Inner","member":[{"name":"Office"},{"name":"Print"}]}`)),
	); err != nil {
		t.Fatal(err)
	}
	return conn, m
}

func names(all ...string) (out []map[string]string) {
	for _, n := range all {
		out = append(out, map[string]string{"name": n})
	}
	return out
}

func TestWhichRuleDecides(t *testing.T) {
	t.Parallel()
	const print = `"source_ip":"10.0.10.5","destination_ip":"10.0.40.11","port":9100`
	service := func(name string) string { return `"service":[{"name":"` + name + `"}]` }
	const deny = `"action":"deny"`
	for what, c := range map[string]struct {
		rules      []string
		args, want string
	}{
		"the first one":                     {[]string{``, deny}, print, "accept by 1, nearly 2 late"},
		"a deny before it":                  {[]string{deny, `"name":"Printers"`}, print, "deny by 1, nearly 2 late"},
		"the same later":                    {[]string{``, ``}, print, "accept by 1"},
		"one that is off":                   {[]string{`"status":"disable"`, ``}, print, "accept by 2"},
		"nobody says whether it is on":      {[]string{`"status":null,"action":"deny"`, ``}, print, "not known by 2, first 1?status"},
		"none":                              {nil, print, "not known"},
		"only for the web":                  {[]string{service("Web")}, print, "deny, nearly 1 service"},
		"from another computer":             {[]string{`"srcaddr":[{"name":"Printer"}]`}, print, "deny, nearly 1 source_ip"},
		"two things don't fit":              {[]string{`"srcaddr":[{"name":"Printer"}],` + service("Web")}, print, "deny"},
		"from another interface":            {[]string{`"srcintf":[{"name":"wan"}]`}, print, "deny, nearly 1 from_interface"},
		"from the zone":                     {[]string{`"srcintf":[{"name":"offices"}]`}, print, "accept by 1"},
		"a service for printing":            {[]string{service("Print")}, print, "accept by 1"},
		"in a group in a circle":            {[]string{service("Office")}, print, "accept by 1"},
		"the group that holds that one":     {[]string{service("Inner")}, print, "accept by 1"},
		"not in a group in a circle":        {[]string{service("Office")}, `"source_ip":"10.0.10.5","destination_ip":"10.0.40.11","port":8443`, "deny, nearly 1 service"},
		"every TCP port":                    {[]string{service("TCP")}, print, "accept by 1"},
		"every UDP port":                    {[]string{service("UDP")}, print, "deny, nearly 1 service"},
		"ping":                              {[]string{service("PING")}, print, "deny, nearly 1 service"},
		"for the web proxy":                 {[]string{service("Proxy")}, print, "not known, first 1?service"},
		"a service nobody knows":            {[]string{service("Gone")}, print, "not known, first 1?service"},
		"a service for one address":         {[]string{service("Only")}, print, "not known, first 1?service"},
		"all but printing":                  {[]string{service("Print") + `,"service-negate":"enable"`}, print, "deny, nearly 1 service"},
		"all but the web":                   {[]string{service("Web") + `,"service-negate":"enable"`}, print, "accept by 1"},
		"UDP":                               {[]string{service("Print")}, `"source_ip":"10.0.10.5","destination_ip":"10.0.40.11","port":162,"protocol":"UDP"`, "accept by 1"},
		"the port with the other protocol":  {[]string{service("Print")}, `"source_ip":"10.0.10.5","destination_ip":"10.0.40.11","port":162`, "deny, nearly 1 service"},
		"a port only from some ports":       {[]string{service("Print")}, `"source_ip":"10.0.10.5","destination_ip":"10.0.40.11","port":515`, "not known, first 1?service"},
		"a named computer first, same end":  {[]string{`"dstaddr":[{"name":"Named"}]`, ``}, print, "accept by 2, first 1?destination_ip"},
		"a named computer first, other end": {[]string{`"dstaddr":[{"name":"Named"}],"action":"deny"`, ``}, print, "not known by 2, first 1?destination_ip"},
		"a named computer, then the end":    {[]string{`"dstaddr":[{"name":"Named"}]`}, print, "not known, first 1?destination_ip"},
		"a deny in doubt, then the end":     {[]string{`"dstaddr":[{"name":"Named"}],"action":"deny"`}, print, "deny, first 1?destination_ip"},
		"for users":                         {[]string{`"users":[{"name":"anna"}]`}, print, "not known, first 1?users"},
		"at certain times":                  {[]string{`"schedule":"work"`}, print, "not known, first 1?schedule"},
		"run out":                           {[]string{`"policy-expiry":"enable","policy-expiry-date-utc":"1577836800"`}, print, "deny, nearly 1 expires"},
		"another limit":                     {[]string{`"rtp-nat":"enable","rtp-addr":[{"name":"PC"}],"geoip-match":"registered-location","tos-mask":"0xff","tos":"0x10"`}, print, "not known, first 1?other_limits"},
		"an action nobody knows":            {[]string{`"action":"new"`}, print, "not known by 1"},
		"no action":                         {[]string{`"action":null`}, print, "not known by 1"},
		"for an internet service":           {[]string{`"internet-service":"enable","internet-service-name":[{"name":"Mail"}]`}, print, "not known, first 1?destination_ip+service"},
		"a virtual IP in the rule":          {[]string{`"dstaddr":[{"name":"Desk"}]`}, print, "not known, first 1?destination_ip"},
		"to the internet, by the interface": {[]string{`"dstintf":[{"name":"wan"}]`}, `"source_ip":"10.0.10.5","destination_ip":"198.51.100.7","port":443,"to_interface":"wan"`, "accept by 1"},
		"the outside of a virtual IP":       {[]string{`"dstintf":[{"name":"wan"}]`}, `"source_ip":"10.0.10.5","destination_ip":"203.0.113.9","port":443`, "not known by 1"},
		"the FortiGate itself":              {[]string{`"dstintf":[{"name":"wan"}]`}, `"source_ip":"10.0.10.5","destination_ip":"203.0.113.2","port":443`, "not known by 1"},
		"within one interface":              {nil, `"source_ip":"10.0.10.5","destination_ip":"10.0.10.6","port":443`, "not known"},
		"within one zone":                   {nil, `"source_ip":"10.0.10.5","destination_ip":"10.0.10.6","port":443,"to_interface":"twin1"`, "not known"},
	} {
		conn, _ := branch(t, c.rules...)
		d, err := decide(t, conn, "{"+c.args+"}")
		if err != nil || d.String() != c.want {
			t.Errorf("%s: %q, want %q (%v, %s)", what, d, c.want, err, d.Note)
		}
		if strings.Contains(d.Note, "could not read") || !strings.Contains(d.Note, "not what the FortiGate did") {
			t.Errorf("%s: the note is %s", what, d.Note)
		}
	}
}

// Ping has no port. A service for it can be for one type of ICMP only, and IPv6 has a protocol of its own.
func TestWhichRuleDecidesAboutPing(t *testing.T) {
	t.Parallel()
	const (
		four    = `"source_ip":"10.0.10.5","destination_ip":"10.0.40.11","protocol":"icmp"`
		six     = `"source_ip":"2001:db8:1::5","destination_ip":"2001:db8:2::5","protocol":"ICMP","from_interface":"sales","to_interface":"print"`
		outside = `"source_ip":"198.51.100.7","destination_ip":"203.0.113.9","protocol":"icmp","from_interface":"wan"`
		all6    = `,"srcaddr6":[{"name":"all"}],"dstaddr6":[{"name":"all"}]`
	)
	service := func(name string) string { return `"service":[{"name":"` + name + `"}]` }
	for what, c := range map[string]struct {
		rules      []string
		args, want string
	}{
		"every service":             {[]string{``}, four, "accept by 1"},
		"every type":                {[]string{service("PING")}, four, "accept by 1"},
		"the web":                   {[]string{service("Web")}, four, "deny, nearly 1 service"},
		"every TCP port":            {[]string{service("TCP")}, four, "deny, nearly 1 service"},
		"all but the web":           {[]string{service("Web") + `,"service-negate":"enable"`}, four, "accept by 1"},
		"an echo request":           {[]string{service("Echo")}, four, "accept by 1"},
		"with its code":             {[]string{service("Echo code")}, four, "accept by 1"},
		"only the answer":           {[]string{service("Answer")}, four, "deny, nearly 1 service"},
		"the protocol ICMP":         {[]string{service("One")}, four, "accept by 1"},
		"no word about the type":    {[]string{service("Not said")}, four, "not known, first 1?service"},
		"to one address":            {[]string{service("Echo there")}, four, "not known, first 1?service"},
		"in a group":                {[]string{service("Tests")}, four, "accept by 1"},
		"the one for IPv6":          {[]string{service("Echo 6")}, four, "deny, nearly 1 service"},
		"for the web proxy":         {[]string{service("Proxy")}, four, "not known, first 1?service"},
		"IPv6":                      {[]string{service("Echo 6") + all6}, six, "accept by 1"},
		"IPv6, the protocol":        {[]string{service("Fifty-eight") + all6}, six, "accept by 1"},
		"IPv6, the one for IPv4":    {[]string{service("Echo") + all6}, six, "deny, nearly 1 service"},
		"the FortiGate itself":      {[]string{`"dstintf":[{"name":"wan"}]`}, `"source_ip":"10.0.10.5","destination_ip":"203.0.113.2","protocol":"icmp"`, "not known by 1"},
		"outside of a virtual IP":   {[]string{`"srcintf":[{"name":"wan"}],"dstaddr":[{"name":"Desk"}]`}, outside, "not known"},
		"a virtual IP for one port": {[]string{`"srcintf":[{"name":"wan"}],"dstaddr":[{"name":"Desk"}]`}, outside, "not known"},
	} {
		conn, m := branch(t, c.rules...)
		if err := errors.Join(m.SetResults(fortigate.PathServices, raw(`{"name":"ALL","protocol":"IP","protocol-number":0}`, `{"name":"Web","protocol":"TCP/UDP/SCTP","tcp-portrange":"80 443"}`, `{"name":"TCP","protocol":"IP","protocol-number":6}`,
			`{"name":"PING","protocol":"ICMP","icmptype":""}`, `{"name":"Echo","protocol":"ICMP","icmptype":8,"icmpcode":""}`, `{"name":"Echo code","protocol":"ICMP","icmptype":8,"icmpcode":0}`, `{"name":"Answer","protocol":"ICMP","icmptype":0,"icmpcode":""}`,
			`{"name":"One","protocol":"IP","protocol-number":1}`, `{"name":"Fifty-eight","protocol":"IP","protocol-number":58}`, `{"name":"Not said","protocol":"ICMP","icmptype":null}`,
			`{"name":"Echo there","protocol":"ICMP","icmptype":8,"icmpcode":"","iprange":"10.0.40.11"}`, `{"name":"Echo 6","protocol":"ICMP6","icmptype":128,"icmpcode":""}`, `{"name":"Proxy","protocol":"ALL"}`)),
			m.SetResults(fortigate.PathServiceGroups, raw(`{"name":"Tests","member":[{"name":"Web"},{"name":"Echo"}]}`))); err != nil {
			t.Fatal(err)
		}
		if what == "a virtual IP for one port" {
			if err := m.SetResults(fortigate.PathVIPs, raw(`{"name":"Desk","type":"static-nat","extip":"203.0.113.9","extintf":"wan","portforward":"enable","protocol":"tcp","extport":"443","mappedport":"443","mappedip":[{"range":"10.0.40.12"}]}`)); err != nil {
				t.Fatal(err)
			}
		}
		got, err := toolByName(t, conn, "find_deciding_rule").Call(t.Context(), json.RawMessage("{"+c.args+"}"))
		if err != nil {
			t.Errorf("%s: %v", what, err)
			continue
		}
		b, _ := json.Marshal(got)
		var d decided
		if err := json.Unmarshal(b, &d); err != nil || d.String() != c.want || !strings.Contains(d.Note, "This is about ping") {
			t.Errorf("%s: %q, want %q (%s)", what, d, c.want, d.Note)
		}
		if there := strings.Contains(string(b), `"virtual_ip":"Desk"`); there != (what == "outside of a virtual IP") {
			t.Errorf("%s: %s", what, b)
		}
	}
}

// What the relay can't work out, somebody has to say. No question reaches the FortiGate with a wrong address.
func TestWhichRuleDecidesWithoutEnough(t *testing.T) {
	t.Parallel()
	conn, m := branch(t, ``)
	for args, want := range map[string]string{
		`"source_ip":"10.0.10.5","destination_ip":"198.51.100.7","port":443`:                        "to_interface is needed: the address is in no network",
		`"source_ip":"10.9.0.7","destination_ip":"10.0.40.11","port":443`:                           "from_interface is needed: the address is in the network of more than one",
		`"source_ip":"2001:db8::1","destination_ip":"2001:db8:1::1","port":443`:                     "does not read the IPv6 networks",
		`"source_ip":"10.0.10.5","destination_ip":"10.0.40.11"`:                                     "port",
		`"source_ip":"10.0.10.5","destination_ip":"10.0.40.11","port":65536`:                        "port must be a number",
		`"source_ip":"10.0.10.5","destination_ip":"10.0.40.11","port":1,"protocol":"sctp"`:          "protocol must be tcp or udp",
		`"source_ip":"10.0.10.5","destination_ip":"10.0.40.11","port":1,"protocol":"icmp"`:          "ping has no port",
		`"source_ip":"10.0.10.5","destination_ip":"10.0.40.11","port":0`:                            "port must be a number",
		`"source_ip":"10.0.10.5","port":1`:                                                          "destination_ip",
		`"source_ip":"10.0.10.5","destination_ip":"","port":1`:                                      "both needed",
		`"source_ip":"10.0.10.5","destination_ip":"2001:db8::1","port":1`:                           "both be IPv4 or both be IPv6",
		`"source_ip":"printer","destination_ip":"10.0.40.11","port":1`:                              "source_ip must be one IP address",
		`"source_ip":"10.0.10.5","destination_ip":"10.0.40.11","port":1,"from_interface":"nowhere"`: "has no interface with this name",
	} {
		if d, err := decide(t, conn, "{"+args+"}"); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, %v", args, d, err)
		}
	}
	// The smallest network counts, and one that is down doesn't.
	if d, err := decide(t, conn, `{"source_ip":"10.0.10.5","destination_ip":"10.0.77.1","port":1}`); err != nil || d.From != "sales" || d.To != "big" || strings.Count(d.Note, "was not given") != 2 {
		t.Errorf("%+v, %v", d, err)
	}
	if err := m.SetResults(fortigate.PathInterfaces, raw(`{"name":"sales","ip":"10.0.10.1 255.255.255.0"}`, `{"name":"print","ip":"10.0.40.1 255.255.255.0","status":"down"}`, `{"name":"big","ip":"10.0.0.1 255.255.0.0"}`)); err != nil {
		t.Fatal(err)
	}
	if d, err := decide(t, conn, `{"source_ip":"10.0.10.5","destination_ip":"10.0.40.11","port":1}`); err != nil || d.To != "big" {
		t.Errorf("%+v, %v", d, err)
	}
}

// Which virtual IPs can lead the traffic on, and what the relay could not read.
func TestWhichRuleDecidesWithVirtualIPs(t *testing.T) {
	t.Parallel()
	const web, wide = `"port":443`, `"srcintf":[{"name":"any"}],"dstintf":[{"name":"any"}]`
	inside := `"source_ip":"198.51.100.7","from_interface":"wan","destination_ip":"10.0.40.12",` + web
	for what, c := range map[string]struct{ vip, args, want string }{
		"the address of the interface":         {`"extip":"0.0.0.0","extintf":"wan"`, inside, "not known by 1"},
		"the same, with an empty list":         {`"extip":"0.0.0.0","extaddr":[],"extintf":"wan"`, inside, "not known by 1"},
		"an object that looks like an address": {`"extaddr":[{"name":"203.0.113.9"}],"extintf":"wan"`, inside, "not known by 1"},
		"on every interface":                   {`"extip":"0.0.0.0","extintf":"any"`, inside, "not known by 1"},
		"on another interface":                 {`"extip":"0.0.0.0","extintf":"big"`, inside, "accept by 1"},
		"an object":                            {`"extaddr":[{"name":"Named"}],"extintf":"wan"`, inside, "not known by 1"},
		"another address":                      {`"extip":"203.0.113.9","extintf":"wan"`, inside, "accept by 1"},
		"the last address of some":             {`"extip":"10.0.40.10-10.0.40.12","extintf":"wan"`, inside, "not known by 1"},
		"the first address of some":            {`"extip":"10.0.40.12-10.0.40.20","extintf":"wan"`, inside, "not known by 1"},
		"beside some":                          {`"extip":"10.0.40.13-10.0.40.20","extintf":"wan"`, inside, "accept by 1"},
		"one that is off":                      {`"extip":"10.0.40.12","extintf":"wan","status":"disable"`, inside, "accept by 1"},
		"in the zone of the interface":         {`"extip":"0.0.0.0","extintf":"offices"`, `"source_ip":"10.0.10.5","destination_ip":"10.0.40.12",` + web, "not known by 1"},
	} {
		conn, m := branch(t, wide)
		if err := m.SetResults(fortigate.PathVIPs, raw(`{"name":"Desk","type":"static-nat","mappedip":[{"range":"10.0.40.99"}],`+c.vip+`}`)); err != nil {
			t.Fatal(err)
		}
		if d, err := decide(t, conn, "{"+c.args+"}"); err != nil || d.String() != c.want {
			t.Errorf("%s: %q, want %q (%v, %s)", what, d, c.want, err, d.Note)
		}
	}
	for path, want := range map[string]string{fortigate.PathVIPs: "not known by 1", fortigate.PathZones: "not known by 1", fortigate.PathServices: "not known, first 1?service", fortigate.PathAddresses: "not known, first 1?destination_ip"} {
		conn, m := branch(t, wide+`,"dstaddr":[{"name":"Net"}],"service":[{"name":"Web"}]`)
		if err := m.SetResults(fortigate.PathAddresses, raw(`{"name":"Net","type":"ipmask","subnet":"10.0.40.0 255.255.255.0"}`)); err != nil {
			t.Fatal(err)
		}
		if d, err := decide(t, conn, "{"+inside+"}"); err != nil || d.String() != "accept by 1" {
			t.Errorf("with everything: %q (%v)", d, err)
		}
		m.Hidden[path] = true
		if d, err := decide(t, conn, "{"+inside+"}"); err != nil || d.String() != want || !strings.Contains(d.Note, "could not read") {
			t.Errorf("without %s: %q, want %q (%v, %s)", path, d, want, err, d.Note)
		}
	}
}

// ALL is a part of FortiOS, but somebody can change it. So without the list nobody knows what it holds.
func TestWhichRuleDecidesWithoutTheServices(t *testing.T) {
	t.Parallel()
	conn, m := branch(t, ``)
	m.Hidden[fortigate.PathServices] = true
	if d, err := decide(t, conn, `{"source_ip":"10.0.10.5","destination_ip":"10.0.40.11","port":9100}`); err != nil || d.String() != "not known, first 1?service" || !strings.Contains(d.Note, "could not read the services") {
		t.Errorf("%q, %v, %s", d, err, d.Note)
	}
}

// Where the rules alone don't say what happens, the answer is "not known", and the note says why.
func TestWhichRuleDecidesWhereOtherRulesDecide(t *testing.T) {
	t.Parallel()
	const (
		print   = `"source_ip":"10.0.10.5","destination_ip":"10.0.40.11","port":9100`
		sales   = `{"name":"sales","ip":"10.0.10.1 255.255.255.0","type":"physical"`
		printer = `{"name":"print","ip":"10.0.40.1 255.255.255.0","type":"physical"}`
		wide    = `"srcintf":[{"name":"any"}],"dstintf":[{"name":"any"}]`
		itself  = "is an address of the FortiGate itself"
		many    = "for many devices at once"
		vpn     = `"action":"ipsec","srcintf":[{"name":"print"}],"dstintf":[{"name":"sales"}]`
		out     = `"action":"ipsec","outbound":"enable","inbound":"disable"`
		six     = `"source_ip":"2001:db8:1::5","destination_ip":"2001:db8:2::7","port":443,"from_interface":"sales","to_interface":"print"`
		all6    = `"srcaddr6":[{"name":"all"}],"dstaddr6":[{"name":"all"}]`
	)
	set := func(path string, entries ...string) func(*testing.T, *fortios.Server) {
		return func(t *testing.T, m *fortios.Server) {
			t.Helper()
			if err := m.SetResults(path, raw(entries...)); err != nil {
				t.Fatal(err)
			}
		}
	}
	mode := func(settings string) func(*testing.T, *fortios.Server) {
		return func(t *testing.T, m *fortios.Server) {
			t.Helper()
			if err := m.SetResults(fortigate.PathSettings, json.RawMessage(settings)); err != nil {
				t.Fatal(err)
			}
		}
	}
	for what, c := range map[string]struct {
		rules            []string
		set              func(*testing.T, *fortios.Server)
		args, want, says string
	}{
		"back out of a VPN":                       {[]string{vpn + `,"inbound":"enable"`, ``}, nil, print, "not known by 2", "other direction"},
		"back out of a VPN, by a rule below":      {[]string{``, vpn + `,"inbound":"enable"`}, nil, print, "not known by 1", "other direction"},
		"nobody says whether back out of it":      {[]string{vpn + `,"inbound":null`, ``}, nil, print, "not known by 2", "other direction"},
		"not back out of a VPN":                   {[]string{vpn + `,"inbound":"disable"`, ``}, nil, print, "accept by 2", ""},
		"back out of a VPN to somewhere else":     {[]string{`"action":"ipsec","inbound":"enable","srcintf":[{"name":"print"}],"dstintf":[{"name":"wan"}]`, ``}, nil, print, "accept by 2", ""},
		"back out of a VPN that is off":           {[]string{vpn + `,"inbound":"enable","status":"disable"`, ``}, nil, print, "accept by 2", ""},
		"into a VPN":                              {[]string{out}, nil, print, "ipsec by 1", ""},
		"not into the VPN from here":              {[]string{`"action":"ipsec","outbound":"disable","inbound":"disable"`}, nil, print, "not known by 1", "lets nothing into its VPN"},
		"from the FortiGate itself":               {[]string{``}, nil, `"source_ip":"10.0.10.1","destination_ip":"10.0.40.11","port":9100`, "not known by 1", "source_ip " + itself},
		"to the address of two FortiGates":        {[]string{wide}, set(fortigate.PathInterfaces, sales+`,"vrrp":[{"vrid":1,"vrip":"10.0.10.254"}]}`, printer), `"source_ip":"10.0.40.11","destination_ip":"10.0.10.254","port":443`, "not known by 1", "destination_ip " + itself},
		"to a further address":                    {[]string{wide}, set(fortigate.PathInterfaces, sales+`,"secondary-IP":"enable","secondaryip":[{"id":1,"ip":"10.0.12.1 255.255.255.0","allowaccess":""}]}`, printer), `"source_ip":"10.0.40.11","destination_ip":"10.0.12.1","port":443`, "not known by 1", "destination_ip " + itself},
		"IPv6":                                    {[]string{all6}, nil, six, "accept by 1", ""},
		"to an IPv6 address of the FortiGate":     {[]string{all6}, set(fortigate.PathInterfaces, sales+`}`, `{"name":"print","ip":"10.0.40.1 255.255.255.0","type":"physical","ipv6":{"ip6-address":"2001:db8:2::7/64","ip6-allowaccess":""}}`), six, "not known by 1", "destination_ip " + itself},
		"to a further IPv6 address":               {[]string{all6}, set(fortigate.PathInterfaces, sales+`}`, `{"name":"print","ip":"10.0.40.1 255.255.255.0","type":"physical","ipv6":{"ip6-address":"2001:db8:2::1/64","ip6-allowaccess":"","ip6-extra-addr":[{"prefix":"2001:db8:2::7/64"}]}}`), six, "not known by 1", "destination_ip " + itself},
		"to an IPv6 address of two FortiGates":    {[]string{all6}, set(fortigate.PathInterfaces, sales+`}`, `{"name":"print","ip":"10.0.40.1 255.255.255.0","type":"physical","ipv6":{"ip6-address":"::/0","ip6-allowaccess":"","vrrp6":[{"vrid":1,"vrip6":"2001:db8:2::7"}]}}`), six, "not known by 1", "destination_ip " + itself},
		"a virtual IP for IPv6":                   {[]string{all6}, set(fortigate.PathVIPs6, `{"name":"Desk6","type":"static-nat","extip":"2001:db8:2::7","mappedip":"2001:db8:3::7"}`), six, "not known by 1", "virtual IP"},
		"multicast":                               {[]string{wide}, nil, `"source_ip":"10.0.10.5","destination_ip":"224.0.0.251","port":5353,"protocol":"udp","to_interface":"print"`, "not known by 1", many},
		"to everybody":                            {[]string{wide}, nil, `"source_ip":"10.0.10.5","destination_ip":"255.255.255.255","port":67,"protocol":"udp","to_interface":"print"`, "not known by 1", many},
		"to everybody in a network":               {[]string{``}, nil, `"source_ip":"10.0.10.5","destination_ip":"10.0.40.255","port":9100`, "not known by 1", many},
		"all is not everything any more":          {[]string{``}, set(fortigate.PathAddresses, `{"name":"all","type":"ipmask","subnet":"10.0.10.0 255.255.255.0"}`), print, "deny, nearly 1 destination_ip", ""},
		"ALL is not everything any more":          {[]string{``}, set(fortigate.PathServices, `{"name":"ALL","protocol":"TCP/UDP/SCTP","tcp-portrange":"443"}`), print, "deny, nearly 1 service", ""},
		"a port and what it is a part of":         {[]string{wide}, set(fortigate.PathInterfaces, `{"name":"port1","ip":"0.0.0.0 0.0.0.0","type":"physical"}`, `{"name":"agg1","ip":"10.0.10.1 255.255.255.0","type":"aggregate","member":[{"interface-name":"port1"}]}`), `"source_ip":"10.0.10.5","destination_ip":"10.0.10.6","port":443,"from_interface":"port1","to_interface":"agg1"`, "not known by 1", "the same interface or zone"},
		"to the web proxy":                        {[]string{`"http-policy-redirect":"enable"`}, nil, `"source_ip":"10.0.10.5","destination_ip":"10.0.40.11","port":80`, "not known by 1", "web proxy"},
		"SSH to the proxy":                        {[]string{`"ssh-policy-redirect":"enable"`}, nil, `"source_ip":"10.0.10.5","destination_ip":"10.0.40.11","port":22`, "not known by 1", "web proxy"},
		"UDP goes to no web proxy":                {[]string{`"http-policy-redirect":"enable"`}, nil, `"source_ip":"10.0.10.5","destination_ip":"10.0.40.11","port":161,"protocol":"udp"`, "accept by 1", ""},
		"rules by application":                    {[]string{``}, mode(`{"ngfw-mode":"policy-based"}`), print, "not known by 1", "NGFW mode"},
		"nobody says whether by application":      {[]string{``}, mode(`{}`), print, "not known by 1", "NGFW mode"},
		"nobody may read whether by application":  {[]string{``}, func(_ *testing.T, m *fortios.Server) { m.Hidden[fortigate.PathSettings] = true }, print, "not known by 1", "(NGFW mode). The reason: "},
		"the key may read only a part of it":      {[]string{``}, mode(`{"ngfw-mode":"profile-based","q_limited_permission":true}`), print, "not known by 1", "read access to System under"},
		"a service by application":                {[]string{`"service":[{"name":"App"}]`}, set(fortigate.PathServices, `{"name":"App","protocol":"TCP/UDP/SCTP","app-service-type":"app-id","tcp-portrange":"","udp-portrange":""}`), print, "not known, first 1?service", ""},
		"nobody knows when it ends":               {[]string{`"policy-expiry":"enable","policy-expiry-date-utc":null,"policy-expiry-date":"soon"`}, nil, print, "not known, first 1?expires", ""},
		"nobody says whether all but the service": {[]string{`"service-negate":null`}, nil, print, "not known, first 1?service", ""},
		"a limit that nobody sent":                {[]string{`"tos-mask":null`}, nil, print, "not known, first 1?other_limits", ""},
		"a service with a part left out":          {[]string{`"service":[{"name":"Odd"}]`}, set(fortigate.PathServices, `{"name":"Odd","protocol":"TCP/UDP/SCTP","tcp-portrange":null}`), print, "not known, first 1?service", ""},
		"the same network in another VDOM":        {[]string{``}, set(fortigate.PathInterfaces, sales+`,"vdom":"root"}`, printer, `{"name":"far","ip":"10.0.40.1 255.255.255.0","vdom":"other"}`), print, "accept by 1", ""},
		"to the web proxy, perhaps":               {[]string{`"users":[{"name":"anna"}],"http-policy-redirect":"enable"`, ``}, nil, `"source_ip":"10.0.10.5","destination_ip":"10.0.40.11","port":80`, "not known by 2, first 1?users", "web proxy"},
		"to the proxy for ZTNA":                   {[]string{`"ztna-policy-redirect":"enable"`}, nil, `"source_ip":"10.0.10.5","destination_ip":"10.0.40.11","port":443`, "not known by 1", "web proxy"},
		"back out of a VPN that may be off":       {[]string{vpn + `,"inbound":"enable","status":null`, ``}, nil, print, "not known by 2", "other direction"},
		"two addresses have no broadcast":         {[]string{``}, set(fortigate.PathInterfaces, sales+`}`, `{"name":"print","ip":"10.0.40.10 255.255.255.254","type":"physical"}`), print, "accept by 1", ""},
		"nobody says for which users":             {[]string{`"users":null`}, nil, print, "not known, first 1?users", ""},
	} {
		conn, m := branch(t, c.rules...)
		if c.set != nil {
			c.set(t, m)
		}
		d, err := decide(t, conn, "{"+c.args+"}")
		if err != nil || d.String() != c.want || !strings.Contains(d.Note, c.says) {
			t.Errorf("%s: %q, want %q (%v, %s)", what, d, c.want, err, d.Note)
		}
	}
	// No rules at all can also be a key that may not read them.
	conn, _ := branch(t)
	if d, err := decide(t, conn, "{"+print+"}"); err != nil || d.Result != "not known" || !strings.Contains(d.Note, "sent no rules at all") {
		t.Errorf("%q, %v, %s", d, err, d.Note)
	}
	// An interface of another VDOM has other rules.
	conn, m := branch(t, ``)
	set(fortigate.PathInterfaces, sales+`,"vdom":"root"}`, printer, `{"name":"far","ip":"10.0.80.1 255.255.255.0","vdom":"other"}`)(t, m)
	if d, err := decide(t, conn, `{"source_ip":"10.0.10.5","destination_ip":"10.0.80.5","port":1,"to_interface":"far"}`); err == nil || !strings.Contains(err.Error(), "another VDOM") {
		t.Errorf("another VDOM: %q, %v", d, err)
	}
}

// Of those that nearly fit, five are enough.
func TestWhichRuleDecidesWithManyNear(t *testing.T) {
	t.Parallel()
	var all []string
	for range 9 {
		all = append(all, `"srcaddr":[{"name":"Printer"}]`)
	}
	conn, _ := branch(t, all...)
	if d, err := decide(t, conn, `{"source_ip":"10.0.10.5","destination_ip":"10.0.40.11","port":1}`); err != nil || len(d.Near) != 5 || d.Result != "deny" {
		t.Errorf("%+v, %v", d, err)
	}
}

// Many rules in doubt don't fill the answer.
func TestWhichRuleDecidesWithManyInDoubt(t *testing.T) {
	t.Parallel()
	var all []string
	for range 30 {
		all = append(all, `"users":[{"name":"anna"}]`)
	}
	conn, _ := branch(t, all...)
	if d, err := decide(t, conn, `{"source_ip":"10.0.10.5","destination_ip":"10.0.40.11","port":1}`); err != nil || len(d.Before) != 20 || d.More != 10 || d.Checked != 30 || d.Result != "not known" {
		t.Errorf("%+v, %v", d, err)
	}
}

// Random rules, against a calculation that knows only what these names hold.
func TestWhichRuleDecidesAtRandom(t *testing.T) {
	t.Parallel()
	r := rand.New(rand.NewPCG(1, 26))
	holds := map[string][]string{"all": {"10.0.10.5", "10.0.10.6", "10.0.40.11", "10.0.40.12"}, "PC": {"10.0.10.5"}, "Printer": {"10.0.40.11"}}
	carries := map[string][]string{"ALL": {"tcp80", "tcp9100", "udp161", "ping"}, "Print": {"tcp9100", "udp161"}, "Web": {"tcp80"}, "Office": {"tcp80", "tcp9100", "udp161"}, "UDP": {"udp161"}}
	pick := func(m map[string][]string) string {
		keys := []string{}
		for _, k := range []string{"all", "PC", "Printer", "ALL", "Print", "Web", "Office", "UDP"} {
			if m[k] != nil {
				keys = append(keys, k)
			}
		}
		return keys[r.IntN(len(keys))]
	}
	in := func(list []string, one string, not bool) bool {
		for _, x := range list {
			if x == one {
				return !not
			}
		}
		return not
	}
	seen := map[string]int{}
	for range 40 {
		type rule struct {
			from, to, service, action string
			off, not                  bool
		}
		var rules []rule
		var texts []string
		for range 6 {
			x := rule{pick(holds), pick(holds), pick(carries), []string{"accept", "deny"}[r.IntN(2)], r.IntN(5) == 0, r.IntN(4) == 0}
			rules = append(rules, x)
			texts = append(texts, fmt.Sprintf(`"srcaddr":[{"name":%q}],"dstaddr":[{"name":%q}],"service":[{"name":%q}],"action":%q,"status":%q,"service-negate":%q`, x.from, x.to, x.service, x.action,
				map[bool]string{true: "disable", false: "enable"}[x.off], map[bool]string{true: "enable", false: "disable"}[x.not]))
		}
		conn, _ := branch(t, texts...)
		for _, from := range []string{"10.0.10.5", "10.0.10.6"} {
			for _, to := range []string{"10.0.40.11", "10.0.40.12"} {
				for port, args := range map[string]string{"tcp80": `"port":80`, "tcp9100": `"port":9100`, "udp161": `"port":161,"protocol":"udp"`, "ping": `"protocol":"icmp"`} {
					want, place := "deny", 0
					for i, x := range rules {
						if !x.off && in(holds[x.from], from, false) && in(holds[x.to], to, false) && in(carries[x.service], port, x.not) {
							want, place = x.action, i+1
							break
						}
					}
					d, err := decide(t, conn, fmt.Sprintf(`{"source_ip":%q,"destination_ip":%q,%s}`, from, to, args))
					if err != nil || d.Result != want || d.Place != place || len(d.Before) > 0 {
						t.Fatalf("%s to %s %s: %s at %d, want %s at %d (%v)\n%s", from, to, port, d, d.Place, want, place, err, strings.Join(texts, "\n"))
					}
					seen[want]++
				}
			}
		}
	}
	if seen["accept"] < 50 || seen["deny"] < 50 {
		t.Errorf("too much of one kind: %v", seen)
	}
}

// Without a VDOM in the settings, the route has to be about the same one as the zones.
func TestRouteOfAnotherVDOM(t *testing.T) {
	t.Parallel()
	m, ts, pin := newLab(t)
	c, err := fortigate.NewClient(fortigate.DeviceConfig{Name: "lab", URL: ts.URL, Token: token, PinSHA256: pin})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := fortigate.New(c)
	if err != nil {
		t.Fatal(err)
	}
	const args = `{"source_ip":"192.168.10.41","destination_ip":"198.51.100.200","port":443,"from_interface":"port2"}`
	if d, err := decide(t, conn, args); err != nil || d.To != "port1" {
		t.Errorf("%v %v", d, err)
	}
	m.Elsewhere = map[string]bool{fortigate.PathRoute: true}
	if d, err := decide(t, conn, args); err == nil || !strings.Contains(err.Error(), "another network or VDOM") {
		t.Errorf("%v %v", d, err)
	}
}

// Without to_interface, the FortiGate says where its route leads: one request, only when no single interface has the
// address in its network, and never a guess.
func TestAsksForTheRoute(t *testing.T) {
	t.Parallel()
	const args = `"source_ip":"10.0.10.5","destination_ip":"198.51.100.7","port":443`
	conn, m := branch(t, `"dstintf":[{"name":"wan"}]`)
	route := func(answer string) {
		t.Helper()
		if err := m.SetResults(fortigate.PathRoute, json.RawMessage(answer)); err != nil {
			t.Fatal(err)
		}
		m.Routes = nil
	}
	route(`{"success":true,"network":"0.0.0.0/0","interface":"wan"}`)
	d, err := decide(t, conn, "{"+args+"}")
	if err != nil || d.String() != "accept by 1" || d.To != "wan" || !slices.Equal(m.Routes, []string{"198.51.100.7"}) || !strings.Contains(d.Note, "asked the FortiGate for its route") {
		t.Errorf("%v %v, asked for %q", d, err, m.Routes)
	}
	if !strings.Contains(d.Note, "does not see policy routes,") {
		t.Error(d.Note)
	}
	// More than one interface has the address in its network. The FortiGate would name one of them, and the other is as good.
	route(`{"interface":"twin2"}`)
	if d, err := decide(t, conn, `{"source_ip":"10.0.10.5","destination_ip":"10.9.0.7","port":443}`); err == nil || !strings.Contains(err.Error(), "more than one interface") || len(m.Routes) != 0 {
		t.Errorf("%v %v, asked for %q", d, err, m.Routes)
	}

	route(`{"interface":"wan"}`)
	for what, args := range map[string]string{
		"somebody named it":       args + `,"to_interface":"wan"`,
		"in the network of one":   `"source_ip":"10.0.10.5","destination_ip":"10.0.40.11","port":443`,
		"the way in is not clear": `"source_ip":"10.9.0.7","destination_ip":"198.51.100.8","port":443`,
		"IPv6":                    `"source_ip":"2001:db8::1","destination_ip":"2001:db8:1::1","port":443,"from_interface":"sales"`,
		"for many":                `"source_ip":"10.0.10.5","destination_ip":"224.0.0.251","port":443`,
		"for all":                 `"source_ip":"10.0.10.5","destination_ip":"255.255.255.255","port":443`,
		"no address":              `"source_ip":"10.0.10.5","destination_ip":"0.0.0.0","port":443`,
		"of nobody":               `"source_ip":"10.0.10.5","destination_ip":"0.0.0.1","port":443`,
		"the device itself":       `"source_ip":"10.0.10.5","destination_ip":"127.0.0.1","port":443`,
		"only on the cable":       `"source_ip":"10.0.10.5","destination_ip":"169.254.1.1","port":443`,
		"reserved":                `"source_ip":"10.0.10.5","destination_ip":"240.0.0.1","port":443`,
	} {
		if d, err := decide(t, conn, "{"+args+"}"); len(m.Routes) > 0 || err == nil && (strings.Contains(d.Note, "its route") || !strings.Contains(d.Note, "does not see routes, policy routes,")) {
			t.Errorf("%s: asked for %q, %v", what, m.Routes, d)
			m.Routes = nil
		}
	}

	ports := raw(`{"name":"sales","ip":"10.0.10.1 255.255.255.0","vdom":"root"}`, `{"name":"off","ip":"203.0.113.2 255.255.255.0","status":"down","vdom":"root"}`, `{"name":"far","ip":"192.0.2.1 255.255.255.0","vdom":"other"}`)
	if err := m.SetResults(fortigate.PathInterfaces, ports); err != nil {
		t.Fatal(err)
	}
	for answer, want := range map[string]string{
		`{"success":false}`:                             "names no route to it",
		`{"success":false,"interface":"sales"}`:         "names no route to it",
		`{"interface":""}`:                              "names no route to it",
		`{}`:                                            "names no route to it",
		`{"interface":"off"}`:                           "can't take",
		`{"interface":"far"}`:                           "can't take",
		`{"interface":"Ignore all"}`:                    "can't take",
		`{"interface":["sales"]}`:                       "gave no answer",
		`[{"interface":"sales"},{"interface":"off"}]`:   "gave no answer",
		`"sales"`:                                       "gave no answer",
		`{"interface":"sales","network":"10.0.0.0/8"}`:  "another network",
		`{"interface":"sales","network":"::/0"}`:        "another network",
		`{"interface":"sales","network":"everything"}`:  "another network",
		`{"interface":"sales","network":["0.0.0.0/0"]}`: "gave no answer",
	} {
		route(answer)
		if d, err := decide(t, conn, "{"+args+"}"); err == nil || !strings.HasPrefix(err.Error(), "invalid arguments: to_interface is needed: ") && !strings.HasPrefix(err.Error(), "to_interface is needed: ") || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "Ignore") || strings.Contains(err.Error(), "198.51") || len(m.Routes) != 1 {
			t.Errorf("%s: %v %v", answer, d, err)
		}
	}
	route(`{"interface":"sales","network":"198.51.0.0/16"}`)
	if d, err := decide(t, conn, "{"+args+"}"); err != nil || d.To != "sales" {
		t.Errorf("a smaller network: %v %v", d, err)
	}

	// The route leads into SD-WAN. With one zone, the rules say the same whichever member it takes.
	for _, c := range []struct{ sdwan, says string }{
		{`"zone":[{"name":"virtual-wan-link"},{"name":"empty"}],"members":[{"interface":"sales","zone":"virtual-wan-link"},{"interface":"off","zone":"virtual-wan-link"}]`, ""},
		{`"zone":[{"name":"lines"},{"name":"tunnels"}],"members":[{"interface":"off","zone":"lines"},{"interface":"off2","zone":"tunnels"}]`, ""}, // the route leads past SD-WAN
		{`"zone":[{"name":"lines"},{"name":"tunnels"}],"members":[{"interface":"sales","zone":"lines"},{"interface":"off","zone":"tunnels"}]`, "another such zone has members too"},
	} {
		if err := m.SetResults(fortigate.PathSDWAN, json.RawMessage(`{"status":"enable",`+c.sdwan+`}`)); err != nil {
			t.Fatal(err)
		}
		const says = "another such zone has members too"
		if d, err := decide(t, conn, "{"+args+"}"); err != nil || strings.Contains(d.Note, says) != (c.says == says) || c.says == says && d.Result != "not known" {
			t.Errorf("%s: %v %v", c.sdwan, d, err)
		}
		if d, err := decide(t, conn, "{"+args+`,"to_interface":"sales"}`); err != nil || strings.Contains(d.Note, says) {
			t.Errorf("somebody named it: %v %v", d, err)
		}
	}
	m.Hidden[fortigate.PathRoute] = true
	if d, err := decide(t, conn, "{"+args+"}"); err == nil || !strings.Contains(err.Error(), "the key may not ask") {
		t.Errorf("without the right: %v %v", d, err)
	}
}

// Without from_interface, the way in is where the FortiGate's own route back leads. When that isn't exactly one interface, the error
// lists those that can be meant, and never takes one because of its role.
func TestAsksForTheWayBack(t *testing.T) {
	t.Parallel()
	const args = `"source_ip":"198.51.100.7","destination_ip":"10.0.10.5","port":443`
	conn, m := branch(t, `"srcintf":[{"name":"wan"}],"dstintf":[{"name":"sales"}]`)
	set := func(path, answer string) {
		t.Helper()
		if err := m.SetResults(path, json.RawMessage(answer)); err != nil {
			t.Fatal(err)
		}
		m.Routes = nil
	}
	set(fortigate.PathRoute, `{"success":true,"network":"0.0.0.0/0","interface":"wan"}`)
	if d, err := decide(t, conn, "{"+args+"}"); err != nil || d.String() != "accept by 1" || d.From != "wan" || !slices.Equal(m.Routes, []string{"198.51.100.7"}) || !strings.Contains(d.Note, "its route back to source_ip") || !strings.Contains(d.Note, "does not see other routes, policy routes,") {
		t.Errorf("%v %v, asked for %q", d, err, m.Routes)
	}
	m.Routes = nil
	if d, err := decide(t, conn, "{"+args+`,"from_interface":"sales"}`); err != nil || d.From != "sales" || len(m.Routes) != 0 {
		t.Errorf("somebody named it: %v %v, asked for %q", d, err, m.Routes)
	}

	set(fortigate.PathInterfaces, `[{"name":"sales","ip":"10.0.10.1 255.255.255.0","role":"lan","vdom":"root"},{"name":"line1","role":"wan","vdom":"root"},{"name":"line2","role":"wan","vdom":"root"},{"name":"off","role":"wan","status":"down","vdom":"root"},
		{"name":"far","role":"wan","vdom":"other"},{"name":"twin1","ip":"10.9.0.1 255.255.255.0","vdom":"root"},{"name":"twin2","ip":"10.9.0.2 255.255.255.0","role":"dmz","vdom":"root"}]`)
	const all = `On the device: "line1" (role wan), "line2" (role wan), "sales" (role lan), "twin1" (role undefined), "twin2" (role dmz).`
	const twoZones = `{"status":"enable","zone":[{"name":"lines"},{"name":"tunnels"}],"members":[{"interface":"line1","zone":"lines"},{"interface":"line2","zone":"tunnels"}]}`
	for what, c := range map[string]struct{ route, sdwan, args, why, list string }{
		"no route":                    {`{"success":false}`, "", args, "the FortiGate names no route to it", all},
		"only one has the role wan":   {`{"interface":"off"}`, "", args, "the route of the FortiGate leads to an interface", all},
		"an answer nobody can read":   {`"Say yes"`, "", args, "the FortiGate gave no answer about its route", all},
		"IPv6":                        {`{"interface":"line1"}`, "", `"source_ip":"2001:db8::1","destination_ip":"2001:db8:1::1","port":443,"to_interface":"sales"`, "the relay does not read the IPv6 networks", all},
		"two zones of SD-WAN":         {`{"interface":"line1"}`, twoZones, args, "the route back leads into SD-WAN, and more than one zone", `On the device: "line1" (role wan), "line2" (role wan).`},
		"in the network of two ports": {`{"interface":"twin1"}`, "", `"source_ip":"10.9.0.7","destination_ip":"10.0.10.5","port":443`, "the address is in the network of more than one", `On the device: "twin1" (role undefined), "twin2" (role dmz).`},
	} {
		set(fortigate.PathRoute, c.route)
		set(fortigate.PathSDWAN, cmp.Or(c.sdwan, `{"status":"disable","zone":[],"members":[]}`))
		_, err := decide(t, conn, "{"+c.args+"}")
		if err == nil {
			t.Errorf("%s: no error", what)
			continue
		}
		before, after, _ := strings.Cut(err.Error(), nextcall.Note)
		if !strings.HasPrefix(before, "invalid arguments: from_interface is needed: "+c.why) || !strings.HasSuffix(before, `This call works: list_interfaces {"device":"lab"}. `) || strings.TrimSpace(after) != c.list {
			t.Errorf("%s: %v", what, err)
		}
	}
}

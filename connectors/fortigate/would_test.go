// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate_test

import (
	"encoding/json"
	"maps"
	"slices"
	"testing"

	"github.com/besfort-ai/besfort/connectors/fortigate"
	answers "github.com/besfort-ai/besfort/internal/rules"
	"github.com/besfort-ai/besfort/mock/fortios"
)

// The answer to what would be comes from the lists that the caller names, and only the others from the FortiGate.
func TestWouldAllow(t *testing.T) {
	t.Parallel()
	conn, _ := branch(t, `"dstaddr":[{"name":"Printer"}],"service":[{"name":"Web"}],"srcaddr":[{"name":"PC"}]`)
	c, err := conn.Device("")
	if err != nil {
		t.Fatal(err)
	}
	var policies []map[string]any
	b, _ := json.Marshal([]map[string]any{fortios.Policy(map[string]any{"policyid": 1, "name": "x", "status": "enable", "action": "accept", "srcintf": names("sales"), "dstintf": names("print"), "srcaddr": names("PC"), "dstaddr": names("Printer"), "service": names("Web"), "schedule": "always",
		"srcaddr-negate": "disable", "dstaddr-negate": "disable", "service-negate": "disable", "internet-service": "disable", "internet-service-src": "disable"})})
	if err := json.Unmarshal(b, &policies); err != nil {
		t.Fatal(err)
	}
	address := func(printer string) []map[string]any {
		return []map[string]any{{"name": "PC", "type": "ipmask", "subnet": "10.0.10.5 255.255.255.255"}, {"name": "Printer", "type": "ipmask", "subnet": printer}}
	}
	service := func(ports string) []map[string]any {
		return []map[string]any{{"name": "ALL", "protocol": "IP", "protocol-number": 0}, {"name": "Web", "protocol": "TCP/UDP/SCTP", "tcp-portrange": ports, "udp-portrange": "", "sctp-portrange": "", "iprange": "0.0.0.0", "fqdn": ""}}
	}
	// with fills a field that the relay doesn't know in each object, and through lets the policy name the group.
	with := func(all []map[string]any, value string) []map[string]any {
		for _, one := range all {
			one["a-new-field"] = value
		}
		return all
	}
	through := func(field string) []map[string]any {
		one := maps.Clone(policies[0])
		one[field] = names("Group")
		return []map[string]any{one}
	}
	knows := func(_, field string) bool { return field != "a-new-field" }
	ask := fortigate.TrafficArgs{SourceIP: "10.0.10.5", DestinationIP: "10.0.40.11", Port: 443, From: "sales", To: "print"}
	for name, x := range map[string]struct {
		with map[string][]map[string]any
		want answers.Answer
	}{
		"as it is":                     {map[string][]map[string]any{}, answers.Yes},
		"another address":              {map[string][]map[string]any{fortigate.PathAddresses: address("10.0.40.99 255.255.255.255")}, answers.No},
		"a network around it":          {map[string][]map[string]any{fortigate.PathAddresses: address("10.0.40.0 255.255.255.0")}, answers.Yes},
		"another port":                 {map[string][]map[string]any{fortigate.PathServices: service("8443")}, answers.No},
		"the same port":                {map[string][]map[string]any{fortigate.PathServices: service("443")}, answers.Yes},
		"no rule at all":               {map[string][]map[string]any{fortigate.PathPolicies: {}}, answers.CantTell},
		"an address with more":         {map[string][]map[string]any{fortigate.PathAddresses: with(address("10.0.40.0 255.255.255.0"), "only-at-night")}, answers.CantTell},
		"an address with nothing more": {map[string][]map[string]any{fortigate.PathAddresses: with(address("10.0.40.0 255.255.255.0"), "")}, answers.Yes},
		"a service with more":          {map[string][]map[string]any{fortigate.PathServices: with(service("443"), "only-at-night")}, answers.CantTell},
		"a group of addresses with more": {map[string][]map[string]any{fortigate.PathAddrGroups: with([]map[string]any{{"name": "Group", "member": names("Printer"), "exclude": "disable"}}, "only-at-night"),
			fortigate.PathAddresses: address("10.0.40.0 255.255.255.0"), fortigate.PathPolicies: through("dstaddr")}, answers.CantTell},
		"the same without more": {map[string][]map[string]any{fortigate.PathAddrGroups: {{"name": "Group", "member": names("Printer"), "exclude": "disable"}},
			fortigate.PathAddresses: address("10.0.40.0 255.255.255.0"), fortigate.PathPolicies: through("dstaddr")}, answers.Yes},
		"a group of services with more": {map[string][]map[string]any{fortigate.PathServiceGroups: with([]map[string]any{{"name": "Group", "member": names("Web")}}, "only-at-night"),
			fortigate.PathServices: service("443"), fortigate.PathPolicies: through("service")}, answers.CantTell},
		"services without more": {map[string][]map[string]any{fortigate.PathServiceGroups: {{"name": "Group", "member": names("Web")}},
			fortigate.PathServices: service("443"), fortigate.PathPolicies: through("service")}, answers.Yes},
		"groups that are gone": {map[string][]map[string]any{fortigate.PathAddrGroups: {}, fortigate.PathServiceGroups: {}}, answers.Yes},
	} {
		if x.with[fortigate.PathPolicies] == nil {
			x.with[fortigate.PathPolicies] = policies
		}
		if got, _, err := c.WouldAllow(t.Context(), ask, x.with, "v7.4.14", knows); err != nil || got != x.want {
			t.Errorf("%s: %v %v, want %v", name, got, err, x.want)
		}
	}
	// Nothing of it stays for the next question.
	if d, err := decide(t, conn, `{"source_ip":"10.0.10.5","destination_ip":"10.0.40.11","port":443}`); err != nil || d.String() != "accept by 1" {
		t.Errorf("%+v %v", d, err)
	}
}

// The answer comes from the list that the caller gives, and not from the rules on the device.
func TestWouldAllowByTheOrder(t *testing.T) {
	t.Parallel()
	conn, _ := branch(t, `"dstaddr":[{"name":"Printer"}],"srcaddr":[{"name":"PC"}]`)
	c, err := conn.Device("")
	if err != nil {
		t.Fatal(err)
	}
	rule := func(id int, action, to string) map[string]any {
		return fortios.Policy(map[string]any{"policyid": id, "name": "x", "status": "enable", "action": action, "srcintf": names("sales"), "dstintf": names("print"), "srcaddr": names("PC"), "dstaddr": names(to), "service": names("ALL"), "schedule": "always",
			"srcaddr-negate": "disable", "dstaddr-negate": "disable", "service-negate": "disable", "internet-service": "disable", "internet-service-src": "disable"})
	}
	ask := fortigate.TrafficArgs{SourceIP: "10.0.10.5", DestinationIP: "10.0.40.11", Port: 8443, From: "sales", To: "print"}
	for name, x := range map[string]struct {
		list []map[string]any
		want answers.Answer
		by   []int
	}{
		"one that allows":       {[]map[string]any{rule(7, "accept", "Printer")}, answers.Yes, []int{7}},
		"behind one that stops": {[]map[string]any{rule(8, "deny", "Printer"), rule(7, "accept", "Printer")}, answers.No, nil},
		"before one that stops": {[]map[string]any{rule(7, "accept", "Printer"), rule(8, "deny", "Printer")}, answers.Yes, []int{7}},
		"for something else":    {[]map[string]any{rule(8, "deny", "PC"), rule(7, "accept", "Printer")}, answers.Yes, []int{7}},
	} {
		b, _ := json.Marshal(x.list)
		var list []map[string]any
		if err := json.Unmarshal(b, &list); err != nil {
			t.Fatal(err)
		}
		if got, by, err := c.WouldAllow(t.Context(), ask, map[string][]map[string]any{fortigate.PathPolicies: list}, "v7.4.14", nil); err != nil || got != x.want || !slices.Equal(by, x.by) {
			t.Errorf("%s: %v by %v, %v, want %v by %v", name, got, by, err, x.want, x.by)
		}
	}
}

// Where the route back leads is only a guess about the way in. It is enough for an answer that says so, and not for this one.
func TestWouldAllowNeverGuessesTheWayIn(t *testing.T) {
	t.Parallel()
	conn, m := branch(t, `"srcintf":[{"name":"wan"}],"dstintf":[{"name":"sales"}]`)
	c, err := conn.Device("")
	if err != nil {
		t.Fatal(err)
	}
	if err := m.SetResults(fortigate.PathRoute, json.RawMessage(`{"success":true,"network":"0.0.0.0/0","interface":"wan"}`)); err != nil {
		t.Fatal(err)
	}
	if d, err := decide(t, conn, `{"source_ip":"198.51.100.7","destination_ip":"10.0.10.5","port":443}`); err != nil || d.String() != "accept by 1" {
		t.Fatalf("%+v %v", d, err)
	}
	var list []map[string]any
	b, _ := json.Marshal([]map[string]any{fortios.Policy(map[string]any{"policyid": 1, "name": "x", "status": "enable", "action": "accept", "srcintf": names("wan"), "dstintf": names("sales"), "srcaddr": names("all"), "dstaddr": names("all"), "service": names("ALL"), "schedule": "always",
		"srcaddr-negate": "disable", "dstaddr-negate": "disable", "service-negate": "disable", "internet-service": "disable", "internet-service-src": "disable"})})
	if err := json.Unmarshal(b, &list); err != nil {
		t.Fatal(err)
	}
	for from, want := range map[string]answers.Answer{"": answers.CantTell, "wan": answers.Yes} {
		ask := fortigate.TrafficArgs{SourceIP: "198.51.100.7", DestinationIP: "10.0.10.5", Port: 443, From: from}
		if got, by, err := c.WouldAllow(t.Context(), ask, map[string][]map[string]any{fortigate.PathPolicies: list}, "v7.4.14", nil); err != nil || got != want || got != answers.Yes && by != nil {
			t.Errorf("from %q: %v by %v, %v, want %v", from, got, by, err, want)
		}
	}
}

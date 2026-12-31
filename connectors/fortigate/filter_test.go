// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/connectors/fortigate"
	"github.com/besfort-ai/besfort/mock/fortios"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

// filtered is the answer of list_firewall_rules with filters.
type filtered struct {
	Total, Offset int
	More          bool
	Items         []struct {
		ID     int
		Unsure []string
	}
	OnDevice int    `json:"rules_on_device"`
	Unsure   int    `json:"unsure_rules"`
	Note     string `json:"filter_note"`
}

func (f filtered) String() string {
	var out []string
	for _, i := range f.Items {
		s := fmt.Sprint(i.ID)
		if len(i.Unsure) > 0 {
			s += "?" + strings.Join(i.Unsure, "+")
		}
		out = append(out, s)
	}
	return strings.Join(out, " ")
}

func rules(t *testing.T, conn *fortigate.Connector, args string) (f filtered, err error) {
	t.Helper()
	out, err := toolByName(t, conn, "list_firewall_rules").Call(t.Context(), json.RawMessage(args))
	if err != nil {
		return f, err
	}
	b, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	return f, nil
}

// office has one rule for each way to name an address or an interface.
func office(t *testing.T) (*fortigate.Connector, *fortios.Server) {
	t.Helper()
	conn, m := lab(t, time.Now())
	var policies []json.RawMessage
	for i, p := range []string{
		`"srcintf":[{"name":"lan"}],"dstintf":[{"name":"wan"}],"srcaddr":[{"name":"PC"}],"dstaddr":[{"name":"all"}]`,                                            // 1
		`"srcintf":[{"name":"inside"}],"dstintf":[{"name":"virtual-wan-link"}],"srcaddr":[{"name":"Outer"}],"dstaddr":[{"name":"Range"}]`,                       // 2
		`"srcintf":[{"name":"any"}],"dstintf":[{"name":"any"}],"srcaddr":[{"name":"Net"}],"dstaddr":[{"name":"Web"}]`,                                           // 3
		`"srcintf":[{"name":"dmz"}],"dstintf":[{"name":"lan"}],"srcaddr":[{"name":"Net"}],"srcaddr-negate":"enable","dstaddr":[{"name":"all"}]`,                 // 4
		`"srcintf":[{"name":"dmz"}],"dstintf":[{"name":"gone"}],"srcaddr":[{"name":"Name"}],"dstaddr":[{"name":"VIP"}]`,                                         // 5
		`"srcintf":[{"name":"dmz"}],"dstintf":[{"name":"lan"}],"srcaddr":[{"name":"But"}],"dstaddr":[{"name":"Holes"}]`,                                         // 6
		`"srcintf":[{"name":"dmz"}],"dstintf":[{"name":"lan"}],"srcaddr6":[{"name":"PC6"}],"dstaddr6":[{"name":"all"}]`,                                         // 7
		`"srcintf":[{"name":"dmz"}],"dstintf":[{"name":"lan"}],"srcaddr":[{"name":"PC"}],"internet-service":"enable","internet-service-name":[{"name":"Mail"}]`, // 8
		`"srcintf":[{"name":"dmz"}],"dstintf":[{"name":"lan"}],"srcaddr":[{"name":"Broken"}],"dstaddr":[{"name":"Circle"}]`,                                     // 9
	} {
		policies = append(policies, json.RawMessage(fmt.Sprintf(`{"policyid":%d,"status":"enable","action":"accept","service":[{"name":"ALL"}],"schedule":"always",%s}`, i+1, p)))
	}
	if err := errors.Join(
		m.SetResults(fortigate.PathPolicies, policies),
		m.SetResults(fortigate.PathInterfaces, raw(`{"name":"lan","role":"lan"}`, `{"name":"lan2","role":"lan"}`, `{"name":"dmz","role":"dmz"}`, `{"name":"wan","role":"wan"}`, `{"name":"wan2","role":"wan"}`, `{"name":"guest","vdom":"guest"}`)),
		m.SetResults(fortigate.PathZones, raw(`{"name":"inside","interface":[{"interface-name":"lan2"}]}`, `{"name":"empty","interface":[]}`)),
		m.SetResults(fortigate.PathSDWAN, json.RawMessage(`{"status":"enable","zone":[{"name":"virtual-wan-link"}],"members":[{"interface":"wan2","zone":"virtual-wan-link"}]}`)),
		m.SetResults(fortigate.PathAddresses, raw(`{"name":"PC","type":"ipmask","subnet":"10.0.0.5 255.255.255.255"}`, `{"name":"Net","type":"ipmask","subnet":"10.0.0.0 255.255.255.0"}`,
			`{"name":"Range","type":"iprange","start-ip":"192.0.2.10","end-ip":"192.0.2.20"}`, `{"name":"Web","type":"ipmask","subnet":"192.0.2.10 255.255.255.255"}`,
			`{"name":"Name","type":"fqdn","fqdn":"pc.example.com"}`, `{"name":"Holes","type":"wildcard","wildcard":"10.0.0.5 255.0.0.255"}`, `{"name":"Broken","type":"ipmask","subnet":"what"}`)),
		m.SetResults(fortigate.PathAddrGroups, raw(`{"name":"Outer","member":[{"name":"Inner"}]}`, `{"name":"Inner","member":[{"name":"PC"}]}`,
			`{"name":"But","member":[{"name":"Net"}],"exclude":"enable","exclude-member":[{"name":"PC"}]}`, `{"name":"Circle","member":[{"name":"Circle"},{"name":"Web"}]}`)),
		m.SetResults(fortigate.PathAddresses6, raw(`{"name":"PC6","type":"ipprefix","ip6":"2001:db8::5/128"}`)),
		m.SetResults(fortigate.PathAddrGroups6, raw()),
	); err != nil {
		t.Fatal(err)
	}
	return conn, m
}

// Each filter keeps what fits, says what nobody can tell, and leaves out only what doesn't fit for sure.
func TestRuleFilters(t *testing.T) {
	t.Parallel()
	conn, _ := office(t)
	for args, want := range map[string]string{
		`"source_ip":"10.0.0.5"`:                                             "1 2 3 5?source_ip 6?source_ip 8 9?source_ip",
		`"source_ip":"::ffff:10.0.0.5"`:                                      "1 2 3 5?source_ip 6?source_ip 8 9?source_ip",
		`"source_ip":"10.0.0.6"`:                                             "3 5?source_ip 6?source_ip 9?source_ip",
		`"source_ip":"10.0.1.0"`:                                             "4 5?source_ip 9?source_ip",
		`"source_ip":"10.0.0.255"`:                                           "3 5?source_ip 6?source_ip 9?source_ip",
		`"source_ip":"2001:db8::5"`:                                          "7",
		`"source_ip":"2001:db8::6"`:                                          "",
		`"destination_ip":"2001:db8::6"`:                                     "7",
		`"destination_ip":"192.0.2.10"`:                                      "1 2 3 4 5?destination_ip 6?destination_ip 8?destination_ip 9",
		`"destination_ip":"192.0.2.20"`:                                      "1 2 4 5?destination_ip 6?destination_ip 8?destination_ip",
		`"destination_ip":"192.0.2.21"`:                                      "1 4 5?destination_ip 6?destination_ip 8?destination_ip",
		`"destination_ip":"192.0.2.9"`:                                       "1 4 5?destination_ip 6?destination_ip 8?destination_ip",
		`"source_ip":"10.0.0.5","destination_ip":"192.0.2.10"`:               "1 2 3 5?source_ip+destination_ip 6?source_ip+destination_ip 8?destination_ip 9?source_ip",
		`"from_interface":"lan"`:                                             "1 3",
		`"from_interface":"lan2"`:                                            "2 3",
		`"from_interface":"inside"`:                                          "2 3",
		`"to_interface":"wan"`:                                               "1 3 5?to_interface", // "gone" is no name that anybody knows
		`"to_interface":"wan2"`:                                              "2 3 5?to_interface",
		`"to_interface":"gone"`:                                              "3 5", // a rule names it
		`"to_interface":"virtual-wan-link"`:                                  "2 3 5?to_interface",
		`"from_interface":"lan","to_interface":"wan","source_ip":"10.0.0.5"`: "1 3",
		`"from_interface":"any","destination_ip":"192.0.2.21"`:               "1 4 5?destination_ip 6?destination_ip 8?destination_ip", // any limits nothing
	} {
		f, err := rules(t, conn, "{"+args+"}")
		if err != nil {
			t.Errorf("%s: %v", args, err)
			continue
		}
		unsure := strings.Count(want, "?")
		if f.String() != want || f.Total != len(f.Items) || f.OnDevice != 9 || f.Unsure != unsure ||
			!strings.HasPrefix(f.Note, fmt.Sprintf("%d of 9 rules were left out", 9-f.Total)) || strings.Contains(f.Note, "nobody can tell") != (unsure > 0) || strings.Contains(f.Note, "could not read") {
			t.Errorf("%s: %q, want %q: %+v", args, f, want, f)
		}
	}
	if f, err := rules(t, conn, `{"source_ip":"10.0.0.5","offset":2,"limit":3}`); err != nil || f.String() != "3 5?source_ip 6?source_ip" || f.Total != 7 || f.Unsure != 3 || !f.More {
		t.Errorf("a page: %+v, %v", f, err)
	}
}

func TestWrongRuleFilters(t *testing.T) {
	t.Parallel()
	conn, m := office(t)
	for args, want := range map[string]string{
		`"source_ip":"10.0.0.0/24"`:                             "source_ip must be one IP address",
		`"destination_ip":"srv"`:                                "destination_ip must be one IP address",
		`"destination_ip":"fe80::1%eth0"`:                       "destination_ip must be one IP address",
		`"rule_id":1,"source_ip":"10.0.0.5"`:                    "leave out the filters",
		`"source_ip":"10.0.0.5","destination_ip":"2001:db8::5"`: "must both be IPv4 or both be IPv6",
		`"from_interface":"guest"`:                              "from_interface: this interface belongs to another VDOM of lab",
		`"from_interface":"empty"`:                              "from_interface: lab has no interface with this name, and no zone with interfaces in it",
		`"from_interface":"Lan"`:                                "from_interface: lab has no interface with this name, and no zone with interfaces in it",
		`"from_interface":"lan","to_interface":"wam"`:           "to_interface: lab has no interface with this name, and no zone with interfaces in it",
	} {
		clear(m.Requests)
		asked := "" // the audit line names the device also when the question was wrong
		_, err := toolByName(t, conn, "list_firewall_rules").Call(sdk.OnAsks(t.Context(), func(d string) { asked = d }), json.RawMessage("{"+args+"}"))
		if asked != "lab" {
			t.Errorf("%s: device %q for the audit line", args, asked)
		}
		var wrong *sdk.ArgError
		if err == nil || !errors.As(err, &wrong) || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", args, err)
		}
		if !strings.Contains(args, "interface") && len(m.Requests) > 0 {
			t.Errorf("%s: asked the FortiGate %v", args, m.Requests)
		}
	}
}

// What nobody could read leaves no rule out.
func TestRuleFiltersWithoutARight(t *testing.T) {
	t.Parallel()
	for path, x := range map[string]struct{ args, want, note string }{
		fortigate.PathAddresses:  {`"source_ip":"10.0.0.99"`, "1?source_ip 2?source_ip 3?source_ip 4?source_ip 5?source_ip 6?source_ip 8?source_ip 9?source_ip", "could not read the address objects, so"},
		fortigate.PathAddrGroups: {`"source_ip":"10.0.0.99"`, "1?source_ip 2?source_ip 3?source_ip 4?source_ip 5?source_ip 6?source_ip 8?source_ip 9?source_ip", "read the address objects, so"},
		fortigate.PathZones:      {`"from_interface":"lan2"`, "2?from_interface 3", "read the zones, so"},
		fortigate.PathSDWAN:      {`"to_interface":"wan2"`, "2?to_interface 3 5?to_interface", "read the zones, so"},
		fortigate.PathInterfaces: {`"from_interface":"lan2"`, "1?from_interface 2 3 4?from_interface 5?from_interface 6?from_interface 7?from_interface 8?from_interface 9?from_interface", "read the interfaces, so"},
	} {
		conn, m := office(t)
		m.Hidden = map[string]bool{path: true}
		if f, err := rules(t, conn, "{"+x.args+"}"); err != nil || f.String() != x.want || !strings.Contains(f.Note, x.note) {
			t.Errorf("%s: %q, want %q: %s, %v", path, f, x.want, f.Note, err)
		}
	}
	for field, x := range map[string]struct{ args, want string }{
		"srcaddr":               {`"source_ip":"10.0.0.99"`, "1?source_ip 2?source_ip 3?source_ip 4?source_ip 5?source_ip 6?source_ip 7?source_ip 8?source_ip 9?source_ip"},
		"srcaddr-negate":        {`"source_ip":"10.0.0.99"`, "1?source_ip 2?source_ip 3?source_ip 4?source_ip 5?source_ip 6?source_ip 7?source_ip 8?source_ip 9?source_ip"},
		"internet-service":      {`"destination_ip":"192.0.2.99"`, "1?destination_ip 2?destination_ip 3?destination_ip 4?destination_ip 5?destination_ip 6?destination_ip 7?destination_ip 8?destination_ip 9?destination_ip"},
		"internet-service-src":  {`"source_ip":"10.0.0.99"`, "1?source_ip 2?source_ip 3?source_ip 4?source_ip 5?source_ip 6?source_ip 7?source_ip 8?source_ip 9?source_ip"},
		"internet-service6":     {`"destination_ip":"2001:db8::99"`, "1?destination_ip 2?destination_ip 3?destination_ip 4?destination_ip 5?destination_ip 6?destination_ip 7?destination_ip 8?destination_ip 9?destination_ip"},
		"internet-service6-src": {`"source_ip":"2001:db8::99"`, "1?source_ip 2?source_ip 3?source_ip 4?source_ip 5?source_ip 6?source_ip 7?source_ip 8?source_ip 9?source_ip"},
		"srcaddr6-negate":       {`"source_ip":"2001:db8::99"`, "1?source_ip 2?source_ip 3?source_ip 4?source_ip 5?source_ip 6?source_ip 7?source_ip 8?source_ip 9?source_ip"},
		"dstaddr6-negate":       {`"destination_ip":"2001:db8::99"`, "1?destination_ip 2?destination_ip 3?destination_ip 4?destination_ip 5?destination_ip 6?destination_ip 7?destination_ip 8?destination_ip 9?destination_ip"},
		"srcintf":               {`"from_interface":"lan"`, "1?from_interface 2?from_interface 3?from_interface 4?from_interface 5?from_interface 6?from_interface 7?from_interface 8?from_interface 9?from_interface"},
	} {
		conn, m := office(t)
		m.LeaveOut = map[string][]string{fortigate.PathPolicies: {field}}
		if f, err := rules(t, conn, "{"+x.args+"}"); err != nil || f.String() != x.want {
			t.Errorf("without %s: %q, want %q: %v", field, f, x.want, err)
		}
	}
}

// What only a part of the answers leaves open.
func TestRuleFiltersInDoubt(t *testing.T) {
	t.Parallel()
	const everyFrom = "1?from_interface 2?from_interface 3 4?from_interface 5?from_interface 6?from_interface 7?from_interface 8?from_interface 9?from_interface"
	for name, x := range map[string]struct {
		change     func(m *fortios.Server) error
		args, want string
	}{
		"an internet service with the name of an address": {func(m *fortios.Server) error {
			return m.SetResults(fortigate.PathPolicies, raw(`{"policyid":1,"srcaddr":[{"name":"all"}],"internet-service":"enable","internet-service-name":[{"name":"Web"}]}`))
		}, `"destination_ip":"192.0.2.99"`, "1?destination_ip"},
		"a rule names an interface of the zone": {func(m *fortios.Server) error {
			return m.SetResults(fortigate.PathPolicies, raw(`{"policyid":1,"srcintf":[{"name":"lan2"}]}`, `{"policyid":2,"srcintf":[{"name":"lan"}]}`))
		}, `"from_interface":"inside"`, "1"},
		"a zone without its list": {func(m *fortios.Server) error {
			return m.SetResults(fortigate.PathZones, raw(`{"name":"inside"}`))
		}, `"from_interface":"lan2"`, "2?from_interface 3"},
		"SD-WAN unread, and its zone among the interfaces": {func(m *fortios.Server) error {
			m.Hidden = map[string]bool{fortigate.PathSDWAN: true}
			return m.SetResults(fortigate.PathInterfaces, raw(`{"name":"lan"}`, `{"name":"wan"}`, `{"name":"wan2"}`, `{"name":"virtual-wan-link"}`))
		}, `"to_interface":"wan2"`, "2?to_interface 3 5?to_interface"},
		"a name that may be a zone": {func(m *fortios.Server) error {
			m.Hidden = map[string]bool{fortigate.PathZones: true}
			return nil
		}, `"from_interface":"other"`, everyFrom},
		"a zone asked for without its list": {func(m *fortios.Server) error {
			return errors.Join(m.SetResults(fortigate.PathZones, raw(`{"name":"inside"}`)),
				m.SetResults(fortigate.PathPolicies, raw(`{"policyid":1,"srcintf":[{"name":"lan2"}]}`, `{"policyid":2,"srcintf":[{"name":"inside"}]}`)))
		}, `"from_interface":"inside"`, "1?from_interface 2"},
		"a zone asked for, and the zones unread": {func(m *fortios.Server) error {
			m.Hidden = map[string]bool{fortigate.PathZones: true}
			return m.SetResults(fortigate.PathPolicies, raw(`{"policyid":1,"srcintf":[{"name":"lan2"}]}`, `{"policyid":2,"srcintf":[{"name":"inside"}]}`))
		}, `"from_interface":"inside"`, "1?from_interface 2"},
		"a wrong name, and SD-WAN unread": {func(m *fortios.Server) error {
			m.Hidden = map[string]bool{fortigate.PathSDWAN: true}
			return nil
		}, `"from_interface":"Lan"`, everyFrom},
		"an interface without a name": {func(m *fortios.Server) error {
			return m.SetResults(fortigate.PathInterfaces, raw(`{"name":"lan"}`, `{"role":"lan"}`, `{"name":"dmz"}`, `{"name":"wan"}`))
		}, `"from_interface":"other"`, everyFrom},
		"an SD-WAN member without its zone": {func(m *fortios.Server) error {
			return m.SetResults(fortigate.PathSDWAN, json.RawMessage(`{"zone":[{"name":"virtual-wan-link"}],"members":[{"interface":"wan","zone":"virtual-wan-link"},{"interface":"wan2"}]}`))
		}, `"to_interface":"wan2"`, "2?to_interface 3 5?to_interface"},
		"a zone asked for, and an SD-WAN member without its zone": {func(m *fortios.Server) error {
			return errors.Join(m.SetResults(fortigate.PathPolicies, raw(`{"policyid":1,"dstintf":[{"name":"wan2"}]}`, `{"policyid":2,"dstintf":[{"name":"lan"}]}`)),
				m.SetResults(fortigate.PathSDWAN, json.RawMessage(`{"zone":[{"name":"virtual-wan-link"}],"members":[{"interface":"wan","zone":"virtual-wan-link"},{"interface":"wan2"}]}`)))
		}, `"to_interface":"virtual-wan-link"`, "1?to_interface"},
		"a port of an aggregate interface": {func(m *fortios.Server) error {
			return errors.Join(m.SetResults(fortigate.PathPolicies, raw(`{"policyid":1,"srcintf":[{"name":"LAG"}]}`, `{"policyid":2,"srcintf":[{"name":"lan"}]}`)),
				m.SetResults(fortigate.PathInterfaces, raw(`{"name":"lan","type":"physical"}`, `{"name":"port3","type":"physical"}`, `{"name":"LAG","type":"aggregate","member":[{"interface-name":"port3"}]}`)))
		}, `"from_interface":"port3"`, "1"},
		"a port of an aggregate interface in a zone": {func(m *fortios.Server) error {
			return errors.Join(m.SetResults(fortigate.PathPolicies, raw(`{"policyid":1,"srcintf":[{"name":"inside"}]}`, `{"policyid":2,"srcintf":[{"name":"lan"}]}`)),
				m.SetResults(fortigate.PathZones, raw(`{"name":"inside","interface":[{"interface-name":"LAG"}]}`)),
				m.SetResults(fortigate.PathInterfaces, raw(`{"name":"lan","type":"physical"}`, `{"name":"port3","type":"physical"}`, `{"name":"LAG","type":"redundant","member":[{"interface-name":"port3"}]}`)))
		}, `"from_interface":"port3"`, "1"},
		"an aggregate interface without its list": {func(m *fortios.Server) error {
			return errors.Join(m.SetResults(fortigate.PathPolicies, raw(`{"policyid":1,"srcintf":[{"name":"LAG"}]}`, `{"policyid":2,"srcintf":[{"name":"lan"}]}`)),
				m.SetResults(fortigate.PathInterfaces, raw(`{"name":"lan","type":"physical"}`, `{"name":"LAG","type":"aggregate"}`)))
		}, `"from_interface":"lan"`, "1?from_interface 2"},
		"a port that no rule names, beside a switch": {func(m *fortios.Server) error {
			return errors.Join(m.SetResults(fortigate.PathPolicies, raw(`{"policyid":1,"srcintf":[{"name":"internal"}]}`, `{"policyid":2,"srcintf":[{"name":"lan"}]}`)),
				m.SetResults(fortigate.PathInterfaces, raw(`{"name":"lan","type":"physical","member":[]}`, `{"name":"port3","type":"physical","member":[]}`, `{"name":"internal","type":"hard-switch","member":[]}`)))
		}, `"from_interface":"port3"`, "1?from_interface"},
		"a port that no rule names, beside a software switch": {func(m *fortios.Server) error {
			return errors.Join(m.SetResults(fortigate.PathPolicies, raw(`{"policyid":1,"srcintf":[{"name":"internal"}]}`, `{"policyid":2,"srcintf":[{"name":"lan"}]}`)),
				m.SetResults(fortigate.PathInterfaces, raw(`{"name":"lan","type":"physical","member":[]}`, `{"name":"port3","type":"physical","member":[]}`, `{"name":"internal","type":"switch","member":[]}`)))
		}, `"from_interface":"port3"`, "1?from_interface"},
		"a port that no rule names, beside a zone with a switch in it": {func(m *fortios.Server) error {
			return errors.Join(m.SetResults(fortigate.PathPolicies, raw(`{"policyid":1,"srcintf":[{"name":"inside"}]}`, `{"policyid":2,"srcintf":[{"name":"lan"}]}`)),
				m.SetResults(fortigate.PathZones, raw(`{"name":"inside","interface":[{"interface-name":"internal"}]}`)),
				m.SetResults(fortigate.PathInterfaces, raw(`{"name":"lan","type":"physical","member":[]}`, `{"name":"port3","type":"physical","member":[]}`, `{"name":"internal","type":"hard-switch","member":[]}`)))
		}, `"from_interface":"port3"`, "1?from_interface"},
		"an aggregate interface without its name, and a zone with a member without one": {func(m *fortios.Server) error {
			return errors.Join(m.SetResults(fortigate.PathPolicies, raw(`{"policyid":1,"srcintf":[{"name":"inside"}]}`, `{"policyid":2,"srcintf":[{"name":"z2"}]}`, `{"policyid":3,"srcintf":[{"name":"lan"}]}`)),
				m.SetResults(fortigate.PathZones, raw(`{"name":"inside","interface":[{"interface-name":"LAG"}]}`, `{"name":"z2","interface":[{}]}`)),
				m.SetResults(fortigate.PathInterfaces, raw(`{"name":"lan","type":"physical"}`, `{"name":"port3","type":"physical"}`, `{"type":"aggregate","member":[{"interface-name":"port3"}]}`)))
		}, `"from_interface":"port3"`, "1?from_interface 2?from_interface"},
		"a zone asked for, and one without its name": {func(m *fortios.Server) error {
			return errors.Join(m.SetResults(fortigate.PathPolicies, raw(`{"policyid":1,"srcintf":[{"name":"inside"}]}`, `{"policyid":2,"srcintf":[{"name":"lan2"}]}`, `{"policyid":3,"srcintf":[{"name":"lan"}]}`)),
				m.SetResults(fortigate.PathZones, raw(`{"interface":[{"interface-name":"lan2"}]}`)))
		}, `"from_interface":"inside"`, "1 2?from_interface 3?from_interface"},
		"an SD-WAN member without its name and its zone": {func(m *fortios.Server) error {
			return errors.Join(m.SetResults(fortigate.PathPolicies, raw(`{"policyid":1,"dstintf":[{"name":"virtual-wan-link"}]}`, `{"policyid":2,"dstintf":[{"name":"lan"}]}`, `{"policyid":3,"dstintf":[{"name":"wan2"}]}`)),
				m.SetResults(fortigate.PathSDWAN, json.RawMessage(`{"zone":[{"name":"virtual-wan-link"}],"members":[{"interface":"wan","zone":"virtual-wan-link"},{}]}`)))
		}, `"to_interface":"wan2"`, "1?to_interface 3"},
		"an SD-WAN zone without members asked for, and a member without its zone": {func(m *fortios.Server) error {
			return errors.Join(m.SetResults(fortigate.PathPolicies, raw(`{"policyid":1,"dstintf":[{"name":"wan2"}]}`, `{"policyid":2,"dstintf":[{"name":"lan"}]}`)),
				m.SetResults(fortigate.PathSDWAN, json.RawMessage(`{"zone":[{"name":"virtual-wan-link"}],"members":[{"interface":"wan2"}]}`)))
		}, `"to_interface":"virtual-wan-link"`, "1?to_interface"},
		"a zone of SD-WAN among the interfaces, and a member without its zone": {func(m *fortios.Server) error {
			return errors.Join(m.SetResults(fortigate.PathPolicies, raw(`{"policyid":1,"srcintf":[{"name":"sd2"}]}`, `{"policyid":2,"srcintf":[{"name":"p1"}]}`)),
				m.SetResults(fortigate.PathSDWAN, json.RawMessage(`{"zone":[{"name":"virtual-wan-link"},{"name":"sd2"}],"members":[{"interface":"p2","zone":null}]}`)),
				m.SetResults(fortigate.PathInterfaces, raw(`{"name":"p1","type":"physical"}`, `{"name":"p2","type":"physical"}`, `{"name":"sd2","type":"physical"}`)))
		}, `"from_interface":"p2"`, "1?from_interface"},
		"a zone of SD-WAN without interfaces, that no rule names": {func(m *fortios.Server) error {
			return errors.Join(m.SetResults(fortigate.PathPolicies, raw(`{"policyid":1,"srcintf":[{"name":"p1"}]}`)),
				m.SetResults(fortigate.PathSDWAN, json.RawMessage(`{"zone":[{"name":"virtual-wan-link"},{"name":"sd9"}],"members":[]}`)),
				m.SetResults(fortigate.PathInterfaces, raw(`{"name":"p1","type":"physical"}`)))
		}, `"from_interface":"sd9"`, ""},
		"a zone of SD-WAN without its name": {func(m *fortios.Server) error {
			return errors.Join(m.SetResults(fortigate.PathPolicies, raw(`{"policyid":1,"srcintf":[{"name":"sd2"}]}`, `{"policyid":2,"srcintf":[{"name":"p1"}]}`)),
				m.SetResults(fortigate.PathSDWAN, json.RawMessage(`{"zone":[{"name":"virtual-wan-link"},{}],"members":[{"interface":"p2","zone":null}]}`)),
				m.SetResults(fortigate.PathInterfaces, raw(`{"name":"p1","type":"physical"}`, `{"name":"p2","type":"physical"}`)))
		}, `"from_interface":"p2"`, "1?from_interface"},
		"a port that no rule names, beside an interface without its type": {func(m *fortios.Server) error {
			return errors.Join(m.SetResults(fortigate.PathPolicies, raw(`{"policyid":1,"srcintf":[{"name":"internal"}]}`, `{"policyid":2,"srcintf":[{"name":"lan"}]}`)),
				m.SetResults(fortigate.PathZones, raw()),
				m.SetResults(fortigate.PathInterfaces, raw(`{"name":"lan","type":"physical","member":[]}`, `{"name":"port3","type":"physical","member":[]}`, `{"name":"internal","type":null,"member":[]}`)))
		}, `"from_interface":"port3"`, "1?from_interface"},
		"a port with a rule of its own, and a zone with a member without its name": {func(m *fortios.Server) error {
			return errors.Join(m.SetResults(fortigate.PathPolicies, raw(`{"policyid":1,"srcintf":[{"name":"z2"}]}`, `{"policyid":2,"srcintf":[{"name":"lan"}]}`)),
				m.SetResults(fortigate.PathZones, raw(`{"name":"z2","interface":[{}]}`)),
				m.SetResults(fortigate.PathInterfaces, raw(`{"name":"lan","type":"physical"}`)))
		}, `"from_interface":"lan"`, "1?from_interface 2"},
		"an interface without its type, and everything else read": {func(m *fortios.Server) error {
			return errors.Join(m.SetResults(fortigate.PathPolicies, raw(`{"policyid":1,"srcintf":[{"name":"lan"}]}`, `{"policyid":2,"srcintf":[{"name":"port3"}]}`)),
				m.SetResults(fortigate.PathZones, raw()),
				m.SetResults(fortigate.PathInterfaces, raw(`{"name":"lan","type":"physical"}`, `{"name":"port3","type":null,"member":[]}`)))
		}, `"from_interface":"lan"`, "1"},
		"a zone that no rule names, among the interfaces": {func(m *fortios.Server) error {
			return errors.Join(m.SetResults(fortigate.PathPolicies, raw(`{"policyid":1,"srcintf":[{"name":"z2"}]}`)),
				m.SetResults(fortigate.PathZones, raw(`{"name":"z1","interface":[{"interface-name":"p1"}]}`, `{"name":"z2","interface":[{"interface-name":"p2"}]}`)),
				m.SetResults(fortigate.PathInterfaces, raw(`{"name":"p1","type":"physical"}`, `{"name":"p2","type":"physical"}`, `{"name":"z1","type":"physical"}`)))
		}, `"from_interface":"z1"`, ""},
		"an SD-WAN zone asked for, and a member without its name and its zone": {func(m *fortios.Server) error {
			return errors.Join(m.SetResults(fortigate.PathPolicies, raw(`{"policyid":1,"dstintf":[{"name":"wan2"}]}`)),
				m.SetResults(fortigate.PathSDWAN, json.RawMessage(`{"zone":[{"name":"virtual-wan-link"}],"members":[{"interface":"wan","zone":"virtual-wan-link"},{}]}`)))
		}, `"to_interface":"virtual-wan-link"`, "1?to_interface"},
		"a port that no rule names, and a zone among the interfaces": {func(m *fortios.Server) error {
			return errors.Join(m.SetResults(fortigate.PathPolicies, raw(`{"policyid":1,"srcintf":[{"name":"virtual-wan-link"}]}`, `{"policyid":2,"srcintf":[{"name":"lan"}]}`)),
				m.SetResults(fortigate.PathSDWAN, json.RawMessage(`{"zone":[{"name":"virtual-wan-link"}],"members":[{"interface":"internal","zone":"virtual-wan-link"}]}`)),
				m.SetResults(fortigate.PathInterfaces, raw(`{"name":"lan","type":"physical","member":[]}`, `{"name":"port3","type":"physical","member":[]}`, `{"name":"internal","type":"hard-switch","member":[]}`, `{"name":"virtual-wan-link","type":"physical"}`)))
		}, `"from_interface":"port3"`, "1?from_interface"},
		"the zone of SD-WAN among the interfaces, and SD-WAN unread": {func(m *fortios.Server) error {
			m.Hidden = map[string]bool{fortigate.PathSDWAN: true}
			return errors.Join(m.SetResults(fortigate.PathPolicies, raw(`{"policyid":1,"dstintf":[{"name":"wan2"}]}`, `{"policyid":2,"dstintf":[{"name":"virtual-wan-link"}]}`)),
				m.SetResults(fortigate.PathInterfaces, raw(`{"name":"lan"}`, `{"name":"wan2"}`, `{"name":"virtual-wan-link"}`)))
		}, `"to_interface":"virtual-wan-link"`, "1?to_interface 2"},
		"a zone among the interfaces without a type, and the zones unread": {func(m *fortios.Server) error {
			m.Hidden = map[string]bool{fortigate.PathZones: true}
			return errors.Join(m.SetResults(fortigate.PathPolicies, raw(`{"policyid":1,"srcintf":[{"name":"lan2"}]}`, `{"policyid":2,"srcintf":[{"name":"inside"}]}`)),
				m.SetResults(fortigate.PathInterfaces, raw(`{"name":"lan2","type":"physical"}`, `{"name":"inside","type":""}`)))
		}, `"from_interface":"inside"`, "1?from_interface 2"},
		"a rule for a zone among the interfaces without a type, and the zones unread": {func(m *fortios.Server) error {
			m.Hidden = map[string]bool{fortigate.PathZones: true}
			return errors.Join(m.SetResults(fortigate.PathPolicies, raw(`{"policyid":1,"srcintf":[{"name":"lan2"}]}`, `{"policyid":2,"srcintf":[{"name":"inside"}]}`)),
				m.SetResults(fortigate.PathInterfaces, raw(`{"name":"lan2","type":"physical"}`, `{"name":"inside","type":""}`)))
		}, `"from_interface":"lan2"`, "1 2?from_interface"},
		"a zone among the interfaces, with a member without its name": {func(m *fortios.Server) error {
			return errors.Join(m.SetResults(fortigate.PathPolicies, raw(`{"policyid":1,"srcintf":[{"name":"lan2"}]}`, `{"policyid":2,"srcintf":[{"name":"inside"}]}`)),
				m.SetResults(fortigate.PathZones, raw(`{"name":"inside","interface":[{}]}`)),
				m.SetResults(fortigate.PathInterfaces, raw(`{"name":"lan2"}`, `{"name":"inside"}`)))
		}, `"from_interface":"inside"`, "1?from_interface 2"},
		"a redundant interface without its list": {func(m *fortios.Server) error {
			return errors.Join(m.SetResults(fortigate.PathPolicies, raw(`{"policyid":1,"srcintf":[{"name":"LAG"}]}`, `{"policyid":2,"srcintf":[{"name":"lan"}]}`)),
				m.SetResults(fortigate.PathInterfaces, raw(`{"name":"lan","type":"physical"}`, `{"name":"LAG","type":"redundant"}`)))
		}, `"from_interface":"lan"`, "1?from_interface 2"},
		"a port that no rule names, beside a switch of an access point": {func(m *fortios.Server) error {
			return errors.Join(m.SetResults(fortigate.PathPolicies, raw(`{"policyid":1,"srcintf":[{"name":"internal"}]}`, `{"policyid":2,"srcintf":[{"name":"lan"}]}`)),
				m.SetResults(fortigate.PathInterfaces, raw(`{"name":"lan","type":"physical","member":[]}`, `{"name":"port3","type":"physical","member":[]}`, `{"name":"internal","type":"vap-switch","member":[]}`)))
		}, `"from_interface":"port3"`, "1?from_interface"},
		"a port with a rule of its own, beside a switch": {func(m *fortios.Server) error {
			return errors.Join(m.SetResults(fortigate.PathPolicies, raw(`{"policyid":1,"srcintf":[{"name":"internal"}]}`, `{"policyid":2,"srcintf":[{"name":"lan"}]}`)),
				m.SetResults(fortigate.PathInterfaces, raw(`{"name":"lan","type":"physical","member":[]}`, `{"name":"internal","type":"hard-switch","member":[]}`)))
		}, `"from_interface":"lan"`, "2"},
		"one switch for both versions of IP": {func(m *fortios.Server) error {
			m.Version = "v7.0.7"
			m.LeaveOut = map[string][]string{fortigate.PathPolicies: {"srcaddr6-negate", "dstaddr6-negate"}}
			return m.SetResults(fortigate.PathPolicies, raw(`{"policyid":1,"srcaddr":[{"name":"PC"}],"srcaddr6":[{"name":"PC6"}],"srcaddr-negate":"enable"}`, `{"policyid":2,"srcaddr6":[{"name":"PC6"}]}`))
		}, `"source_ip":"2001:db8::99"`, "1"},
		"a country and a dynamic object": {func(m *fortios.Server) error {
			return errors.Join(m.SetResults(fortigate.PathAddresses, raw(`{"name":"Swiss","type":"geography","country":"CH"}`, `{"name":"Tag","type":"dynamic"}`, `{"name":"PC","type":"ipmask","subnet":"10.0.0.5 255.255.255.255"}`)),
				m.SetResults(fortigate.PathPolicies, raw(`{"policyid":1,"srcaddr":[{"name":"Swiss"}]}`, `{"policyid":2,"srcaddr":[{"name":"Tag"}]}`, `{"policyid":3,"srcaddr":[{"name":"PC"}]}`)))
		}, `"source_ip":"10.0.0.99"`, "1?source_ip 2?source_ip"},
		"IPv6 sources left out": {func(m *fortios.Server) error {
			m.LeaveOut = map[string][]string{fortigate.PathPolicies: {"srcaddr6"}}
			return nil
		}, `"source_ip":"2001:db8::6"`, "1?source_ip 2?source_ip 3?source_ip 4?source_ip 5?source_ip 6?source_ip 7?source_ip 8?source_ip 9?source_ip"},
	} {
		conn, m := office(t)
		if err := x.change(m); err != nil {
			t.Fatal(err)
		}
		if f, err := rules(t, conn, "{"+x.args+"}"); err != nil || f.String() != x.want {
			t.Errorf("%s: %q, want %q: %v", name, f, x.want, err)
		}
	}
}

// The note says what the answer can't: an AI takes a missing rule for blocked traffic.
func TestRuleFilterNote(t *testing.T) {
	t.Parallel()
	const (
		first  = "The FortiGate takes the first enabled rule, from the top, that fits the traffic in everything. Not compared here: "
		rest   = "service, users, schedule, expires, other_limits."
		none   = "If no rule fits, none of these allows the traffic. But some traffic needs no rule here: between two interfaces of a zone that allows it, on many versions back out of the interface it came in on, multicast, and traffic to the FortiGate itself."
		inside = "For a server behind a virtual IP, ask for its internal address too"
		before = "The rules before this page count first."
		alone  = "No rule and no zone that the relay could read names the interface in "
		nobody = "The relay could not find out everything about the name in "
	)
	for args, x := range map[string]struct {
		hidden string
		has    []string
	}{
		`"source_ip":"10.0.0.5"`:                             {"", []string{first + "from_interface, to_interface, destination_ip, " + rest}},
		`"destination_ip":"192.0.2.10"`:                      {"", []string{first + "from_interface, to_interface, source_ip, " + rest, inside}},
		`"from_interface":"any","source_ip":"10.0.0.5"`:      {"", []string{first + "from_interface, to_interface, destination_ip, " + rest}},
		`"from_interface":"lan","to_interface":"wan"`:        {"", []string{first + "source_ip, destination_ip, " + rest}},
		`"source_ip":"10.0.0.5","offset":1`:                  {"", []string{first, before}},
		`"to_interface":"spare"`:                             {"", []string{first, alone + "to_interface."}},
		`"from_interface":"lan2"`:                            {"", []string{first}}, // only a zone names it
		`"to_interface":"other"`:                             {fortigate.PathZones, []string{first, nobody + "to_interface, "}},
		`"to_interface":"spare","source_ip":"10.0.0.5"`:      {fortigate.PathAddresses, []string{first + "from_interface, destination_ip, " + rest, alone + "to_interface."}},
		`"from_interface":"spare","to_interface":"Internal"`: {fortigate.PathSDWAN, []string{first, alone + "from_interface.", nobody + "to_interface, "}},
	} {
		conn, m := office(t)
		if err := m.SetResults(fortigate.PathInterfaces, raw(`{"name":"lan"}`, `{"name":"lan2"}`, `{"name":"dmz"}`, `{"name":"wan"}`, `{"name":"wan2"}`, `{"name":"spare","type":"physical"}`)); err != nil {
			t.Fatal(err)
		}
		m.Hidden = map[string]bool{x.hidden: true}
		f, err := rules(t, conn, "{"+args+"}")
		if err != nil {
			t.Errorf("%s: %v", args, err)
			continue
		}
		for _, part := range []string{first, none, inside, before, alone, nobody} {
			i := slices.IndexFunc(x.has, func(s string) bool { return strings.HasPrefix(s, part) })
			switch {
			case i < 0 && part != none && strings.Contains(f.Note, part):
				t.Errorf("%s: the note says %q: %s", args, part, f.Note)
			case i >= 0 && !strings.Contains(f.Note, x.has[i]), part == none && !strings.Contains(f.Note, none):
				t.Errorf("%s: the note doesn't say %q: %s", args, part, f.Note)
			}
		}
	}
}

// Many made-up rules, against a slow and simple calculation of its own. In doubt a rule stays.
func TestRuleFiltersAtRandom(t *testing.T) {
	t.Parallel()
	r := rand.New(rand.NewPCG(1, 2))
	for round := range 40 {
		conn, m := lab(t, time.Now())
		hold := map[string]func(ip int) (can, must bool){"all": func(int) (bool, bool) { return true, true }}
		var objects, groups, policies []json.RawMessage
		for i := range 12 {
			name, from := fmt.Sprintf("a%d", i), r.IntN(16)
			to := from + r.IntN(16-from)
			if r.IntN(6) == 0 {
				objects = append(objects, json.RawMessage(fmt.Sprintf(`{"name":%q,"type":"fqdn","fqdn":"x.example.com"}`, name)))
				hold[name] = func(int) (bool, bool) { return true, false }
				continue
			}
			objects = append(objects, json.RawMessage(fmt.Sprintf(`{"name":%q,"type":"iprange","start-ip":"10.0.0.%d","end-ip":"10.0.0.%d"}`, name, from, to)))
			hold[name] = func(ip int) (bool, bool) { return from <= ip && ip <= to, from <= ip && ip <= to }
		}
		pick := func(n int) (out []string) {
			all := slices.Sorted(maps.Keys(hold))
			for range 1 + r.IntN(n) {
				if name := all[r.IntN(len(all))]; name != "all" || r.IntN(4) == 0 {
					out = append(out, name)
				}
			}
			return out
		}
		any := func(names []string, ip int) (can, must bool) {
			for _, n := range names {
				c, s := hold[n](ip)
				can, must = can || c, must || s
			}
			return can, must
		}
		for i := range 8 {
			name, members, but := fmt.Sprintf("g%d", i), pick(3), []string(nil)
			members = slices.DeleteFunc(members, func(n string) bool { return n == "all" })
			exclude := ""
			if r.IntN(4) == 0 {
				but = slices.DeleteFunc(pick(2), func(n string) bool { return n == "all" })
				exclude = `,"exclude":"enable","exclude-member":` + refList(but)
			}
			groups = append(groups, json.RawMessage(fmt.Sprintf(`{"name":%q,"member":%s%s}`, name, refList(members), exclude)))
			hold[name] = func(ip int) (bool, bool) {
				can, must := any(members, ip)
				canBut, mustBut := any(but, ip)
				return can && !mustBut, must && !canBut
			}
		}
		type list struct {
			names  []string
			negate bool
		}
		var sides [][2]list
		for i := range 30 {
			var x [2]list
			for j := range x {
				x[j] = list{pick(4), r.IntN(4) == 0}
			}
			sides = append(sides, x)
			on := map[bool]string{true: "enable", false: "disable"}
			policies = append(policies, json.RawMessage(fmt.Sprintf(`{"policyid":%d,"status":"enable","action":"accept","srcaddr":%s,"dstaddr":%s,"srcaddr-negate":%q,"dstaddr-negate":%q}`,
				i+1, refList(x[0].names), refList(x[1].names), on[x[0].negate], on[x[1].negate])))
		}
		if err := errors.Join(m.SetResults(fortigate.PathAddresses, objects), m.SetResults(fortigate.PathAddrGroups, groups), m.SetResults(fortigate.PathPolicies, policies)); err != nil {
			t.Fatal(err)
		}
		for range 12 {
			ip := [2]int{r.IntN(16), r.IntN(16)}
			f, err := rules(t, conn, fmt.Sprintf(`{"source_ip":"10.0.0.%d","destination_ip":"10.0.0.%d"}`, ip[0], ip[1]))
			if err != nil {
				t.Fatal(err)
			}
			got := map[int]int{}
			for _, i := range f.Items {
				got[i.ID] = 1 + len(i.Unsure) // 1 is for sure
			}
			for i, x := range sides {
				can, must := true, true
				for j, l := range x {
					c, s := any(l.names, ip[j])
					switch {
					case len(l.names) == 0:
						c, s = false, false
					case l.negate:
						c, s = !s, !c
					}
					can, must = can && c, must && s
				}
				if n := got[i+1]; can && n == 0 || n == 1 && !must || must && n == 0 {
					t.Fatalf("round %d, rule %d for %v: can %t, must %t, answer %d: %s, %s, %s", round, i+1, ip, can, must, n, policies[i], objects, groups)
				}
			}
		}
	}
}

// Without a VDOM in the settings, the answer about the zones says which one the rules are from.
func TestRuleFiltersWithoutAVDOM(t *testing.T) {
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
	if err := errors.Join(
		m.SetResults(fortigate.PathInterfaces, raw(`{"name":"lan","vdom":"root"}`, `{"name":"guest","vdom":"guest"}`)),
		m.SetResults(fortigate.PathPolicies, raw(`{"policyid":1,"srcintf":[{"name":"lan"}]}`, `{"policyid":2,"srcintf":[{"name":"any"}]}`)),
	); err != nil {
		t.Fatal(err)
	}
	if _, err := rules(t, conn, `{"from_interface":"guest"}`); err == nil || !strings.Contains(err.Error(), "belongs to another VDOM of lab") {
		t.Errorf("an interface of another VDOM: %v", err)
	}
	m.Hidden = map[string]bool{fortigate.PathZones: true, fortigate.PathSDWAN: true} // now nobody knows
	if f, err := rules(t, conn, `{"from_interface":"guest"}`); err != nil || f.String() != "1?from_interface 2" {
		t.Errorf("nobody knows the VDOM: %q, %v", f, err)
	}
}

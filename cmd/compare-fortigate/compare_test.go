// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/besfort-ai/besfort/connectors/fortigate"
	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/config"
	"github.com/besfort-ai/besfort/internal/mcpserver"
	"github.com/besfort-ai/besfort/internal/secrets"
	"github.com/besfort-ai/besfort/mock/fortios"
)

type noLog struct{}

func (noLog) Append(e audit.Event) (audit.Event, error) { return e, nil }

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// The token is set once for all tests, because a test that sets a variable itself can't run beside others.
func TestMain(m *testing.M) {
	if err := os.Setenv("BESFORT_LAB_TOKEN", "lab-token"); err != nil {
		panic(err)
	}
	os.Exit(m.Run())
}

// lab is a simulated FortiGate and a relay in front of it.
func lab(t *testing.T) (*fortios.Server, *device, asker) {
	t.Helper()
	m := must(fortios.New("lab-token"))
	now := time.Now()
	m.Now = func() time.Time { return now }
	srv := httptest.NewTLSServer(m)
	t.Cleanup(srv.Close)
	sum := sha256.Sum256(srv.Certificate().Raw)
	f := config.FortiGate{Name: "fw1", URL: srv.URL, Credential: "env:BESFORT_LAB_TOKEN", PinSHA256: hex.EncodeToString(sum[:])}
	d := must(open(t.Context(), secrets.NewResolver(), f))
	// More than a thousand tests share this client, several at once. By itself, it keeps only two connections open, and a computer with Windows
	// refused some of the thousands of new ones.
	d.http.Transport.(*http.Transport).MaxIdleConnsPerHost = 100
	cl := must(fortigate.NewClient(fortigate.DeviceConfig{Name: f.Name, URL: f.URL, Token: "lab-token", PinSHA256: f.PinSHA256}))
	c := must(fortigate.New(cl))
	s := must(mcpserver.New(mcpserver.Options{Audit: noLog{}, CallsPerMinute: 1e6, Logger: slog.New(slog.DiscardHandler)}, c))
	here, there := mcp.NewInMemoryTransports()
	must(s.Connect(t.Context(), there, nil))
	cs := must(mcp.NewClient(&mcp.Implementation{Name: "test"}, nil).Connect(t.Context(), here, nil))
	t.Cleanup(func() { cs.Close() })
	return m, d, session(cs, "fw1", 0)
}

// changed asks like ask, but the answer of one tool comes out of how.
func changed(ask asker, tool string, how func(pages []string) ([]string, string)) asker {
	return func(ctx context.Context, x string) ([]string, string, error) {
		pages, failed, err := ask(ctx, x)
		if x == tool {
			pages, failed = how(pages)
		}
		return pages, failed, err
	}
}

func check(t *testing.T, d *device, ask asker, findings string) (int, string) {
	t.Helper()
	var out strings.Builder
	n, err := compare(t.Context(), &out, d, ask, findings)
	if err != nil {
		t.Fatal(err)
	}
	return len(n.different), out.String()
}

const labFindings = "FGT-001 high policy 9, FGT-002 medium policy 1, FGT-003 high policy 3, FGT-004 medium policy 2, FGT-004 medium policy 4, FGT-004 medium policy 9, FGT-005 low policy 2, FGT-005 low policy 5, FGT-006 high policy 6, " +
	"FGT-006 medium policy 5, FGT-007 low policy 4, FGT-008 low policy 7, FGT-009 info policy 8, FGT-010 medium interface port1"

func TestSame(t *testing.T) {
	t.Parallel()
	m, d, ask := lab(t)
	n, out := check(t, d, ask, labFindings)
	if n != 0 || !strings.Contains(out, " fields compared, 0 different, 1 removed on purpose, 0 of 10 tools refused") ||
		!strings.Contains(out, "not in the answer: uuid") {
		t.Errorf("%d\n%s", n, out)
	}
	// A finding about another policy, or with another severity, is not the right one.
	for _, other := range []string{"none", strings.Replace(labFindings, "policy 9", "policy 1", 1), strings.Replace(labFindings, "medium", "low", 1)} {
		if n, out := check(t, d, ask, other); n != 1 {
			t.Errorf("expected %s: %d\n%s", other, n, out)
		}
	}

	var many []object
	for i := range 250 {
		many = append(many, object{"name": fmt.Sprintf("host-%d", i), "type": "ipmask", "subnet": "192.0.2.1 255.255.255.255"})
	}
	many[7]["comment"] = "psk ENC c2VjcmV0c2VjcmV0c2VjcmV0"
	if err := m.SetResults("/api/v2/cmdb/firewall/address", many); err != nil {
		t.Fatal(err)
	}
	if n, out := check(t, d, ask, ""); n != 0 || !strings.Contains(out, "removed on purpose: list_address_objects, entry 8, comment") {
		t.Errorf("three pages and a secret: %d\n%s", n, out)
	}
	if err := m.SetResults(fortigate.PathPolicies, json.RawMessage(`[{"policyid":1,"utm-status":"enable","profile-type":"group","profile-group":"office","ssl-ssh-profile":"no-inspection","av-profile":"old"}]`)); err != nil {
		t.Fatal(err)
	}
	if n, out := check(t, d, ask, ""); n != 0 {
		t.Errorf("a profile group: %d\n%s", n, out)
	}
	// Everything that limits a policy, set at once and then not at all.
	limited := json.RawMessage(`{"policyid":1,"action":"accept","srcaddr":[{"name":"all"}],"dstaddr":[{"name":"all"}],"service":[{"name":"ALL"}],"fsso-groups":[{"name":"CN=IT"}],
		"internet-service":"enable","internet-service-custom":[{"name":"own"}],"internet-service-src":"enable","internet-service-src-fortiguard":[{"name":"Tor"}],
		"internet-service6":"enable","internet-service6-src":"enable","internet-service6-src-group":[{"name":"six"}],"internet-service6-negate":"enable",
		"match-vip-only":"enable","reputation-minimum":3,"reputation-minimum6":"4","sgt-check":"enable","sgt":[{"id":5},{"id":6}],"tos":"0x10","tos-negate":"enable","fabric-policy":{"from":"a","to":"b","more":"enable"},"ztna-destination":[{"name":"wiki"}],"ztna-ems-tag-negate":"enable","ztna-tags-match-logic":"or","src-vendor-mac":[{"id":7},{"id":8}],"tos-mask":"0xf0","vlan-filter":"1-5",
		"ztna-device-ownership":"enable","ztna-ems-tag":[{"name":"a"},{"name":"b"}],"ztna-ems-tag-secondary":[{"name":"c"}],"ztna-ems-tag6":[{"name":"d"}],"ztna-geo-tag":[{"name":"e"}],
		"policy-expiry":"enable","policy-expiry-date":"2027-01-31 00:00:00"}`)
	for _, policies := range []any{
		[]any{limited, object{"policyid": 2, "action": "deny", "match-vip": "disable"}},
		[]any{object{"policyid": 1, "tos-mask": "0x00", "reputation-minimum": 0, "match-vip": "disable", "action": "accept", "ztna-ems-tag": []any{}, "vlan-filter": ""}},
		[]any{object{"policyid": 1, "action": "accept", "srcaddr": []object{{"name": "all"}}, "dstaddr": []object{{"name": "all"}}, "service": []object{{"name": "ALL"}}, "ztna-geo-tag": []object{{"name": "CH"}}}},
		[]any{object{"policyid": 1, "policy-expiry": "enable", "policy-expiry-date-utc": "1801353600"}, object{"policyid": 2, "policy-expiry": "enable", "policy-expiry-date-utc": "0"}},
	} {
		must("", m.SetResults(fortigate.PathPolicies, policies))
		if n, out := check(t, d, ask, ""); n != 0 {
			t.Errorf("limits: %d\n%s", n, out)
		}
	}
}

// A service can be only for certain destinations or applications.
func TestLimitsOfAService(t *testing.T) {
	t.Parallel()
	m, d, ask := lab(t)
	for _, limit := range []string{`"iprange":"192.0.2.1-192.0.2.9","fqdn":"srv.example.com"`, `"iprange":"0.0.0.0","fqdn":""`, `"iprange":null,"app-service-type":null`, `"app-service-type":"app-id","application":[{"id":15832}]`, `"app-service-type":""`} {
		if err := m.SetResults(fortigate.PathServices, json.RawMessage(`[{"name":"Own","protocol":"TCP/UDP/SCTP","tcp-portrange":"3389",`+limit+`}]`)); err != nil {
			t.Fatal(err)
		}
		if n, out := check(t, d, ask, ""); n != 0 {
			t.Errorf("%s: %d\n%s", limit, n, out)
		}
	}
}

// Admin access over IPv6 and on second addresses, with all that a FortiGate may leave out.
func TestAccessOnEveryAddress(t *testing.T) {
	t.Parallel()
	m, d, ask := lab(t)
	for _, port := range []string{
		`"allowaccess":"https","ipv6":{"ip6-allowaccess":"ping ssh"},"secondary-IP":"enable","secondaryip":[{"id":1,"ip":"192.0.2.2 255.255.255.0","allowaccess":"ssh"},{"id":2,"ip":"0.0.0.0 0.0.0.0","allowaccess":""}]`,
		`"secondary-IP":"disable","secondaryip":[{"id":1,"ip":"192.0.2.2 255.255.255.0","allowaccess":"ssh"}]`,
		`"ipv6":null,"secondary-IP":"enable","secondaryip":null`,
		`"ipv6":{},"secondary-IP":null,"secondaryip":[{"ip":"192.0.2.2 255.255.255.0"},{"allowaccess":"http"}]`,
	} {
		if err := m.SetResults(fortigate.PathInterfaces, json.RawMessage(`[{"name":"port1","role":"wan",`+port+`}]`)); err != nil {
			t.Fatal(err)
		}
		if n, out := check(t, d, ask, ""); n != 0 {
			t.Errorf("%s: %d\n%s", port, n, out)
		}
	}
}

// Every kind of forward: as it is, without each of its fields, and with an entry without a value in each of its lists.
func TestEveryForward(t *testing.T) {
	t.Parallel()
	usual := object{"type": "static-nat", "server-type": "", "src-filter": []object{{"range": "198.51.100.0/24"}}, "service": []object{{"name": "HTTPS"}}, "extip": "203.0.113.10", "extaddr": []object{},
		"nat44": "enable", "nat46": "disable", "nat66": "enable", "nat64": "disable", "mappedip": []object{{"range": "10.0.0.1"}}, "mapped-addr": "web", "extintf": "any", "status": "enable",
		"portforward": "enable", "protocol": "tcp", "extport": "443", "mappedport": "8443", "srcintf-filter": []object{{"interface-name": "port1"}}, "ipv6-mappedip": "::", "ipv6-mappedport": "0",
		"embedded-ipv4-address": "disable", "ipv4-mappedip": "0.0.0.0", "ipv4-mappedport": "0",
		"realservers": []object{{"type": "ip", "ip": "10.0.0.5", "address": "", "port": 0, "status": "active"}, {"type": "address", "ip": "0.0.0.0", "address": "web", "port": 80, "status": "standby"}}}
	var all []object
	add := func(changes ...object) {
		one := maps.Clone(usual)
		for _, c := range changes {
			maps.Copy(one, c)
		}
		one["name"] = fmt.Sprintf("forward %d", len(all))
		all = append(all, one)
	}
	for _, kind := range []object{
		{}, {"portforward": "disable"}, {"protocol": "icmp"}, {"type": "fqdn"}, {"extaddr": []object{{"name": "shop"}}}, {"extaddr": []object{{"name": "shop"}}, "extip": "0.0.0.0"},
		{"type": "access-proxy", "server-type": "https"}, {"type": "server-load-balance", "server-type": "http", "portforward": "disable"}, {"type": "server-load-balance", "server-type": "ip"},
		{"nat46": "enable", "ipv6-mappedip": "2001:db8::1", "ipv6-mappedport": "9443", "nat64": "enable", "ipv4-mappedip": "10.0.0.2", "ipv4-mappedport": "9443"},
		{"nat44": "disable", "nat46": "enable", "nat66": "disable", "nat64": "enable"}, {"nat64": "enable", "embedded-ipv4-address": "enable"},
	} {
		add(kind)
		for field, value := range usual {
			add(kind, object{field: nil})
			if _, list := value.([]object); list {
				add(kind, object{field: []object{{}}})
			}
		}
		for _, server := range usual["realservers"].([]object) {
			for field := range server {
				one := maps.Clone(server)
				delete(one, field)
				add(kind, object{"realservers": []object{server, one}})
			}
		}
	}
	groups := []object{{"name": "g", "interface": "any", "member": []object{{"name": "x"}}}, {"interface": "any", "member": []object{{}}}, {"name": "no interface", "member": nil}}
	m, d, ask := lab(t)
	for _, x := range []struct {
		path string
		list []object
	}{{fortigate.PathVIPs, all}, {fortigate.PathVIPs6, all}, {fortigate.PathVIPGroups, groups}, {fortigate.PathVIPGroups6, groups}} {
		if err := m.SetResults(x.path, x.list); err != nil {
			t.Fatal(err)
		}
		if n, out := check(t, d, ask, ""); n != 0 {
			t.Errorf("%s: %d\n%s", x.path, n, out)
		}
	}
}

// Each value in an answer that is wrong or missing is noticed, and so is another order.
func TestDifferences(t *testing.T) {
	t.Parallel()
	_, d, ask := lab(t)
	tools := []string{listDevices, "get_device_status", review}
	for _, l := range lists {
		tools = append(tools, l.tool)
	}
	right := map[string][]string{}
	for _, tool := range tools {
		pages, failed, err := ask(t.Context(), tool)
		if err != nil || failed != "" {
			t.Fatal(tool, failed, err)
		}
		right[tool] = pages
	}
	tried, all := 0, func(_ context.Context, tool string) ([]string, string, error) { return right[tool], "", nil }
	for _, tool := range tools {
		fresh := func() any { return plain(json.RawMessage(right[tool][0])) }
		try := func(what string, answer any) {
			tried++
			t.Run(tool+what, func(t *testing.T) {
				t.Parallel()
				spoiled := changed(all, tool, func([]string) ([]string, string) { return []string{quote(answer)}, "" })
				if n, _ := check(t, d, spoiled, ""); n == 0 {
					t.Error("not noticed")
				}
			})
		}
		for i := range places(fresh()) {
			for _, how := range []string{"changed", "gone"} {
				answer := fresh()
				p := places(answer)[i]
				if tool == review && text.MatchString(p.name) || strings.HasPrefix(p.name, ".checks") && !strings.HasSuffix(p.name, ".id") {
					continue // written by the relay, not by the FortiGate
				}
				p.change(how)
				try(p.name+" "+how, answer)
			}
		}
	}
	for tool, list := range map[string]string{"list_service_objects": "items", review: "findings"} {
		turned := changed(all, tool, func(pages []string) ([]string, string) {
			o := plain(json.RawMessage(pages[0])).(object)
			slices.Reverse(o[list].([]any))
			return []string{quote(o)}, ""
		})
		if n, _ := check(t, d, turned, ""); n == 0 {
			t.Errorf("%s: another order is not noticed", tool)
		}
	}
	if tried < 500 {
		t.Errorf("only %d tries", tried)
	}
}

// text are the parts of a review that are not compared.
var text = regexp.MustCompile(`^\.(generated_at|summary|notes.*|not_checked.*\.(title|reason)|findings.*\.(title|detail|recommendation))$`)

type place struct {
	name   string
	change func(how string)
}

// places are all values inside v that are no objects or lists, and the entries of lists.
func places(v any) (all []place) {
	var walk func(v any, name string, set func(any), remove func())
	walk = func(v any, name string, set func(any), remove func()) {
		var other any
		switch x := v.(type) {
		case object:
			for _, k := range slices.Sorted(maps.Keys(x)) {
				walk(x[k], name+"."+k, func(v any) { x[k] = v }, func() { delete(x, k) })
			}
			return
		case []any:
			for i := range x {
				walk(x[i], fmt.Sprintf("%s[%d]", name, i), func(v any) { x[i] = v }, func() { set(slices.Delete(x, i, i+1)) })
			}
			return
		case string:
			other = x + "x"
		case bool:
			other = !x
		case json.Number:
			n, _ := x.Int64()
			other = n + 1
		}
		all = append(all, place{name, func(how string) {
			if how == "gone" {
				remove()
			} else {
				set(other)
			}
		}})
	}
	walk(v, "", func(any) {}, func() {})
	return all
}

// The key may not read the policies: the tools have to say so.
func TestRefused(t *testing.T) {
	m, d, ask := lab(t)
	pages, _, err := ask(t.Context(), "list_firewall_rules")
	if err != nil {
		t.Fatal(err)
	}
	m.Hidden["/api/v2/cmdb/firewall/policy"] = true
	if n, out := check(t, d, ask, ""); n != 0 || !strings.Contains(out, "list_firewall_rules: refused by the FortiGate with HTTP 403") {
		t.Errorf("%d\n%s", n, out)
	}
	answers := changed(ask, "list_firewall_rules", func([]string) ([]string, string) { return pages, "" })
	if n, out := check(t, d, answers, ""); n != 1 {
		t.Errorf("an answer in spite of it: %d\n%s", n, out)
	}
	if n, out := check(t, d, ask, "FGT-001 high policy 9"); n != 1 {
		t.Errorf("findings that were not checked: %d\n%s", n, out)
	}
	d.token = "wrong"
	if n, err := compare(t.Context(), io.Discard, d, ask, ""); err == nil || !strings.Contains(err.Error(), "refused the key") {
		t.Errorf("nothing was compared, but the answer is %v, %v", n, err)
	}
}

// The key may not read one address, or the FortiGate leaves a part of it out. The rest is compared as
// always, and the end names what was not.
func TestOnePartUnread(t *testing.T) {
	t.Parallel()
	const sdwan = "/api/v2/cmdb/system/sdwan"
	for _, x := range []struct{ path, answer, unread string }{
		{fortigate.PathSystemStatus, "", "monitor/system/status"},
		{fortigate.PathInterfaces, "", "cmdb/system/interface"},
		{sdwan, "", "cmdb/system/sdwan"},
		{sdwan, `{}`, "cmdb/system/sdwan"},
		{sdwan, `{"zone":null,"members":[]}`, "cmdb/system/sdwan"},
		{sdwan, `{"zone":[{"name":"virtual-wan-link"}]}`, "cmdb/system/sdwan"},
		{sdwan, `{"zone":[],"members":[]}`, "cmdb/system/sdwan"},
		{sdwan, `{"zone":[{"name":"virtual-wan-link"}],"members":[]}`, ""},
	} {
		m, d, ask := lab(t)
		if x.answer == "" {
			m.Hidden[x.path] = true
		} else if err := m.SetResults(x.path, json.RawMessage(x.answer)); err != nil {
			t.Fatal(err)
		}
		var out strings.Builder
		n, err := again(&out, false, func(w io.Writer) (seen, error) { return compare(t.Context(), w, d, ask, "") })
		if n != 0 || (err == nil) != (x.unread == "") || x.unread != "" && !strings.Contains(out.String(), "left out these values: "+x.unread+"\n") {
			t.Errorf("%s %s: %d, %v\n%s", x.path, x.answer, n, err, out.String())
		}
	}

	// Refused only while the FortiGate is read for the second time: nobody can tell what the relay got.
	m, d, ask := lab(t)
	later := func(ctx context.Context, tool string) ([]string, string, error) {
		pages, failed, err := ask(ctx, tool)
		m.Hidden["/api/v2/cmdb/system/zone"] = tool == "list_vpn_tunnels" // the last one that is asked
		return pages, failed, err
	}
	if _, err := compare(t.Context(), io.Discard, d, later, ""); !errors.Is(err, errChanged) || !strings.HasPrefix(err.Error(), "cmdb/system/zone: ") {
		t.Errorf("refused in between: %v", err)
	}
}

// When something can't be read, the tool has to say why, and the review has to name each check it
// left out. Here a relay that does so is right, and one that leaves a part of it out is not.
func TestMissingRight(t *testing.T) {
	t.Parallel()
	_, _, ask := lab(t)
	interfaces, _, err := ask(t.Context(), "list_interfaces")
	if err != nil {
		t.Fatal(err)
	}
	var mark []object
	for i := range 9 {
		mark = append(mark, object{"policyid": i + 1, "hit_count": 1, "q_limited_permission": true})
	}
	for name, c := range map[string]struct {
		change func(m *fortios.Server)
		open   string
		unread string // the addresses that the end has to name
	}{
		"interfaces and SD-WAN, wrong values": {func(m *fortios.Server) { m.NoNetwork = true }, "FGT-002 FGT-003 FGT-005 FGT-010 FGT-011", "cmdb/system/interface, cmdb/system/sdwan"},
		"interfaces, 403":                     {func(m *fortios.Server) { m.Hidden[fortigate.PathInterfaces] = true }, "FGT-002 FGT-003 FGT-005 FGT-010 FGT-011", "cmdb/system/interface"},
		"zones, 403":                          {func(m *fortios.Server) { m.Hidden[fortigate.PathZones] = true }, "FGT-002 FGT-003 FGT-005 FGT-011", "cmdb/system/zone"},
		"SD-WAN, 403":                         {func(m *fortios.Server) { m.Hidden[fortigate.PathSDWAN] = true }, "FGT-002 FGT-003 FGT-005 FGT-011", "cmdb/system/sdwan"},
		"interfaces and services, 403": {func(m *fortios.Server) {
			_ = m.SetResults(fortigate.PathPolicies, []object{{"policyid": 1, "action": "accept", "status": "enable", "srcintf": []object{{"name": "lan"}}, "dstintf": []object{{"name": "wan1"}},
				"srcaddr": []object{{"name": "all"}}, "dstaddr": []object{{"name": "all"}}, "service": []object{{"name": "HTTPS"}}}})
			m.Hidden[fortigate.PathInterfaces], m.Hidden[fortigate.PathServices] = true, true
		}, "FGT-001 FGT-002 FGT-003 FGT-005 FGT-010 FGT-011", "cmdb/firewall.service/custom, cmdb/system/interface"},
		"SD-WAN, no zone": {func(m *fortios.Server) {
			_ = m.SetResults(fortigate.PathSDWAN, object{"zone": []any{}, "members": []any{}})
		}, "FGT-002 FGT-003 FGT-005 FGT-011", "cmdb/system/sdwan"},
		"addresses, 403":      {func(m *fortios.Server) { m.Hidden[fortigate.PathAddresses] = true }, "FGT-001 FGT-002 FGT-003 FGT-006 FGT-011", "cmdb/firewall/address"},
		"address groups, 403": {func(m *fortios.Server) { m.Hidden[fortigate.PathAddrGroups] = true }, "FGT-001 FGT-002 FGT-003 FGT-006 FGT-011", "cmdb/firewall/addrgrp"},
		"addresses, none":     {func(m *fortios.Server) { _ = m.SetResults(fortigate.PathAddresses, []object{}) }, "FGT-001 FGT-002 FGT-003 FGT-006 FGT-011", "cmdb/firewall/address"},
		"addresses, 403, only a destination": {func(m *fortios.Server) {
			_ = m.SetResults(fortigate.PathPolicies, []object{{"policyid": 1, "srcaddr": []object{{"name": "all"}}, "dstaddr": []object{{"name": "server"}}}})
			m.Hidden[fortigate.PathAddresses] = true
		}, "FGT-001 FGT-002 FGT-003 FGT-011", "cmdb/firewall/address"},
		"addresses, 403, two policies with the same names": {func(m *fortios.Server) {
			one := object{"policyid": 1, "srcaddr": []object{{"name": "LAN"}}, "dstaddr": []object{{"name": "all"}}}
			two := maps.Clone(one)
			two["policyid"] = 2
			_ = m.SetResults(fortigate.PathPolicies, []object{one, two})
			m.Hidden[fortigate.PathAddresses] = true
		}, "FGT-001 FGT-002 FGT-003 FGT-006 FGT-011", "cmdb/firewall/address"},
		"IPv6 addresses, none": {func(m *fortios.Server) {
			over6(t, m, "srv6")
			_ = m.SetResults(fortigate.PathAddresses6, []object{})
		}, "FGT-001 FGT-002 FGT-003 FGT-006 FGT-011", "cmdb/firewall/address6"},
		"IPv6 addresses, 403":      {func(m *fortios.Server) { over6(t, m, "srv6"); m.Hidden[fortigate.PathAddresses6] = true }, "FGT-001 FGT-002 FGT-003 FGT-006 FGT-011", "cmdb/firewall/address6"},
		"IPv6 address groups, 403": {func(m *fortios.Server) { over6(t, m, "srv6"); m.Hidden[fortigate.PathAddrGroups6] = true }, "FGT-001 FGT-002 FGT-003 FGT-006 FGT-011", "cmdb/firewall/addrgrp6"},
		"no policies":              {func(m *fortios.Server) { _ = m.SetResults(fortigate.PathPolicies, []object{}) }, "FGT-001 FGT-002 FGT-003 FGT-004 FGT-005 FGT-006 FGT-007 FGT-008 FGT-009 FGT-011", ""},
		"password policy, 403":     {func(m *fortios.Server) { m.Hidden[fortigate.PathAdminRules] = true }, "FGT-012", "cmdb/system/password-policy"},
		"counters, 403":            {func(m *fortios.Server) { m.Hidden[fortigate.PathPolicyHits] = true }, "FGT-007 FGT-008", "monitor/firewall/policy"},
		"counters, wrong values":   {func(m *fortios.Server) { _ = m.SetResults(fortigate.PathPolicyHits, mark) }, "FGT-007 FGT-008", "monitor/firewall/policy"},
	} {
		m, d, ask := lab(t)
		c.change(m)
		n, out := check(t, d, ask, "")
		if n != 0 || strings.Count(out, "not checked: ") != len(strings.Fields(c.open)) {
			t.Errorf("%s: %d\n%s", name, n, out)
		}
		_, err := again(io.Discard, false, func(w io.Writer) (seen, error) { return compare(t.Context(), w, d, ask, "") })
		if want := map[bool]string{true: "<nil>", false: "not everything was compared: " + c.unread + ";"}[c.unread == ""]; !strings.Contains(fmt.Sprint(err), want) {
			t.Errorf("%s: the end is %v, want %q", name, err, want)
		}
		// The review doesn't say it, or says too little.
		for _, gaps := range []any{nil, []any{object{"id": "FGT-002"}}} {
			silent := changed(ask, review, func(pages []string) ([]string, string) {
				o := plain(json.RawMessage(pages[0])).(object)
				o["not_checked"] = gaps
				return []string{quote(o)}, ""
			})
			if n, out := check(t, d, silent, ""); n != 1 {
				t.Errorf("%s, but the review names %v: %d\n%s", name, gaps, n, out)
			}
		}
		// The tool passes the values on, or gives another reason.
		if strings.HasPrefix(name, "interfaces") {
			for _, failed := range []string{"", "HTTP 500"} {
				other := changed(ask, "list_interfaces", func([]string) ([]string, string) { return interfaces, failed })
				if n, out := check(t, d, other, ""); n != 1 {
					t.Errorf("%s, but the tool says %q: %d\n%s", name, failed, n, out)
				}
			}
		}
	}
	// Many a FortiGate has no address groups.
	m, d, ask := lab(t)
	if err := errors.Join(m.SetResults(fortigate.PathAddrGroups, []object{}), m.SetResults(fortigate.PathAddrGroups6, []object{})); err != nil {
		t.Fatal(err)
	}
	if n, out := check(t, d, ask, ""); n != 0 || strings.Contains(out, "FGT-001, The address") {
		t.Errorf("no groups: %d\n%s", n, out)
	}
	// No policy names an IPv6 object of its own, so the review doesn't need them.
	for _, source := range []string{"", "all", "none"} {
		m, d, ask := lab(t)
		over6(t, m, source)
		m.Hidden[fortigate.PathAddresses6] = true
		if n, out := check(t, d, ask, ""); n != 0 || strings.Contains(out, "not checked: ") {
			t.Errorf("IPv6 sources %q: %d\n%s", source, n, out)
		}
	}
	// Everything could be read, but the review says that it left something out.
	extra := changed(ask, review, func(pages []string) ([]string, string) {
		return []string{strings.Replace(pages[0], `"not_checked":[]`, `"not_checked":[{"id":"FGT-004"}]`, 1)}, ""
	})
	if n, out := check(t, d, extra, ""); n != 1 {
		t.Errorf("a check too many: %d\n%s", n, out)
	}
}

// over6 gives the first policy this source in IPv6.
func over6(t *testing.T, m *fortios.Server, source string) {
	t.Helper()
	fixture := must(os.ReadFile("../../mock/fortios/fixtures/7.4/firewall_policy.json"))
	var policies []object
	if err := json.Unmarshal(fixture, &policies); err != nil {
		t.Fatal(err)
	}
	if source != "" {
		policies[0]["srcaddr6"], policies[0]["dstaddr6"] = []object{{"name": source}}, []object{{"name": "all"}}
	}
	if err := m.SetResults(fortigate.PathPolicies, policies); err != nil {
		t.Fatal(err)
	}
}

// Counters go on while the comparison runs.
func TestMoving(t *testing.T) {
	r := &report{out: io.Discard}
	for _, x := range []struct {
		field              string
		got, before, after any
		different          int
		unclear            int
	}{
		{"hit_count", 4, 5, 7, 1, 0}, {"hit_count", 5, 5, 7, 0, 0}, {"hit_count", 6, 5, 7, 0, 0}, {"hit_count", 7, 5, 7, 0, 0}, {"hit_count", 8, 5, 7, 1, 0},
		{"hit_count", nil, 5, 7, 1, 0}, {"hit_count", 0, nil, nil, 1, 0}, {"hit_count", nil, nil, 1, 0, 0}, {"hit_count", 1, nil, 1, 0, 0}, {"hit_count", 2, nil, 1, 1, 0},
		{"last_used", "1970-01-01T00:00:00Z", nil, nil, 1, 0},
		{"bytes_in", 900, 800, 10, 0, 1}, {"bytes_in", 5, 800, 10, 0, 1}, {"bytes_in", 500, 800, 10, 1, 0}, {"bytes_in", 800, 800, 10, 0, 0}, {"bytes_in", 10, 800, 10, 0, 0}, {"bytes_in", nil, 800, 10, 1, 0}, // it started again
		{"bytes_in", 900, 800, nil, 1, 0}, {"bytes_in", 5, nil, -1, 1, 0}, {"mtu", 900, 800, 10, 1, 0}, // it is gone, it was not there, and it is no counter
		{"active_sessions", 9, 5, 4, 0, 1}, {"active_sessions", nil, 5, 4, 1, 0}, {"active_sessions", 9, 5, 5, 1, 0},
		{"up_selectors", 1, 0, 2, 0, 1}, {"up_selectors", 1, 0, 0, 1, 0}, {"status", "enable", "disable", "deny", 1, 0},
		{"name", "b", "a", "b", 0, 0}, {"name", "c", "a", "b", 1, 0},
	} {
		r.seen, r.moved = seen{}, x.before != x.after
		r.object("", object{x.field: x.got}, object{x.field: x.before}, object{x.field: x.after})
		if len(r.different) != x.different || r.unclear != x.unclear {
			t.Errorf("%+v: %v, %d unclear", x, r.different, r.unclear)
		}
	}
}

// The number of sessions goes up and comes back while the relay is asked. A look that differs
// for such a reason is repeated, and only what stays different counts.
func TestLooksAgain(t *testing.T) {
	t.Parallel()
	m, d, ask := lab(t)
	sessions := func(n int) {
		_ = m.SetResults(fortios.PathPolicyHits, []object{{"policyid": 1, "hit_count": 3, "active_sessions": n}})
	}
	sessions(5)
	for _, x := range []struct {
		restless int // looks in which the number moves
		wrong    bool
		looks, n int
	}{{0, false, 1, 0}, {1, false, 2, 0}, {1, true, 3, 1}} {
		looks, out := 0, strings.Builder{}
		n, err := again(&out, false, func(w io.Writer) (seen, error) {
			looks++
			return compare(t.Context(), w, d, func(ctx context.Context, tool string) ([]string, string, error) {
				if looks <= x.restless {
					sessions(6)
					defer sessions(5)
				}
				pages, failed, err := ask(ctx, tool)
				if tool == "list_firewall_rules" && x.wrong {
					pages[0] = strings.Replace(pages[0], `"accept"`, `"deny"`, 1)
				}
				return pages, failed, err
			}, "")
		})
		if err != nil || n != x.n || looks != x.looks || x.wrong && !strings.Contains(out.String(), "every time counts: list_firewall_rules, entry 1, action\n") {
			t.Errorf("%+v: %d after %d looks, %v\n%s", x, n, looks, err, out.String())
		}
	}
	places := func(all ...string) seen { return seen{different: all} }
	unclear := seen{unclear: 1}
	for name, x := range map[string]struct {
		looks []seen
		n     int
		err   string
	}{
		"none in every look, and no look without any": {[]seen{places("a", "b"), places("b", "c"), places("c")}, 0, errMoves.Error()},
		"none in the last look":                       {[]seen{places("a"), places("b"), {}}, 0, "<nil>"},
		"one in every look":                           {[]seen{places("a", "b"), places("b", "c"), places("b")}, 1, "<nil>"},
		"a value moves in every look":                 {[]seen{unclear, unclear, unclear}, 0, errMoves.Error()},
		"a value moves in two looks":                  {[]seen{unclear, unclear, {}}, 0, "<nil>"},
		"it differs, then it moves":                   {[]seen{places("a"), places("a"), unclear}, 0, errMoves.Error()},
		"one in every look, and a value moves":        {[]seen{places("a"), places("a"), {[]string{"a"}, 1, nil}}, 1, "<nil>"},
		"refused":                                     {[]seen{{unread: []string{"x", "y"}}}, 0, "not everything was compared: x, y;"},
		"refused, and one in every look":              {[]seen{{[]string{"a"}, 0, []string{"x"}}, {[]string{"a"}, 0, []string{"x"}}, {[]string{"a"}, 0, []string{"x"}}}, 1, "<nil>"},
		"refused, and a value moves in every look":    {[]seen{{unclear: 1, unread: []string{"x"}}, {unclear: 1, unread: []string{"x"}}, {unclear: 1, unread: []string{"x"}}}, 0, errMoves.Error()},
		"refused in the first look only":              {[]seen{{unclear: 1, unread: []string{"x"}}, {}}, 0, "<nil>"},
	} {
		var out strings.Builder
		refused := x.looks[len(x.looks)-1].unread
		n, err := again(&out, false, func(io.Writer) (seen, error) { p := x.looks[0]; x.looks = x.looks[1:]; return p, nil })
		if strings.Contains(out.String(), "Not compared") != (refused != nil) || !strings.Contains(out.String(), strings.Join(refused, ", ")) {
			t.Errorf("%s, refused %v: %s", name, refused, out.String())
		}
		if n != x.n || !strings.Contains(fmt.Sprint(err), x.err) || len(x.looks) != 0 {
			t.Errorf("%s: %d, %v, %d looks too few", name, n, err, len(x.looks))
		}
	}
	// Answers from a folder are there already, so there is only one look.
	once := 0
	if n, err := again(io.Discard, true, func(io.Writer) (seen, error) { once++; return unclear, nil }); n != 0 || once != 1 || !errors.Is(err, errMoves) {
		t.Errorf("a value that moved before the answers were there: %d after %d looks, %v", n, once, err)
	}

	// The number goes up while the relay is asked, and is another one before and after.
	for restless, want := range map[int]error{2: nil, 3: errMoves} {
		looks, now := 0, 10
		sessions(now)
		n, err := again(io.Discard, false, func(w io.Writer) (seen, error) {
			looks++
			return compare(t.Context(), w, d, func(ctx context.Context, tool string) ([]string, string, error) {
				if tool == "get_firewall_rule_hits" && looks <= restless {
					sessions(now + 1)
					defer func() { now += 2; sessions(now) }()
				}
				return ask(ctx, tool)
			}, "")
		})
		if n != 0 || !errors.Is(err, want) || looks != 3 {
			t.Errorf("moves in %d looks: %d after %d looks, %v", restless, n, looks, err)
		}
	}
	left := []error{errChanged, errChanged, nil} // a list that changed twice
	n, err := again(io.Discard, false, func(io.Writer) (seen, error) { err := left[0]; left = left[1:]; return seen{}, err })
	if n != 0 || err != nil || len(left) != 0 {
		t.Errorf("%d, %v, %d looks too few", n, err, len(left))
	}
}

// A wrong number of sessions counts on a quiet FortiGate. When another policy has traffic, or the
// answers came minutes later, nobody can tell.
func TestSessions(t *testing.T) {
	for _, x := range []struct {
		late, traffic bool
		different     int
	}{{false, false, 1}, {true, false, 0}, {false, true, 0}} {
		m, d, ask := lab(t)
		hits := func(n int) {
			_ = m.SetResults(fortios.PathPolicyHits, []object{{"policyid": 1, "hit_count": 3, "active_sessions": 5}, {"policyid": 2, "hit_count": n}})
		}
		hits(1)
		d.late = x.late
		wrong := changed(ask, "get_firewall_rule_hits", func(pages []string) ([]string, string) {
			if x.traffic {
				hits(2)
			}
			return []string{strings.Replace(pages[0], `"active_sessions":5`, `"active_sessions":6`, 1)}, ""
		})
		if n, out := check(t, d, wrong, ""); n != x.different {
			t.Errorf("%+v: %d\n%s", x, n, out)
		}
	}
}

// The relay has to remove a secret. If it doesn't, that is a difference.
func TestSecretStays(t *testing.T) {
	r := &report{out: io.Discard}
	secret := object{"comment": "psk ENC c2VjcmV0c2VjcmV0c2VjcmV0"}
	r.object("", secret, secret, secret)
	if len(r.different) != 1 {
		t.Errorf("%v", r.different)
	}
}

// Without a counter for a policy, the review says that not all were read. A policy that never
// applies because of an earlier one needs none.
func TestMissingCounter(t *testing.T) {
	m, d, ask := lab(t)
	if err := m.SetResults(fortios.PathPolicyHits, []object{{"policyid": 1, "hit_count": 3}, {"policyid": 2}}); err != nil {
		t.Fatal(err)
	}
	if n, out := check(t, d, ask, ""); n != 0 {
		t.Errorf("%d\n%s", n, out)
	}
	var used []object
	for i := range 9 {
		if i != 4 && i != 5 { // policies 5 and 6 are hidden
			used = append(used, object{"policyid": i + 1, "hit_count": 3})
		}
	}
	if err := m.SetResults(fortios.PathPolicyHits, used); err != nil {
		t.Fatal(err)
	}
	if n, out := check(t, d, ask, ""); n != 0 {
		t.Errorf("hidden policies without a counter: %d\n%s", n, out)
	}
}

// An empty answer is no right answer, and one device too many is a difference.
func TestEmptyAnswer(t *testing.T) {
	t.Parallel()
	m, d, ask := lab(t)
	if err := m.SetResults(fortigate.PathVPNIPsec, []object{}); err != nil {
		t.Fatal(err)
	}
	for _, tool := range []string{listDevices, "list_vpn_tunnels", review} {
		for _, pages := range [][]string{nil, {""}, {`{"truncated":true}`}} {
			empty := changed(ask, tool, func([]string) ([]string, string) { return pages, "" })
			if n, err := compare(t.Context(), io.Discard, d, empty, ""); err == nil {
				t.Errorf("%s with %q: %v", tool, pages, n)
			}
		}
	}
	more := changed(ask, listDevices, func(pages []string) ([]string, string) {
		return []string{strings.TrimSuffix(pages[0], "]") + `,{"name":"ghost","type":"FortiGate","kind":"firewall","url":"https://192.0.2.9"}]`}, ""
	})
	if n, out := check(t, d, more, ""); n != 1 {
		t.Errorf("a device too many: %d\n%s", n, out)
	}
	// The same device is in the config file, before the other one. The relay sorts by name.
	d.all = append([]config.FortiGate{{Name: "ghost", URL: "https://192.0.2.9"}}, d.all...)
	if n, out := check(t, d, more, ""); n != 0 {
		t.Errorf("two devices in another order in the config file: %d\n%s", n, out)
	}
}

// The key reaches neither a server with another certificate nor the target of a redirect.
func TestKeyStaysHere(t *testing.T) {
	var reached atomic.Int32
	other := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached.Add(1) }))
	defer other.Close()
	first := httptest.NewTLSServer(http.RedirectHandler(other.URL, http.StatusTemporaryRedirect))
	defer first.Close()
	// Both servers have the same certificate, so only the rule for redirects can stop the second try.
	sum := sha256.Sum256(first.Certificate().Raw)
	for _, x := range []struct{ url, pin string }{{other.URL, strings.Repeat("00", 32)}, {first.URL, hex.EncodeToString(sum[:])}} {
		d, err := open(t.Context(), secrets.NewResolver(), config.FortiGate{Name: "fw1", URL: x.url, Credential: "env:BESFORT_LAB_TOKEN", PinSHA256: x.pin})
		if err != nil {
			t.Fatal(err)
		}
		if r, err := d.read(t.Context(), "monitor/system/status"); err == nil && r.status == http.StatusOK || reached.Load() != 0 {
			t.Errorf("%s: %+v, %v, reached %d times", x.url, r, err, reached.Load())
		}
	}
}

// The relay's own key goes to no device, also when its name is in the config.
func TestRelaysKeyStaysHere(t *testing.T) {
	var reached atomic.Int32
	ts := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached.Add(1) }))
	defer ts.Close()
	dir := t.TempDir()
	t.Setenv("CREDENTIALS_DIRECTORY", dir)
	sum := sha256.Sum256(ts.Certificate().Raw)
	cfg := filepath.Join(dir, "config.json")
	for name, content := range map[string]string{
		"besfort-relay": "made-up-key",
		"config.json":   fmt.Sprintf(`{"fortigate":[{"name":"fw1","url":%q,"credential":"systemd:besfort-relay","pin_sha256":%q}]}`, ts.URL, hex.EncodeToString(sum[:])),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := run(t.Context(), cfg, "", "", dir, ""); err == nil || !strings.Contains(err.Error(), "under another name") || reached.Load() != 0 {
		t.Errorf("%v, reached %d times", err, reached.Load())
	}
}

// The key never goes out unencrypted.
func TestAddress(t *testing.T) {
	for _, u := range []string{"http://192.0.2.1", "https://192.0.2.1/path", "https://user@192.0.2.1"} {
		if _, err := open(t.Context(), secrets.NewResolver(), config.FortiGate{Name: "fw1", URL: u, Credential: "env:BESFORT_LAB_TOKEN"}); err == nil {
			t.Errorf("%s was accepted", u)
		}
	}
}

func TestFiles(t *testing.T) {
	t.Parallel()
	_, d, ask := lab(t)
	dir := t.TempDir()
	write := func(ctx context.Context, tool string) ([]string, string, error) {
		pages, failed, err := ask(ctx, tool)
		for i, p := range pages {
			if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("%s-%d.json", tool, i)), []byte(p), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return pages, failed, err
	}
	check(t, d, write, "")
	folder := files(dir, strings.NewReader("\n"))
	if n, out := check(t, d, folder, ""); n != 0 {
		t.Errorf("%d\n%s", n, out)
	}
	for _, odd := range []string{`null`, `"text"`, `[{"type":"text"}]`, `{"items":[null]}`} {
		for _, tool := range []string{"get_device_status", "list_interfaces", review, listDevices} {
			if n, _ := check(t, d, changed(folder, tool, func([]string) ([]string, string) { return []string{odd}, "" }), ""); n == 0 {
				t.Errorf("%s: %s is no difference", tool, odd)
			}
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "list_firewall_rules-0.json"), []byte("The device did not answer."), 0o600); err != nil {
		t.Fatal(err)
	}
	if n, out := check(t, d, folder, ""); n != 1 || !strings.Contains(out, "The device did not answer.") {
		t.Errorf("an error: %d\n%s", n, out)
	}
}

// One finding can be about several policies. It has to name the right ones.
func TestFindingAboutSeveralPolicies(t *testing.T) {
	t.Parallel()
	m, d, ask := lab(t)
	wide := func(id any, to string) object {
		p := object{"action": "accept", "status": "enable", "srcintf": []object{{"name": "lan"}}, "dstintf": []object{{"name": to}}, "srcaddr": []object{{"name": "office"}}, "dstaddr": []object{{"name": "all"}}, "service": []object{{"name": "ALL"}},
			"logtraffic": "all", "schedule": "always", "utm-status": "enable", "ips-sensor": "default", "ssl-ssh-profile": "deep-inspection"}
		if id != nil {
			p["policyid"] = id
		}
		return p
	}
	must("", errors.Join(m.SetResults(fortigate.PathPolicies, []object{wide(1, "wan1"), wide(2, "wan1"), wide(3, "wan2")}), m.SetResults(fortigate.PathPolicyHits, []object{}),
		m.SetResults(fortigate.PathInterfaces, []object{{"name": "lan", "role": "lan"}, {"name": "wan1", "role": "wan"}, {"name": "wan2", "role": "wan"}})))
	const expected = "FGT-002 medium policies 1+2, FGT-002 medium policies 3, FGT-006 medium policy 2"
	if n, out := check(t, d, ask, expected); n != 0 {
		t.Errorf("%d\n%s", n, out)
	}
	for old, wrong := range map[string]string{`"policies":[1,2]`: `"policies":[1,3]`, `"policies":[3]`: `"policies":[9]`, `"policies":[1,2],`: `"policies":[1,2,9],`, `"object":"policies to wan2"`: `"object":"policies to wan1"`} {
		other := changed(ask, "review_firewall", func(pages []string) ([]string, string) {
			if !strings.Contains(pages[0], old) {
				t.Errorf("no %s in %s", old, pages[0])
			}
			return []string{strings.Replace(pages[0], old, wrong, 1)}, ""
		})
		if n, out := check(t, d, other, ""); n == 0 {
			t.Errorf("%s: %s", wrong, out)
		}
	}
	must("", m.SetResults(fortigate.PathPolicies, []object{wide(nil, "wan1")}))
	if n, out := check(t, d, ask, ""); n != 0 {
		t.Errorf("without a number: %d\n%s", n, out)
	}
}

// The comparison knows what the relay has to say about a missing field, an empty one and an
// other version.
func TestOtherVersion(t *testing.T) {
	t.Parallel()
	m, d, ask := lab(t)
	m.Version = "v7.6.3"
	for _, leaveOut := range []map[string][]string{
		{fortigate.PathPolicies: {"status"}}, {fortigate.PathPolicies: {"action", "logtraffic", "srcaddr"}}, {fortigate.PathPolicyHits: {"last_used"}},
		{fortigate.PathInterfaces: {"role", "allowaccess"}}, {fortigate.PathVPNIPsec: {"proxyid"}}, {fortigate.PathAddresses: {"type"}, fortigate.PathAddrGroups: {"member"}},
		{fortigate.PathAddresses: {"subnet", "fqdn"}, fortigate.PathServices: {"protocol-number", "icmptype", "udp-portrange"}}, {fortigate.PathServices: {"protocol"}},
		{fortigate.PathPolicies: {"policyid", "nat", "service"}, fortigate.PathPolicyHits: {"bytes", "active_sessions"}}, {fortigate.PathPolicies: {"match-vip", "tos-mask", "policy-expiry", "ips-sensor"}},
		{fortigate.PathInterfaces: {"name", "vdom"}, fortigate.PathVPNIPsec: {"incoming_bytes", "outgoing_bytes"}},
	} {
		m.LeaveOut = leaveOut
		if n, out := check(t, d, ask, ""); n != 0 {
			t.Errorf("without %v: %d\n%s", leaveOut, n, out)
		}
	}
	m.LeaveOut = nil
	for _, version := range []string{"v7.6.8", "v8.0.3"} {
		m.Version = version
		m.LeaveOut = map[string][]string{fortigate.PathServices: {"udplite-portrange"}}
		if n, out := check(t, d, ask, labFindings); n != 0 {
			t.Errorf("%s without the ports of UDP-Lite: %d\n%s", version, n, out)
		}
		m.LeaveOut = nil
		if n, out := check(t, d, ask, labFindings); n != 0 {
			t.Errorf("%s: %d\n%s", version, n, out)
		}
	}
	members := []object{{"name": "a"}, {"name": "b"}}
	must("", m.SetResults(fortigate.PathAddrGroups, []object{{"name": "g", "member": members, "exclude": "enable", "exclude-member": members[1:]}, {"name": "h", "member": members, "exclude": "disable", "exclude-member": members[1:]},
		{"name": "i", "member": members, "exclude": "enable"}, {"name": "j", "member": members, "exclude": "enable", "exclude-member": []object{{}}}, {"name": "k", "member": members, "exclude": nil}, {"name": "l", "member": members, "exclude": "maybe"}}))
	if n, out := check(t, d, ask, ""); n != 0 {
		t.Errorf("groups that leave members out: %d\n%s", n, out)
	}
	must("", m.SetResults(fortigate.PathPolicies, []object{{"policyid": 1, "action": "", "logtraffic": ""}})) // sent, but empty: FortiOS means deny and utm
	if n, out := check(t, d, ask, ""); n != 0 {
		t.Errorf("empty fields: %d\n%s", n, out)
	}
	quiet := changed(ask, "get_device_status", func(pages []string) ([]string, string) {
		return []string{strings.Replace(pages[0], "A value can be missing", "No value can be missing", 1)}, ""
	})
	if n, out := check(t, d, quiet, ""); n != 1 {
		t.Errorf("a wrong note: %d\n%s", n, out)
	}
	quiet = changed(ask, "list_service_objects", func(pages []string) ([]string, string) {
		pages[0] = strings.Replace(pages[0], "A value can be missing", "No value can be missing", 1)
		return pages, ""
	})
	if n, out := check(t, d, quiet, ""); n != 1 {
		t.Errorf("a wrong note on a page: %d\n%s", n, out)
	}
}

// A policy field that nobody knows counts as a limit, and so does translation between IPv4 and
// IPv6. A relay that keeps quiet about one of them is wrong.
func TestUnknownPolicyField(t *testing.T) {
	t.Parallel()
	m, d, ask := lab(t)
	must("", m.SetResults(fortigate.PathPolicies, []object{{"policyid": 1, "action": "accept", "new-match": "x", "newer-match": []object{{"name": "y"}}, "newest": "enable",
		"nat46": "enable", "nat64": "enable", "off": "disable", "no": false, "none": object{}, "part": object{"x": "", "y": "disable"}, "zero": 0, "fabric-policy": object{"from": "", "to": ""}}}))
	if n, out := check(t, d, ask, ""); n != 0 {
		t.Errorf("unknown fields: %d\n%s", n, out)
	}
	for _, field := range []string{"new-match", "nat46", "nat64"} {
		quiet := changed(ask, "list_firewall_rules", func(pages []string) ([]string, string) {
			return []string{strings.Replace(pages[0], `"`+field+`",`, "", 1)}, ""
		})
		if n, out := check(t, d, quiet, ""); n != 1 {
			t.Errorf("%s, which the relay doesn't name: %d\n%s", field, n, out)
		}
	}
}

// The zones of an interface come from two lists. The comparison reads both by itself.
func TestZonesOfInterfaces(t *testing.T) {
	t.Parallel()
	m, d, ask := lab(t)
	set := func(half string) {
		t.Helper()
		if err := errors.Join(m.SetResults(fortigate.PathZones, []object{
			{"name": "Office", "interface": []object{{"interface-name": "port2"}, {"interface-name": "to_branch"}}},
			{"name": "Also", "interface": []object{{"interface-name": "port2"}, {"interface-name": half}}},
		}), m.SetResults(fortigate.PathSDWAN, object{"zone": []object{{"name": "Uplinks"}}, "members": []object{{"interface": "port1", "zone": "Uplinks"}}})); err != nil {
			t.Fatal(err)
		}
	}
	relay := func(old, other string) asker {
		return changed(ask, "list_interfaces", func(pages []string) ([]string, string) {
			page := strings.ReplaceAll(quote(plain(json.RawMessage(pages[0]))), old, other)
			if old != "" && page == quote(plain(json.RawMessage(pages[0]))) {
				t.Fatalf("no %s in %s", old, page)
			}
			return []string{page}, ""
		})
	}
	set("port3")
	if n, out := check(t, d, ask, ""); n != 0 {
		t.Errorf("both kinds of zones: %s", out)
	}
	for _, wrong := range [][2]string{{`["Uplinks"]`, `[]`}, {`["Also","Office"]`, `["Office"]`}, {`["Also","Office"]`, `["Office","Uplinks"]`}, {`"total"`, `"zones_note":"unknown","total"`}} {
		if n, _ := check(t, d, relay(wrong[0], wrong[1]), ""); n == 0 {
			t.Errorf("not noticed: %s in place of %s", wrong[1], wrong[0])
		}
	}
	set("")
	if n, out := check(t, d, ask, ""); n != 0 {
		t.Errorf("a name is missing: %s", out)
	}
	if n, _ := check(t, d, relay(`"zones_note"`, `"other"`), ""); n == 0 {
		t.Error("not noticed: no word about the missing name")
	}

	// A zone without its list, a list that the key may not read, and an interface of another VDOM.
	for name, change := range map[string]func() error{
		"no list": func() error { return m.SetResults(fortigate.PathZones, []object{{"name": "Office"}}) },
		"no right": func() error {
			return m.SetResults(fortigate.PathZones, []object{{"name": "Office", "interface": []object{{"interface-name": "port2"}}, "q_limited_permission": true}})
		},
		"another VDOM": func() error {
			return m.SetResults(fortigate.PathInterfaces, []object{{"name": "port1", "vdom": "root", "role": "wan"}, {"name": "port2", "vdom": "dmz", "role": "lan"}})
		},
	} {
		m, d, ask = lab(t)
		set("port3")
		if err := change(); err != nil {
			t.Fatal(err)
		}
		if n, out := check(t, d, ask, ""); n != 0 {
			t.Errorf("%s: %s", name, out)
		}
		if n, _ := check(t, d, relay(`"zones_note"`, `"other"`), ""); n == 0 {
			t.Errorf("not noticed: no word about it, %s", name)
		}
	}
}

// A FortiGate without rules for the passwords of its admins: the finding is expected when it is due, and only then.
func TestPasswordRules(t *testing.T) {
	t.Parallel()
	m, d, ask := lab(t)
	silent := changed(ask, "review_firewall", func(pages []string) ([]string, string) {
		out := slices.Clone(pages)
		for i, page := range out {
			var answer object
			if err := json.Unmarshal([]byte(page), &answer); err != nil {
				t.Fatal(err)
			}
			findings, _ := answer["findings"].([]any)
			answer["findings"] = slices.DeleteFunc(findings, func(f any) bool { return f.(object)["id"] == "FGT-012" })
			out[i] = string(must(json.Marshal(answer)))
		}
		return out, ""
	})
	must("", m.SetResults(fortigate.PathAdminRules, object{"status": "disable", "apply-to": "admin-password"}))
	off, _, err := ask(t.Context(), "review_firewall")
	if err != nil {
		t.Fatal(err)
	}
	always := changed(ask, "review_firewall", func([]string) ([]string, string) { return off, "" })
	for _, c := range []struct {
		status, whom   string
		finding, known bool
	}{
		{"enable", "admin-password ipsec-preshared-key", false, true},
		{"disable", "admin-password", true, true},
		{"enable", "ipsec-preshared-key", true, true},
		{"enable", "ipsec-preshared-key new", false, false},
		{"", "admin-password", false, false}, // left out
		{"enable", "", false, false},
		{"", "", false, false},
	} {
		sent := object{"status": c.status, "apply-to": c.whom}
		maps.DeleteFunc(sent, func(_ string, v any) bool { return v == "" })
		must("", m.SetResults(fortigate.PathAdminRules, sent))
		n, out := check(t, d, ask, "")
		if n != 0 || strings.Contains(out, "FGT-012 low password policy") != c.finding {
			t.Errorf("%+v: %d differences\n%s", c, n, out)
		}
		if _, out = check(t, d, silent, ""); strings.Contains(out, "0 findings about the password policy") != c.finding {
			t.Errorf("%+v, and the review doesn't say it:\n%s", c, out)
		}
		if _, out = check(t, d, always, ""); strings.Contains(out, "1 findings about the password policy") != (c.known && !c.finding) {
			t.Errorf("%+v, and the review says that rules are missing:\n%s", c, out)
		}
	}
}

// Without the role WAN anywhere, the default route shows the way to the internet.
func TestInternetInterfaceFromDefaultRoute(t *testing.T) {
	t.Parallel()
	m, d, ask := lab(t)
	var ports []object
	if err := json.Unmarshal(must(os.ReadFile("../../mock/fortios/fixtures/7.4/system_interface.json")), &ports); err != nil {
		t.Fatal(err)
	}
	ports[0]["role"] = "undefined"
	if err := errors.Join(m.SetResults(fortigate.PathInterfaces, ports), m.SetResults(fortigate.PathRoute, object{"success": true, "interface": "port1", "network": "0.0.0.0/0"})); err != nil {
		t.Fatal(err)
	}
	if n, out := check(t, d, ask, labFindings); n != 0 {
		t.Errorf("with a default route: %d\n%s", n, out)
	}
	if err := m.SetResults(fortigate.PathRoute, object{"success": false}); err != nil {
		t.Fatal(err)
	}
	if n, out := check(t, d, ask, ""); n != 0 || !strings.Contains(out, "not checked: FGT-010") {
		t.Errorf("without one: %d\n%s", n, out)
	}
}

// What doesn't count as the internet, although the default route may lead there.
func TestDefaultWay(t *testing.T) {
	t.Parallel()
	good := func(entries ...object) *reading {
		return &reading{status: http.StatusOK, whole: object{"vdom": "root"}, entries: entries}
	}
	const zone = "virtual-wan-link"
	for name, c := range map[string]struct {
		port   object // fields of port1
		change func(all map[string]*reading)
		ask    bool // whether the FortiGate has to be asked for its route
		want   string
	}{
		"an ordinary interface": {ask: true, want: "port1"},
		"the role left out":     {port: object{"role": nil}, ask: true, want: "port1"},
		"role WAN":              {port: object{"role": "wan"}},
		"a tunnel":              {port: object{"type": "tunnel"}, ask: true},
		"a loopback":            {port: object{"type": "loopback"}, ask: true},
		"between two VDOMs":     {port: object{"type": "vdom-link"}, ask: true},
		"down":                  {port: object{"status": "down"}, ask: true},
		"the type left out":     {port: object{"type": nil}, ask: true},
		"the status left out":   {port: object{"status": nil}, ask: true},
		"in another VDOM":       {port: object{"vdom": "other"}, ask: true},
		"about another VDOM":    {change: func(all map[string]*reading) { all[routeLookup].whole = object{"vdom": "other"} }, ask: true},
		"the route refused":     {change: func(all map[string]*reading) { all[routeLookup].status = http.StatusForbidden }, ask: true},
		"a member of SD-WAN": {change: func(all map[string]*reading) {
			all["cmdb/system/sdwan"] = good(object{"zone": []any{object{"name": zone}}, "members": []any{object{"interface": "port9", "zone": zone}}})
		}},
		"SD-WAN refused": {change: func(all map[string]*reading) { all["cmdb/system/sdwan"] = &reading{status: http.StatusForbidden} }},
		"SD-WAN without any zone": {change: func(all map[string]*reading) {
			all["cmdb/system/sdwan"] = good(object{"zone": []any{}, "members": []any{}})
		}},
	} {
		port := object{"name": "port1", "type": "physical", "role": "undefined", "status": "up", "vdom": "root"}
		maps.Copy(port, c.port)
		all := map[string]*reading{
			"cmdb/firewall/policy":  good(),
			"cmdb/system/interface": good(port),
			"cmdb/system/sdwan":     good(object{"zone": []any{object{"name": zone}}, "members": []any{}}),
			routeLookup:             good(object{"success": true, "interface": "port1", "network": "0.0.0.0/0"}),
		}
		if c.change != nil {
			c.change(all)
		}
		ask := noRoleWAN(all)
		if !ask {
			delete(all, routeLookup)
		}
		if got := defaultWay(all); ask != c.ask || got != c.want {
			t.Errorf("%s: asks %v, %q counts as the internet, want %v, %q", name, ask, got, c.ask, c.want)
		}
	}
}

// The relay and the comparison agree when SD-WAN can't be read, and when a role is left out.
func TestDefaultRouteInTheReview(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		hidden string
		role   any
		want   string
	}{
		"SD-WAN refused":    {fortigate.PathSDWAN, "undefined", "not checked: FGT-010"},
		"the role left out": {"", nil, "FGT-010"},
	} {
		m, d, ask := lab(t)
		var ports []object
		if err := json.Unmarshal(must(os.ReadFile("../../mock/fortios/fixtures/7.4/system_interface.json")), &ports); err != nil {
			t.Fatal(err)
		}
		ports[0]["role"] = c.role
		m.Hidden[c.hidden] = true
		if err := errors.Join(m.SetResults(fortigate.PathInterfaces, ports), m.SetResults(fortigate.PathRoute, object{"success": true, "interface": "port1", "network": "0.0.0.0/0"})); err != nil {
			t.Fatal(err)
		}
		var out strings.Builder
		n, err := compare(t.Context(), &out, d, ask, "")
		if err != nil || len(n.different) != 0 || !strings.Contains(out.String(), c.want) {
			t.Errorf("%s: %d, %v\n%s", name, len(n.different), err, out.String())
		}
	}
}

// The FortiGate is asked for its route in only one of the two readings when an interface gets or loses the role WAN in
// between, or SD-WAN gets its first member. Nobody can tell then which settings the relay saw.
func TestInternetChangesInBetween(t *testing.T) {
	t.Parallel()
	ports := func(role string) (path string, results any) {
		var all []object
		if err := json.Unmarshal(must(os.ReadFile("../../mock/fortios/fixtures/7.4/system_interface.json")), &all); err != nil {
			t.Fatal(err)
		}
		all[0]["role"] = role
		return fortigate.PathInterfaces, all
	}
	for name, c := range map[string]struct {
		role   string // of port1 at first
		change func() (path string, results any)
	}{
		"an interface gets the role WAN":  {"undefined", func() (string, any) { return ports("wan") }},
		"an interface loses the role WAN": {"wan", func() (string, any) { return ports("undefined") }},
		"SD-WAN gets a member": {"undefined", func() (string, any) {
			return fortigate.PathSDWAN, object{"zone": []object{{"name": "virtual-wan-link"}}, "members": []object{{"interface": "port1", "zone": "virtual-wan-link"}}}
		}},
	} {
		m, d, ask := lab(t)
		path, results := ports(c.role)
		if err := errors.Join(m.SetResults(path, results), m.SetResults(fortigate.PathSDWAN, object{"zone": []object{{"name": "virtual-wan-link"}}, "members": []any{}}),
			m.SetResults(fortigate.PathRoute, object{"success": true, "interface": "port1", "network": "0.0.0.0/0"})); err != nil {
			t.Fatal(err)
		}
		looks := 0
		later := func(ctx context.Context, tool string) ([]string, string, error) {
			pages, failed, err := ask(ctx, tool)
			if tool == "list_vpn_tunnels" && looks == 1 { // the last one that is asked
				path, results := c.change()
				err = errors.Join(err, m.SetResults(path, results))
			}
			return pages, failed, err
		}
		var first error
		n, err := again(io.Discard, false, func(w io.Writer) (seen, error) {
			looks++
			s, err := compare(t.Context(), w, d, later, "")
			if looks == 1 {
				first = err
			}
			return s, err
		})
		if !errors.Is(first, errChanged) || !strings.HasPrefix(first.Error(), routeLookup+": ") {
			t.Errorf("%s: the first look says %v", name, first)
		}
		if n != 0 || err != nil || looks != 2 {
			t.Errorf("%s: %d different after %d looks, %v", name, n, looks, err)
		}
	}
}

// refuseRoute answers the question for a route with HTTP 401, and everything else as always.
type refuseRoute struct{ http.RoundTripper }

func (r refuseRoute) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := r.RoundTripper.RoundTrip(req)
	if err == nil && req.URL.Path == fortigate.PathRoute {
		resp.StatusCode = http.StatusUnauthorized
	}
	return resp, err
}

// After HTTP 401 nothing more is asked, also when only the last question gets it.
func TestRouteRefusesTheKey(t *testing.T) {
	t.Parallel()
	m, d, _ := lab(t)
	var ports []object
	if err := json.Unmarshal(must(os.ReadFile("../../mock/fortios/fixtures/7.4/system_interface.json")), &ports); err != nil {
		t.Fatal(err)
	}
	ports[0]["role"] = "undefined"
	if err := m.SetResults(fortigate.PathInterfaces, ports); err != nil {
		t.Fatal(err)
	}
	d.http.Transport = refuseRoute{d.http.Transport}
	never := func(_ context.Context, tool string) ([]string, string, error) {
		return nil, "", errors.New("the relay was asked for " + tool)
	}
	if _, err := compare(t.Context(), io.Discard, d, never, ""); err == nil || !strings.Contains(err.Error(), "refused the key with HTTP 401") {
		t.Errorf("the answer is %v", err)
	}
}

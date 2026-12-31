// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate_test

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/connectors/fortigate"
)

func TestNATRules(t *testing.T) {
	t.Parallel()
	conn, _ := lab(t, time.Now())
	got := answer(t, conn, "list_nat_rules")
	for _, want := range []string{
		`{"kind":"forward","name":"RDP-Public","type":"static-nat","enabled":true,"interfaces":["port1"],"outside":["203.0.113.10"],"protocol":"tcp","outside_ports":"33890","inside":["192.168.10.41"],"inside_ports":"3389","comment":"Bookkeeping PC"}`,
		// Without port forwarding the ports that FortiOS sends mean nothing.
		`{"kind":"forward","name":"Whole-Server","type":"static-nat","enabled":false,"interfaces":["any"],"outside":["203.0.113.11"],"inside":["192.168.10.42"],"only_from":["198.51.100.0/24"],"only_via":["port1"]}`,
		// The port inside is the one of each server, not mappedport.
		`"protocol":"https","outside_ports":"443","servers":[{"address":"192.168.20.11","port":"8443","status":"active"},{"address":"Web-2","port":"8443","status":"standby"}]}`,
		`{"kind":"group","name":"Published","interfaces":["port1"],"members":["RDP-Public","Web-Farm"]}`,
		`{"kind":"pool","name":"Mail-Out","type":"overload","outside":["203.0.113.20"],"comment":"Fixed address for mail"}`,
		`"outside":["203.0.113.24-203.0.113.27"]`,
		`{"kind":"forward","name":"Web-6","type":"static-nat","outside":["2001:db8::10"],"protocol":"tcp","outside_ports":"443","inside":["2001:db8:1::10"],"inside_ports":"8443"}`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("no %s in\n%s", want, got)
		}
	}
}

// with is a JSON object with some of its fields changed. A field that becomes null is left out.
func with(t *testing.T, base, changes string) string {
	t.Helper()
	all := map[string]any{}
	for _, part := range []string{base, changes} {
		if err := json.Unmarshal([]byte(part), &all); err != nil {
			t.Fatalf("%v: %s", err, part)
		}
	}
	for k, v := range all {
		if v == nil {
			delete(all, k)
		}
	}
	b, err := json.Marshal(all)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// The fields and their usual values are those of a real FortiGate 7.4.4 that Fortinet published.
const (
	vip  = `{"name":"x","comment":"","type":"static-nat","server-type":"","src-filter":[],"service":[],"extip":"203.0.113.10","extaddr":[],"nat44":"enable","nat46":"disable","mappedip":[{"range":"10.0.0.1"}],"mapped-addr":"","extintf":"any","portforward":"disable","status":"enable","protocol":"tcp","extport":"0-65535","mappedport":"0-65535","srcintf-filter":[],"realservers":[],"ipv6-mappedip":"::","ipv6-mappedport":"0"}`
	vip6 = `{"name":"x","type":"static-nat","server-type":"","src-filter":[],"extip":"2001:db8::10","mappedip":"2001:db8:1::1","nat66":"enable","nat64":"disable","portforward":"disable","protocol":"tcp","extport":"0-65535","mappedport":"0-65535","embedded-ipv4-address":"disable","ipv4-mappedip":"0.0.0.0","ipv4-mappedport":"0","realservers":[]}`
)

func TestOneForward(t *testing.T) {
	t.Parallel()
	const start = `{"kind":"forward","name":"x","type":"static-nat","enabled":true,"interfaces":["any"],"outside":["203.0.113.10"]`
	const start6 = `{"kind":"forward","name":"x","type":"static-nat","outside":["2001:db8::10"]`
	const port = `"portforward":"enable","extport":"443","mappedport":"8443"`
	const servers = `"servers":[{"address":"10.0.0.5","status":"active"},`
	server := func(second string) string {
		return `{"type":"server-load-balance","server-type":"ip","realservers":[{"type":"ip","ip":"10.0.0.5","port":0,"status":"active"},{` + second + `}]}`
	}
	for name, c := range map[string]struct{ base, changes, want string }{
		"every port":                   {vip, `{}`, start + `,"inside":["10.0.0.1"]}`},
		"one port":                     {vip, `{` + port + `}`, start + `,"protocol":"tcp","outside_ports":"443","inside":["10.0.0.1"],"inside_ports":"8443"}`},
		"ping only":                    {vip, `{` + port + `,"protocol":"icmp"}`, start + `,"protocol":"icmp","inside":["10.0.0.1"]}`},
		"to a name":                    {vip, `{` + port + `,"type":"fqdn","mapped-addr":"web.example","mappedip":[]}`, `"outside_ports":"443","inside":["web.example"],"inside_ports":"8443"}`},
		"known by a name outside":      {vip, `{"extaddr":[{"name":"shop"}],"extip":"0.0.0.0"}`, `"outside":["shop"],"inside":["10.0.0.1"]}`},
		"maybe known by a name":        {vip, `{"extaddr":null,"extip":"0.0.0.0"}`, `"interfaces":["any"],"inside":["10.0.0.1"],"not_sent":["extaddr"]}`},
		"an address, and maybe a name": {vip, `{"extaddr":null}`, start + `,"inside":["10.0.0.1"],"not_sent":["extaddr"]}`},
		"the interface's address":      {vip, `{"extip":"0.0.0.0"}`, `"outside":["0.0.0.0"],"inside":["10.0.0.1"]}`},
		"for some only":                {vip, `{"service":[{"name":"HTTPS"}],"src-filter":[{"range":"198.51.100.0/24"}],"srcintf-filter":[{"interface-name":"port1"}]}`, `"inside":["10.0.0.1"],"services":["HTTPS"],"only_from":["198.51.100.0/24"],"only_via":["port1"]}`},

		// A load balancer and a proxy listen on their port although portforward is off.
		"balancer":              {vip, `{"type":"server-load-balance","server-type":"http","extport":"8080","realservers":[{"type":"ip","ip":"10.0.0.5","port":0,"status":"active"}]}`, `"protocol":"http","outside_ports":"8080","servers":[{"address":"10.0.0.5","status":"active"}]}`},
		"balancer, all traffic": {vip, `{"type":"server-load-balance","server-type":"ip","realservers":[{"type":"ip","ip":"10.0.0.5","port":0,"status":"active"}]}`, `"protocol":"ip","servers":[{"address":"10.0.0.5","status":"active"}]}`},
		"balancer, unknown":     {vip, `{"type":"server-load-balance","server-type":null,"extport":null,"realservers":null}`, start[:strings.Index(start, `"type"`)] + `"type":"server-load-balance","enabled":true,"interfaces":["any"],"outside":["203.0.113.10"],"not_sent":["server-type","extport","realservers"]}`},
		"balancer, by name":     {vip, `{"type":"server-load-balance","server-type":"ip","realservers":[{"type":"address","ip":"0.0.0.0","address":"Web-2","port":80,"status":"standby"}]}`, `"servers":[{"address":"Web-2","port":"80","status":"standby"}]}`},
		"balancer, IPv6":        {vip6, `{"type":"server-load-balance","server-type":"ip","realservers":[{"ip":"2001:db8:1::5","port":80,"status":"active"}]}`, `"servers":[{"address":"2001:db8:1::5","port":"80","status":"active"}]}`},
		"balancer, IPv6, unset": {vip6, `{"type":"server-load-balance","server-type":"ip","realservers":[{"ip":"::","port":80,"status":"active"}]}`, `"servers":[{"port":"80","status":"active"}],"not_sent":["realservers"]}`},
		"to a proxy":            {vip, `{"type":"access-proxy","server-type":"https","extport":"8443"}`, `"protocol":"https","outside_ports":"8443"}`},

		// From one kind of address to the other.
		"IPv4 to IPv6":          {vip, `{` + port + `,"nat44":"disable","nat46":"enable","mappedip":[],"ipv6-mappedip":"2001:db8::1","ipv6-mappedport":"9443"}`, start + `,"protocol":"tcp","outside_ports":"443","inside_ipv6":["2001:db8::1"],"inside_ipv6_ports":"9443"}`},
		"IPv4 to both":          {vip, `{` + port + `,"nat46":"enable","ipv6-mappedip":"2001:db8::1","ipv6-mappedport":"9443"}`, `"inside":["10.0.0.1"],"inside_ports":"8443","inside_ipv6":["2001:db8::1"],"inside_ipv6_ports":"9443"}`},
		"IPv4 to IPv6, no more": {vip, `{` + port + `,"nat46":"enable","ipv6-mappedip":null,"ipv6-mappedport":null}`, `"inside_ports":"8443","not_sent":["ipv6-mappedip","ipv6-mappedport"]}`},
		"IPv6":                  {vip6, `{` + port + `}`, start6 + `,"protocol":"tcp","outside_ports":"443","inside":["2001:db8:1::1"],"inside_ports":"8443"}`},
		"IPv6 to IPv4":          {vip6, `{` + port + `,"nat66":"disable","nat64":"enable","mappedip":"::","ipv4-mappedip":"10.0.0.1","ipv4-mappedport":"9443"}`, start6 + `,"protocol":"tcp","outside_ports":"443","inside_ipv4":["10.0.0.1"],"inside_ipv4_ports":"9443"}`},
		"IPv6 to IPv4 inside":   {vip6, `{"nat66":"disable","nat64":"enable","embedded-ipv4-address":"enable"}`, start6 + `,"inside_ipv4":["the last 32 bits of the outside address"]}`},
		"IPv6 to IPv4, no more": {vip6, `{` + port + `,"nat66":"disable","nat64":"enable","embedded-ipv4-address":null,"ipv4-mappedip":null,"ipv4-mappedport":null}`, `"outside_ports":"443","not_sent":["embedded-ipv4-address","ipv4-mappedip","ipv4-mappedport"]}`},
		"IPv6 to IPv4, unset":   {vip6, `{"nat66":"disable","nat64":"enable"}`, start6 + `}`},
		"IPv6, no target":       {vip6, `{"mappedip":"::"}`, start6 + `}`},

		// What is missing is named, and no target is made up.
		"no target sent":   {vip, `{"mappedip":null}`, start + `,"not_sent":["mappedip"]}`},
		"empty target":     {vip, `{"mappedip":[]}`, start + `}`},
		"target unnamed":   {vip, `{"mappedip":[{}]}`, start + `,"not_sent":["mappedip"]}`},
		"no switches":      {vip, `{"status":null,"nat44":null,"nat46":null}`, `"outside":["203.0.113.10"],"inside":["10.0.0.1"],"not_sent":["status","nat44","nat46"]}`},
		"no IPv6 switches": {vip6, `{"nat66":null,"nat64":null}`, `"inside":["2001:db8:1::1"],"not_sent":["nat66","nat64"]}`},
		"no ports sent":    {vip, `{"portforward":"enable","protocol":null,"extport":null,"mappedport":null}`, `"inside":["10.0.0.1"],"not_sent":["protocol","extport","mappedport"]}`},
		"a new word":       {vip, `{"portforward":"sometimes","extport":"443"}`, `"inside":["10.0.0.1"],"not_sent":["portforward"]}`},
		"no name inside":   {vip, `{"type":"fqdn","mapped-addr":null}`, `"not_sent":["mapped-addr"]}`},
		"no limits sent":   {vip, `{"src-filter":null,"service":null,"srcintf-filter":null}`, `"inside":["10.0.0.1"],"not_sent":["src-filter","service","srcintf-filter"]}`},
		"limits unnamed":   {vip, `{"src-filter":[{}],"service":[{}],"srcintf-filter":[{}],"extaddr":[{}]}`, `"inside":["10.0.0.1"],"not_sent":["src-filter","service","srcintf-filter","extaddr"]}`},
		"no IPv6 limits":   {vip6, `{"src-filter":null}`, `"not_sent":["src-filter"]}`},
		"nothing sent":     {`{}`, `{}`, `{"kind":"forward","name":"","not_sent":["name","type","src-filter","status","extintf","service","srcintf-filter","extaddr","extip","nat44","nat46","mappedip","portforward"]}`},

		// The same for one of the servers behind a load balancer.
		"server, no type":      {vip, server(`"ip":"0.0.0.0","address":"Web-2","port":80,"status":"active"`), servers + `{"port":"80","status":"active"}],"not_sent":["realservers"]}`},
		"server, no type, IP":  {vip, server(`"ip":"10.0.0.6","address":"Web-2","port":80,"status":"active"`), servers + `{"port":"80","status":"active"}],"not_sent":["realservers"]}`},
		"server, no IP":        {vip, server(`"type":"ip","address":"Web-2","port":80,"status":"active"`), servers + `{"port":"80","status":"active"}],"not_sent":["realservers"]}`},
		"server, no IP is set": {vip, server(`"type":"ip","ip":"0.0.0.0","port":80,"status":"active"`), servers + `{"port":"80","status":"active"}],"not_sent":["realservers"]}`},
		"server, no address":   {vip, server(`"type":"address","ip":"0.0.0.0","port":80,"status":"active"`), servers + `{"port":"80","status":"active"}],"not_sent":["realservers"]}`},
		"server, no port":      {vip, server(`"type":"ip","ip":"10.0.0.6","status":"active"`), servers + `{"address":"10.0.0.6","status":"active"}],"not_sent":["realservers"]}`},
		"server, no status":    {vip, server(`"type":"ip","ip":"10.0.0.6","port":80`), servers + `{"address":"10.0.0.6","port":"80"}],"not_sent":["realservers"]}`},
		"server, the first":    {vip, `{"type":"server-load-balance","server-type":"ip","realservers":[{"type":"ip","port":80,"status":"active"},{"type":"ip","ip":"10.0.0.5","port":0,"status":"active"}]}`, `"servers":[{"port":"80","status":"active"},{"address":"10.0.0.5","status":"active"}],"not_sent":["realservers"]}`},

		// Certificates and keys can stand here too, so the relay takes only the fields it knows.
		"more than needed": {vip, `{"ssl-certificate":[{"name":"unwanted"}],"http-cookie-domain":"unwanted"}`, start + `,"inside":["10.0.0.1"]}`},
	} {
		path := fortigate.PathVIPs
		if c.base == vip6 {
			path = fortigate.PathVIPs6
		}
		oneNATRule(t, name, path, with(t, c.base, c.changes), c.want)
	}
}

func TestOneGroupOrPool(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct{ path, entry, want string }{
		"a group":           {fortigate.PathVIPGroups, `{"name":"g","interface":"any","member":[{"name":"x"}],"comments":"for the shop"}`, `{"kind":"group","name":"g","interfaces":["any"],"members":["x"],"comment":"for the shop"}`},
		"a group, no names": {fortigate.PathVIPGroups, `{"name":"g","member":[{}]}`, `{"kind":"group","name":"g","not_sent":["member","interface"]}`},
		"a group for IPv6":  {fortigate.PathVIPGroups6, `{"name":"g","member":[{"name":"x"}]}`, `{"kind":"group","name":"g","members":["x"]}`},
		"a pool, no end":    {fortigate.PathIPPools, `{"name":"p","type":"overload","startip":"203.0.113.20"}`, `{"kind":"pool","name":"p","type":"overload","not_sent":["endip"]}`},
		"a pool, no type":   {fortigate.PathIPPools, `{"name":"p","startip":"203.0.113.20","endip":"203.0.113.20"}`, `{"kind":"pool","name":"p","outside":["203.0.113.20"],"not_sent":["type"]}`},
		"a pool for IPv6":   {fortigate.PathIPPools6, `{"name":"p","startip":"2001:db8::1","endip":"2001:db8::1"}`, `{"kind":"pool","name":"p","outside":["2001:db8::1"]}`},
	} {
		oneNATRule(t, name, c.path, c.entry, c.want)
	}
}

// Every kind of forward, group and pool without each of its fields: the answer stays the same, or it names the field.
func TestMissingNATFieldIsNamed(t *testing.T) {
	t.Parallel()
	const port, balancer = `"portforward":"enable","extport":"443","mappedport":"8443"`, `"extport":"80","realservers":[{"type":"ip","ip":"10.0.0.5","port":80,"status":"active"}]`
	for path, x := range map[string]struct {
		base    string
		changes []string
	}{
		fortigate.PathVIPs: {vip, []string{`{}`, `{` + port + `}`, `{` + port + `,"protocol":"icmp"}`, `{"extaddr":[{"name":"shop"}],"extip":"0.0.0.0"}`, `{"type":"fqdn","mapped-addr":"web.example"}`,
			`{"service":[{"name":"HTTPS"}],"src-filter":[{"range":"198.51.100.0/24"}],"srcintf-filter":[{"interface-name":"port1"}],"status":"disable"}`,
			`{"type":"server-load-balance","server-type":"http",` + balancer + `}`, `{"type":"server-load-balance","server-type":"ip",` + balancer + `}`, `{"type":"access-proxy","server-type":"https","extport":"443"}`,
			`{` + port + `,"nat46":"enable","ipv6-mappedip":"2001:db8::1","ipv6-mappedport":"9443"}`, `{` + port + `,"nat44":"disable","nat46":"enable","ipv6-mappedip":"2001:db8::1","ipv6-mappedport":"9443"}`}},
		fortigate.PathVIPs6: {vip6, []string{`{}`, `{` + port + `}`, `{"src-filter":[{"range":"2001:db8::/32"}]}`, `{"type":"server-load-balance","server-type":"http",` + balancer + `}`,
			`{` + port + `,"nat64":"enable","ipv4-mappedip":"10.0.0.2","ipv4-mappedport":"9443"}`, `{"nat66":"disable","nat64":"enable","ipv4-mappedip":"10.0.0.2"}`, `{"nat64":"enable","embedded-ipv4-address":"enable"}`}},
		fortigate.PathVIPGroups:  {`{"name":"g","interface":"any","member":[{"name":"x"}]}`, []string{`{}`}},
		fortigate.PathVIPGroups6: {`{"name":"g","member":[{"name":"x"}]}`, []string{`{}`}},
		fortigate.PathIPPools:    {`{"name":"p","type":"overload","startip":"203.0.113.20","endip":"203.0.113.29"}`, []string{`{}`}},
		fortigate.PathIPPools6:   {`{"name":"p","startip":"2001:db8::1","endip":"2001:db8::9"}`, []string{`{}`}},
	} {
		var entries []json.RawMessage
		var without []string // the field that is missing, "" for an entry with all of them
		for _, change := range x.changes {
			var all map[string]json.RawMessage
			whole := with(t, x.base, change)
			if err := json.Unmarshal([]byte(whole), &all); err != nil {
				t.Fatal(err)
			}
			entries, without = append(entries, json.RawMessage(whole)), append(without, "")
			for field := range all {
				entries, without = append(entries, json.RawMessage(with(t, whole, `{"`+field+`":null}`))), append(without, field)
			}
		}
		conn, m := lab(t, time.Now())
		for _, other := range []string{fortigate.PathVIPs, fortigate.PathVIPGroups, fortigate.PathIPPools, fortigate.PathVIPs6, fortigate.PathVIPGroups6, fortigate.PathIPPools6} {
			if err := m.SetResults(other, []json.RawMessage{}); err != nil {
				t.Fatal(err)
			}
		}
		if err := m.SetResults(path, entries); err != nil {
			t.Fatal(err)
		}
		out, err := toolByName(t, conn, "list_nat_rules").Call(t.Context(), json.RawMessage(`{"limit":500}`))
		if err != nil {
			t.Fatal(err)
		}
		var got struct{ Items []map[string]any }
		if b, err := json.Marshal(out); err != nil || json.Unmarshal(b, &got) != nil || len(got.Items) != len(entries) {
			t.Fatalf("%s: %d of %d entries, %v", path, len(got.Items), len(entries), err)
		}
		var whole map[string]any
		for i, one := range got.Items {
			missing, _ := one["not_sent"].([]any)
			delete(one, "not_sent")
			switch field := without[i]; {
			case field == "" && missing != nil:
				t.Errorf("%s: %s names %v", path, entries[i], missing)
			case field == "":
				whole = one
			case !slices.Contains(missing, any(field)) && !reflect.DeepEqual(one, whole):
				t.Errorf("%s without %s: %v, and with it %v, but nothing says so", path, field, one, whole)
			}
		}
	}
}

func oneNATRule(t *testing.T, name, path, entry, want string) {
	t.Helper()
	conn, m := lab(t, time.Now())
	if err := m.SetResults(path, []json.RawMessage{json.RawMessage(entry)}); err != nil {
		t.Fatal(err)
	}
	if got := answer(t, conn, "list_nat_rules"); !strings.Contains(got, want) || strings.Contains(got, "unwanted") {
		t.Errorf("%s: no %s in\n%s", name, want, got)
	}
}

// Without the right to read one of the lists there is an error, and never a list that looks whole.
func TestNATRulesUnread(t *testing.T) {
	t.Parallel()
	for _, path := range []string{fortigate.PathVIPs, fortigate.PathVIPGroups, fortigate.PathIPPools, fortigate.PathVIPs6, fortigate.PathVIPGroups6, fortigate.PathIPPools6} {
		conn, m := lab(t, time.Now())
		m.Hidden = map[string]bool{path: true}
		if _, err := toolByName(t, conn, "list_nat_rules").Call(t.Context(), nil); err == nil {
			t.Errorf("%s: no error", path)
		}
	}
}

// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package switches_test

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	mock "github.com/besfort-ai/besfort/mock/snmp"
)

const (
	kindOf   = "1.3.6.1.2.1.2.2.1.3."
	adminOf  = "1.3.6.1.2.1.2.2.1.7."
	stateOf  = "1.3.6.1.2.1.2.2.1.8."
	inBytes  = "1.3.6.1.2.1.31.1.1.1.6."
	outBytes = "1.3.6.1.2.1.31.1.1.1.10."
)

func TestPortsWithoutLink(t *testing.T) {
	const (
		tool  = "list_ports_without_link"
		port3 = `{"name":"1/1/3","description":"","enabled":true,"no_link_for_seconds":86400,"had_traffic":true,"port_vlan":10,"untagged_vlans":[10],"tagged_vlans":[]}`
		port4 = `{"name":"1/1/4","description":"","enabled":false,"no_link_for_seconds":200000,"had_traffic":true,"port_vlan":1,"untagged_vlans":[1],"tagged_vlans":[]}`
		start = `{"device":"sw1","total":2,"offset":0,"items":[`
		end   = `],"more":false,"ports_with_link":3,"uptime_seconds":200000}`
	)
	set := func(oid, kind string, value any) func(mock.Values) {
		return func(v mock.Values) { v.Set(oid, kind, value) }
	}
	both := func(all ...func(mock.Values)) func(mock.Values) {
		return func(v mock.Values) {
			for _, change := range all {
				change(v)
			}
		}
	}
	for name, c := range map[string]struct {
		change     func(mock.Values)
		args, want string
	}{
		"as it is":                   {func(mock.Values) {}, `{}`, start + port3 + "," + port4 + end},
		"the first page":             {func(mock.Values) {}, `{"limit":1}`, start + port3 + `],"more":true,"ports_with_link":3,"uptime_seconds":200000}`},
		"the second page":            {func(mock.Values) {}, `{"offset":1}`, `"total":2,"offset":1,"items":[` + port4 + end},
		"behind the last page":       {func(mock.Values) {}, `{"offset":9}`, `"total":2,"offset":9,"items":[]` + end[1:]},
		"never any traffic":          {both(set(inBytes+"103", "counter64", 0), set(outBytes+"103", "counter64", 0)), `{"limit":1}`, `"had_traffic":false,`},
		"traffic only out":           {set(inBytes+"103", "counter64", 0), `{"limit":1}`, `"had_traffic":true,`},
		"nothing in, out not known":  {both(set(inBytes+"103", "counter64", 0), without(outBytes)), `{"limit":1}`, `"no_link_for_seconds":86400,"port_vlan":10`},
		"no counters":                {without(inBytes, outBytes), `{}`, `"more":false,"not_offered":["had_traffic"],"ports_with_link":3`},
		"no clock":                   {without(uptime), `{}`, `"more":false,"not_offered":["no_link_for_seconds","uptime_seconds"],"ports_with_link":3}`},
		"the clock started again":    {set(lastChange+"103", "ticks", 100*200_001), `{"limit":1}`, `"enabled":true,"had_traffic":true`},
		"no state of one":            {without(stateOf + "103"), `{}`, `"items":[` + port4 + `],"more":false,"ports_with_link":3,"ports_in_another_state":{"not told":1},`},
		"a slot without a module":    {both(set(stateOf+"103", "int", 6), set(stateOf+"101", "int", 5)), `{}`, `"items":[` + port4 + `],"more":false,"ports_with_link":2,"ports_in_another_state":{"dormant":1,"not present":1},`},
		"two in the same state":      {both(set(stateOf+"103", "int", 6), set(stateOf+"101", "int", 6)), `{}`, `"ports_with_link":2,"ports_in_another_state":{"not present":2},`},
		"a group of ports":           {set(kindOf+"103", "int", 161), `{}`, `"total":1,"offset":0,"items":[` + port4 + end},
		"what it is isn't known":     {without(kindOf + "103"), `{}`, start + port3 + "," + port4 + end},
		"another with the same name": {set(names+"101", "text", "1/1/3"), `{"limit":1}`, `{"name":"1/1/3","another_port_has_this_name":true,"description":""`},
		"the same name in capitals":  {both(set(names+"101", "text", "PORT 3"), set(names+"103", "text", "port 3")), `{"limit":1}`, `{"name":"port 3","another_port_has_this_name":true,"description":""`},
		"not whether it is on":       {without(adminOf), `{"limit":1}`, `{"name":"1/1/4","description":"","no_link_for_seconds":200000`},
		"which VLANs are untagged":   {without(untagged), `{"limit":1}`, `"port_vlan":10,"vlans":[10]}`},
	} {
		v := mock.Switch()
		c.change(v)
		if got := ask(t, v.Handler())(tool, c.args); !strings.Contains(got, c.want) {
			t.Errorf("%s\n got %s\nwant %s", name, got, c.want)
		}
	}

	// Some switches say 0 for each port. That is no time.
	v := mock.Switch()
	for _, port := range []int{101, 102, 103, 104, 125} {
		v.Set(fmt.Sprint(lastChange, port), "ticks", 0)
	}
	if got := ask(t, v.Handler())(tool, `{}`); strings.Contains(got, `"no_link_for_seconds":`) || !strings.Contains(got, `"not_offered":["no_link_for_seconds"]`) {
		t.Errorf("no times: %s", got)
	}
	for _, args := range []string{`{"offset":-1}`, `{"limit":-1}`} {
		if got := ask(t, v.Handler())(tool, args); !strings.Contains(got, "must not be negative") {
			t.Errorf("%s: %s", args, got)
		}
	}
}

// Whoever looks for a free port reads from the top: first what never had traffic, then what has had no link for the longest
// time. What somebody switched off is at the end.
func TestLeastUsedPortsComeFirst(t *testing.T) {
	v := mock.Switch()
	for i, p := range []struct {
		name          string
		admin         int
		bytes, change int
	}{
		{"off, never used", 2, 0, 0}, {"used, today", 1, 5, 100 * 199_000}, {"never used, today", 1, 0, 100 * 199_000}, {"used, long ago", 1, 5, 100}, {"never used, long ago", 1, 0, 100}, {"not known", 1, -1, 100}, {"never used, long ago, too", 1, 0, 100},
	} {
		n := 200 + i
		v.Set(fmt.Sprint(names, n), "text", p.name)
		v.Set(fmt.Sprint(kindOf, n), "int", 6)
		v.Set(fmt.Sprint(adminOf, n), "int", p.admin)
		v.Set(fmt.Sprint(stateOf, n), "int", 2)
		v.Set(fmt.Sprint(lastChange, n), "ticks", p.change)
		if p.bytes >= 0 {
			v.Set(fmt.Sprint(inBytes, n), "counter64", p.bytes)
			v.Set(fmt.Sprint(outBytes, n), "counter64", 0)
		}
	}
	var got struct{ Items []struct{ Name string } }
	if err := json.Unmarshal([]byte(ask(t, v.Handler())("list_ports_without_link", `{}`)), &got); err != nil {
		t.Fatal(err)
	}
	var order []string
	for _, p := range got.Items {
		order = append(order, p.Name)
	}
	if want := []string{"never used, long ago", "never used, long ago, too", "never used, today", "not known", "used, long ago", "1/1/3", "used, today", "off, never used", "1/1/4"}; !slices.Equal(order, want) {
		t.Errorf("%q", order)
	}
}

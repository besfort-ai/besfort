// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate_test

import (
	"testing"

	"github.com/besfort-ai/besfort/connectors/fortigate"
)

// The hash of an object is another one as soon as something in it is, down to the last member, and stays the same otherwise.
func TestInside(t *testing.T) {
	t.Parallel()
	type object = map[string]any
	named := func(names ...string) (all []any) {
		for _, n := range names {
			all = append(all, object{"name": n})
		}
		return all
	}
	lists := func() map[string][]object {
		return map[string][]object{
			fortigate.PathAddresses:      {{"name": "Office", "type": "ipmask", "subnet": "192.0.2.0 255.255.255.0"}, {"name": "Partner", "type": "fqdn", "fqdn": "a.example.com", "list": []any{}}},
			fortigate.PathAddrGroups:     {{"name": "Sites", "member": named("Office")}, {"name": "All sites", "member": named("Sites", "Partner")}},
			fortigate.PathAddresses6:     {{"name": "Office six", "ip6": "2001:db8::/64"}},
			fortigate.PathAddrGroups6:    {{"name": "Sites six", "member": named("Office six")}},
			fortigate.PathVIPs:           {{"name": "Mail", "extip": "203.0.113.5"}},
			fortigate.PathVIPGroups:      {},
			fortigate.PathServices:       {{"name": "web", "tcp-portrange": "443"}},
			fortigate.PathServiceGroups:  {{"name": "Work", "member": named("web")}},
			fortigate.PathSchedules:      {{"name": "Project", "end": "18:00 2026/12/31"}},
			fortigate.PathScheduleGroups: {},
			fortigate.PathInterfaces:     {{"name": "port2", "type": "physical", "vlanid": 0, "mode": "dhcp", "ip": "192.0.2.9 255.255.255.0", "password": "ENC a"}, {"name": "port3", "type": "physical", "mode": "static", "ip": "192.0.2.1 255.255.255.0"}, {"name": "guests", "type": "vlan", "vlanid": 7, "interface": "port3"}},
			fortigate.PathZones:          {{"name": "Guests", "interface": []any{object{"interface-name": "port2"}}}},
			fortigate.PathIPPools:        {{"name": "Out", "startip": "203.0.113.9"}},
		}
	}
	read := func(all map[string][]object, kind, name string) string {
		t.Helper()
		c, m := usesLab(t)
		for path, list := range all {
			if err := m.SetResults(path, list); err != nil {
				t.Fatal(err)
			}
		}
		got, err := c.Inside(t.Context(), kind, []string{name, "not there"})
		if err != nil || got["not there"] != "" {
			t.Fatalf("%v %v", err, got)
		}
		return got[name]
	}
	for what, c := range map[string]struct {
		kind, name string
		path       string
		at         int
		field      string
		to         any
		stays      bool
	}{
		"an address":                       {"address", "Office", fortigate.PathAddresses, 0, "subnet", "192.0.2.0 255.255.254.0", false},
		"a member of a group in a group":   {"address", "All sites", fortigate.PathAddresses, 0, "subnet", "192.0.2.0 255.255.254.0", false},
		"the list of a group in a group":   {"address", "All sites", fortigate.PathAddrGroups, 0, "member", named("Office", "Partner"), false},
		"another address":                  {"address", "Sites", fortigate.PathAddresses, 1, "fqdn", "b.example.com", true},
		"what a name stands for right now": {"address", "Partner", fortigate.PathAddresses, 1, "list", []any{object{"ip": "192.0.2.77"}}, true},
		"a virtual IP":                     {"address", "Mail", fortigate.PathVIPs, 0, "extip", "203.0.113.6", false},
		"a service in a group":             {"service", "Work", fortigate.PathServices, 0, "tcp-portrange", "1-65535", false},
		"a schedule":                       {"schedule", "Project", fortigate.PathSchedules, 0, "end", "18:00 2030/12/31", false},
		"the VLAN of an interface":         {"interface", "port2", fortigate.PathInterfaces, 0, "vlanid", 20, false},
		"an interface in a zone":           {"interface", "Guests", fortigate.PathInterfaces, 0, "vlanid", 20, false},
		"the address of an interface":      {"interface", "port3", fortigate.PathInterfaces, 1, "ip", "198.51.100.1 255.255.255.0", false},
		"the interface under a VLAN":       {"interface", "guests", fortigate.PathInterfaces, 1, "status", "down", false},
		"an IPv6 address in a group":       {"IPv6 address", "Sites six", fortigate.PathAddresses6, 0, "ip6", "2001:db8::/32", false},
		"an address from outside":          {"interface", "port2", fortigate.PathInterfaces, 0, "ip", "192.0.2.10 255.255.255.0", true},
		"a key that is sent anew":          {"interface", "port2", fortigate.PathInterfaces, 0, "password", "ENC b", true},
		"a pool":                           {"IP pool", "Out", fortigate.PathIPPools, 0, "startip", "203.0.113.10", false},
	} {
		was := read(lists(), c.kind, c.name)
		other := lists()
		other[c.path][c.at][c.field] = c.to
		if is := read(other, c.kind, c.name); was == "" || is == "" || (was == is) != c.stays {
			t.Errorf("%s: %q and %q", what, was, is)
		}
	}
	for what, set := range map[string]func(map[string][]object){
		"a member that isn't in the lists": func(all map[string][]object) { all[fortigate.PathAddresses] = all[fortigate.PathAddresses][1:] },
		"two with one name":                func(all map[string][]object) { all[fortigate.PathVIPs][0]["name"] = "Office" },
	} {
		all := lists()
		set(all)
		if got := read(all, "address", "Sites"); got != "" {
			t.Errorf("%s: %q", what, got)
		}
	}
	all := lists()
	all[fortigate.PathVIPs][0]["service"] = named("web")
	if got := read(all, "address", "Mail"); got != "" {
		t.Errorf("a virtual IP with services: %q", got)
	}
	if c, _ := usesLab(t); c != nil {
		if got, err := c.Inside(t.Context(), "antivirus profile", []string{"default"}); err != nil || len(got) != 0 {
			t.Errorf("a kind that it can't read: %v %v", err, got)
		}
	}
}

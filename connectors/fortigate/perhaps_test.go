// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate_test

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/connectors/fortigate"
)

// A policy can be for everything but a group, and nobody knows whether the group is everything. Then the
// policy may let nothing through in IPv4 or in IPv6, and an earlier one that covers the rest may hide it.
func TestHiddenOrNotForAGroupNobodyKnows(t *testing.T) {
	t.Parallel()
	const covered4, covered6 = `"srcaddr":[{"name":"all"}],"dstaddr":[{"name":"all"}]`, `"srcaddr6":[{"name":"all"}],"dstaddr6":[{"name":"all"}]`
	not := func(side, field string) string {
		other := map[string]string{"src": "dst", "dst": "src"}[side]
		return `"` + side + `addr` + field + `":[{"name":"g"}],"` + side + `addr` + field + `-negate":"enable","` + other + `addr` + field + `":[{"name":"all"}]`
	}
	const everything, unknown, some = `"exclude":"disable"`, `"exclude":null`, `"exclude":"enable","exclude-member":[{"name":"half"}]`
	for name, x := range map[string]struct {
		first, second, group string
		hidden, perhaps      bool
	}{
		"to everything but it, IPv4":          {covered6, covered6 + "," + not("dst", ""), unknown, false, true},
		"to everything but it, IPv6":          {covered4, covered4 + "," + not("dst", "6"), unknown, false, true},
		"from everything but it, IPv4":        {covered6, covered6 + "," + not("src", ""), unknown, false, true},
		"from everything but it, IPv6":        {covered4, covered4 + "," + not("src", "6"), unknown, false, true},
		"it leaves something out":             {covered6, covered6 + "," + not("dst", ""), some, false, true},
		"it is everything":                    {covered6, covered6 + "," + not("dst", ""), everything, true, false},
		"the first one covers both":           {covered4 + "," + covered6, covered6 + "," + not("dst", ""), unknown, true, false},
		"the rest isn't covered":              {`"srcaddr6":[{"name":"half"}],"dstaddr6":[{"name":"all"}]`, covered6 + "," + not("dst", ""), unknown, false, false},
		"there is no rest":                    {covered6, not("dst", ""), unknown, false, false},
		"to everything but half of it":        {covered6, covered6 + "," + strings.Replace(not("dst", ""), `"g"`, `"half"`, 1), unknown, false, false},
		"both are for everything but":         {strings.Replace(not("dst", ""), `"g"`, `"half"`, 1), not("dst", ""), unknown, false, true},
		"from everything but half of it":      {covered6, covered6 + "," + strings.Replace(not("src", ""), `"g"`, `"half"`, 1), unknown, false, false},
		"from the group itself":               {covered6, covered6 + `,"srcaddr":[{"name":"g"}],"dstaddr":[{"name":"all"}]`, unknown, false, false},
		"the second isn't for everything but": {covered6, covered6 + `,"srcaddr":[{"name":"all"}],"dstaddr":[{"name":"g"}]`, unknown, false, false},
	} {
		conn, m := lab(t, time.Now())
		six := strings.Contains(x.second, `addr6-negate`)
		path, groups := fortigate.PathAddresses, fortigate.PathAddrGroups
		objects := raw(`{"name":"net0","type":"ipmask","subnet":"0.0.0.0 0.0.0.0"}`, `{"name":"half","type":"ipmask","subnet":"0.0.0.0 128.0.0.0"}`)
		if six {
			path, groups = fortigate.PathAddresses6, fortigate.PathAddrGroups6
			objects = raw(`{"name":"net0","type":"ipprefix","ip6":"::/0"}`)
		}
		policy := func(id, lists string) string {
			return `{"policyid":` + id + `,"status":"enable","action":"accept","srcintf":[{"name":"port1"}],"dstintf":[{"name":"port2"}],"service":[{"name":"RDP"}],"schedule":"always","logtraffic":"all",` + lists + `}`
		}
		if err := errors.Join(m.SetResults(path, objects), m.SetResults(groups, raw(`{"name":"g","member":[{"name":"net0"}],`+x.group+`}`)),
			m.SetResults(fortigate.PathPolicies, raw(policy("1", x.first), policy("2", x.second)))); err != nil {
			t.Fatal(err)
		}
		d, _ := conn.Device("")
		rep, err := conn.Review(t.Context(), d)
		if err != nil {
			t.Fatal(err)
		}
		hidden := slices.ContainsFunc(rep.Findings, func(f fortigate.Finding) bool { return f.ID == "FGT-006" && f.PolicyID == 2 })
		perhaps := slices.ContainsFunc(rep.NotChecked, func(g fortigate.Gap) bool {
			return g.ID == "FGT-006" && strings.Contains(g.Reason, "whether policy 1 hides later ones")
		})
		if hidden != x.hidden || perhaps != x.perhaps {
			t.Errorf("%s: hidden %v, want %v; perhaps %v, want %v: %v", name, hidden, x.hidden, perhaps, x.perhaps, rep.NotChecked)
		}
	}
}

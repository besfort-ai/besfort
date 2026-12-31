// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/connectors/fortigate"
)

// An address object can hold the whole internet under any name, alone, in a group or together with
// others. A policy that uses it is as open as one with "all".
func TestAddressObjectsThatHoldEverything(t *testing.T) {
	t.Parallel()
	subnet := func(name, value string) string {
		return fmt.Sprintf(`{"name":%q,"type":"ipmask","subnet":%q}`, name, value)
	}
	prefix := func(name, value string) string {
		return fmt.Sprintf(`{"name":%q,"type":"ipprefix","ip6":%q}`, name, value)
	}
	span := func(name, from, to string) string {
		return fmt.Sprintf(`{"name":%q,"type":"iprange","start-ip":%q,"end-ip":%q}`, name, from, to)
	}
	group := func(name, more string, members ...string) string {
		list, _ := json.Marshal(refs(members...))
		return fmt.Sprintf(`{"name":%q,"member":%s%s}`, name, list, more)
	}
	const excluding = `,"exclude":"enable","exclude-member":[{"name":"LAN"}]`
	lan, web := subnet("LAN", "10.0.0.0 255.0.0.0"), subnet("web", "192.0.2.10 255.255.255.255")
	low, high := subnet("low", "0.0.0.0 128.0.0.0"), subnet("high", "128.0.0.0 128.0.0.0")
	quarters := []string{subnet("q1", "0.0.0.0 192.0.0.0"), subnet("q2", "64.0.0.0 192.0.0.0"), subnet("q3", "128.0.0.0 192.0.0.0"), subnet("q4", "192.0.0.0 192.0.0.0")}
	three := []string{group("x", excluding, "q1"), group("y", excluding, "q2"), group("z", excluding, "q3"), group("w", excluding, "q4")}
	private := []string{span("a", "0.0.0.0", "9.255.255.255"), span("b", "11.0.0.0", "172.15.255.255"), span("c", "172.32.0.0", "192.167.255.255"), span("d", "192.169.0.0", "255.255.255.255")}
	for name, x := range map[string]struct {
		objects []string
		groups  []string
		sources []string
		want    string // in the finding
		unclear bool
	}{
		"all":                         {nil, nil, []string{"all"}, "", false},
		"another name":                {[]string{subnet("net0", "0.0.0.0 0.0.0.0")}, nil, []string{"net0"}, "Its sources (net0) hold every address.", false},
		"next to a small one":         {[]string{lan, subnet("net0", "0.0.0.0 0.0.0.0")}, nil, []string{"LAN", "net0"}, "Its sources (LAN, net0) hold every address.", false},
		"any address with that mask":  {[]string{subnet("net0", "10.1.2.3 0.0.0.0")}, nil, []string{"net0"}, "(net0)", false},
		"a range":                     {[]string{span("r", "0.0.0.0", "255.255.255.255")}, nil, []string{"r"}, "(r)", false},
		"a wildcard":                  {[]string{`{"name":"w","type":"wildcard","wildcard":"0.0.0.0 0.0.0.0"}`}, nil, []string{"w"}, "(w)", false},
		"two halves":                  {[]string{high, low}, nil, []string{"high", "low"}, "(high, low)", false},
		"two halves that overlap":     {[]string{high, span("r", "0.0.0.0", "200.0.0.0")}, nil, []string{"high", "r"}, "(high, r)", false},
		"a group with all":            {[]string{subnet("all", "0.0.0.0 0.0.0.0")}, []string{group("g", "", "all")}, []string{"g"}, "(g)", false},
		"halves in groups in a group": {[]string{low, high}, []string{group("g", "", "l", "h"), group("l", "", "low"), group("h", "", "high", "g")}, []string{"g"}, "(g)", false},
		"six names":                   {[]string{low, high, lan}, nil, []string{"LAN", "1", "2", "3", "low", "high"}, "(LAN, 1, 2, 3, low, …)", false},
		"small":                       {[]string{lan}, nil, []string{"LAN"}, "", false},
		"a group of small ones":       {[]string{lan, web}, []string{group("g", "", "LAN", "web")}, []string{"g"}, "", false},
		"a group in itself":           {nil, []string{group("g", "", "g")}, []string{"g"}, "", false},
		"a name that is no object":    {nil, nil, []string{"feed"}, "", false},
		"a country":                   {[]string{`{"name":"CH","type":"geography","country":"CH"}`}, nil, []string{"CH"}, "", false},
		"a name":                      {[]string{`{"name":"n","type":"fqdn","fqdn":"example.com","subnet":"0.0.0.0 0.0.0.0"}`}, nil, []string{"n"}, "", false},
		"a quarter twice":             {[]string{subnet("q", "0.0.0.0 192.0.0.0"), subnet("same", "0.0.0.0 192.0.0.0")}, nil, []string{"q", "same"}, "", false},
		"the devices of the Fabric":   {[]string{subnet("FABRIC_DEVICE", "0.0.0.0 0.0.0.0")}, nil, []string{"FABRIC_DEVICE"}, "", true},
		"the login page":              {[]string{subnet("FIREWALL_AUTH_PORTAL_ADDRESS", "0.0.0.0 0.0.0.0")}, nil, []string{"FIREWALL_AUTH_PORTAL_ADDRESS"}, "", true},
		"the login page in a group":   {[]string{subnet("FIREWALL_AUTH_PORTAL_ADDRESS", "0.0.0.0 0.0.0.0")}, []string{group("g", "", "FIREWALL_AUTH_PORTAL_ADDRESS")}, []string{"g"}, "", true},
		"the login page, and all":     {[]string{subnet("FIREWALL_AUTH_PORTAL_ADDRESS", "0.0.0.0 0.0.0.0"), subnet("net0", "0.0.0.0 0.0.0.0")}, nil, []string{"FIREWALL_AUTH_PORTAL_ADDRESS", "net0"}, "net0) hold every", false},
		"the login page with a value": {[]string{subnet("FIREWALL_AUTH_PORTAL_ADDRESS", "192.0.2.10 255.255.255.255")}, nil, []string{"FIREWALL_AUTH_PORTAL_ADDRESS"}, "", false},
		"one half":                    {[]string{low}, nil, []string{"low"}, "", true},
		"all but private":             {private, nil, []string{"a", "b", "c", "d"}, "", true},
		"all without some":            {[]string{subnet("net0", "0.0.0.0 0.0.0.0"), lan}, []string{group("g", excluding, "net0")}, []string{"g"}, "", true},
		"all, and nobody knows whether without some":   {[]string{subnet("net0", "0.0.0.0 0.0.0.0")}, []string{group("g", `,"exclude":null`, "net0")}, []string{"g"}, "", true},
		"all, with a value that nobody knows":          {[]string{subnet("net0", "0.0.0.0 0.0.0.0")}, []string{group("g", `,"exclude":"maybe"`, "net0")}, []string{"g"}, "", true},
		"small, and nobody knows whether without some": {[]string{lan, web}, []string{group("g", `,"exclude":null`, "LAN", "web")}, []string{"g"}, "", false},
		"small without some":                           {[]string{lan, web}, []string{group("g", excluding, "LAN", "web")}, []string{"g"}, "", false},
		"two that leave out the other":                 {nil, []string{group("g", excluding, "h"), group("h", excluding, "g")}, []string{"g"}, "", false},
		"an object without a value":                    {[]string{`{"name":"o","type":"ipmask"}`}, nil, []string{"o"}, "", true},
		"an object without a type":                     {[]string{`{"name":"o","subnet":"10.0.0.0 255.0.0.0"}`}, nil, []string{"o"}, "", true},
		"a mask with holes":                            {[]string{subnet("o", "0.0.0.0 0.0.0.1")}, nil, []string{"o"}, "", true},
		"a group without its members":                  {nil, []string{`{"name":"g"}`}, []string{"g"}, "", true},
		"unclear next to everything":                   {[]string{low, high}, []string{`{"name":"g"}`}, []string{"g", "low", "high"}, "(g, low, high)", false},

		"quarters, first in groups that leave something out": {quarters, three, []string{"x", "y", "z", "w", "q1", "q2", "q3", "q4"}, "(x, y, z, w, q1, …)", false},
		"quarters, then in such groups":                      {quarters, three, []string{"q1", "q2", "q3", "q4", "x", "y", "z"}, "(q1, q2, q3, q4, x, …)", false},
		"quarters in such groups, and deeper for sure":       {quarters, append([]string{group("g", "", "h"), group("h", "", "q1", "q2", "q3", "q4")}, three...), []string{"x", "y", "z", "g"}, "(x, y, z, g)", false},
		"quarters only in such groups":                       {quarters, three, []string{"x", "y", "z", "w"}, "", true},
		"such groups in a group":                             {quarters, append([]string{group("g", "", "x", "y", "z", "w")}, three...), []string{"g"}, "", true},
		"a quarter for sure and one in such a group":         {quarters, three, []string{"q1", "y"}, "", true},
		"all without some, then all":                         {[]string{subnet("net0", "0.0.0.0 0.0.0.0")}, []string{group("g", excluding, "net0")}, []string{"g", "net0"}, "(g, net0)", false},
		"all, then all without some":                         {[]string{subnet("net0", "0.0.0.0 0.0.0.0")}, []string{group("g", excluding, "net0")}, []string{"net0", "g"}, "(net0, g)", false},
		"a member that is no object":                         {[]string{lan}, []string{group("g", "", "LAN", "gone")}, []string{"g"}, "", true},
		"an object without its name":                         {[]string{`{"type":"ipmask","subnet":"0.0.0.0 0.0.0.0"}`}, nil, []string{"net0"}, "", true},
		"a group without its name":                           {nil, []string{`{"member":[{"name":"all"}]}`}, []string{"net0"}, "", true},
		"another one without its name":                       {[]string{lan, `{"type":"ipmask","subnet":"0.0.0.0 0.0.0.0"}`}, nil, []string{"LAN"}, "", false},
		"a kind that nobody knows":                           {[]string{`{"name":"o","type":"brand-new"}`}, nil, []string{"o"}, "", true},
		"a range from high to low":                           {[]string{span("r", "255.255.255.255", "0.0.0.0")}, nil, []string{"r"}, "", true},
		"a wildcard with holes":                              {[]string{`{"name":"w","type":"wildcard","wildcard":"10.0.0.5 255.0.0.255"}`}, nil, []string{"w"}, "", false},
		"a wildcard for each odd address":                    {[]string{`{"name":"w","type":"wildcard","wildcard":"0.0.0.1 0.0.0.1"}`}, nil, []string{"w"}, "", true},
		"a wildcard that can't be read":                      {[]string{`{"name":"w","type":"wildcard","wildcard":"0.0.0.1"}`}, nil, []string{"w"}, "", true},
	} {
		open := x.want != "" || name == "all"
		rep := reviewSources(t, x.objects, x.groups, nil, nil, `"srcaddr":`+refList(x.sources)+`,"dstaddr":[{"name":"server"}]`)
		if got := opensRDP(rep); (got != "") != open || !strings.Contains(got, x.want) {
			t.Errorf("%s: %q, want %q", name, got, x.want)
		}
		if got := notJudged(rep); got != x.unclear {
			t.Errorf("%s: not judged is %t, want %t: %+v", name, got, x.unclear, rep.NotChecked)
		}
	}

	over6 := func(source string) string {
		return `"srcaddr":[{"name":"LAN"}],"dstaddr":[{"name":"server"}],"srcaddr6":[{"name":"` + source + `"}],"dstaddr6":[{"name":"srv6"}]`
	}
	for name, x := range map[string]struct {
		objects []string
		source  string
		open    bool
		unclear bool
	}{
		"everything":            {[]string{prefix("net0", "::/0")}, "net0", true, false},
		"two halves":            {[]string{prefix("low", "::/1"), prefix("high", "8000::/1")}, "g", true, false},
		"the internet":          {[]string{prefix("i", "2000::/3")}, "i", false, true},
		"all that is in use":    {[]string{prefix("i", "2000::/4")}, "i", false, true},
		"half of that":          {[]string{prefix("low", "2400::/11"), prefix("high", "2600::/11")}, "g", false, true},
		"less than half of it":  {[]string{prefix("low", "2400::/11"), prefix("high", "2600::/12")}, "g", false, false},
		"most of the internet":  {[]string{span("i", "2001::", "3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")}, "i", false, true},
		"what is not internet":  {[]string{prefix("i", "4000::/2")}, "i", false, false},
		"a range":               {[]string{span("r", "::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")}, "r", true, false},
		"a small one":           {[]string{prefix("s", "2001:db8::/32")}, "s", false, false},
		"an object of IPv4":     {[]string{span("r", "0.0.0.0", "255.255.255.255")}, "r", false, true},
		"an object with no use": {[]string{prefix("o", "")}, "o", false, true},
	} {
		rep := reviewSources(t, []string{lan}, nil, x.objects, []string{group("g", "", "low", "high")}, over6(x.source))
		if got := opensRDP(rep); (got != "") != x.open || x.open && !strings.Contains(got, "Its IPv6 sources ("+x.source+") hold every address.") {
			t.Errorf("IPv6, %s: %q", name, got)
		}
		if got := notJudged(rep); got != x.unclear {
			t.Errorf("IPv6, %s: not judged is %t, want %t: %+v", name, got, x.unclear, rep.NotChecked)
		}
	}
}

// Before 7.4 a FortiGate has no groups for IPv6 that leave members out, so it doesn't send the field for
// them. For IPv4 the setting exists since 6.2.
func TestGroupsWithoutTheFieldExclude(t *testing.T) {
	t.Parallel()
	for _, x := range []struct {
		version    string
		six, known bool
		exclude    string // as JSON, empty when it isn't sent
	}{
		{"v7.4.14", false, false, ""}, {"v7.4.14", false, false, `null`}, {"v7.4.14", false, false, `""`}, {"v7.4.14", false, false, `"maybe"`}, {"v7.4.14", false, true, `"disable"`},
		{"v7.4.14", true, false, ""}, {"v7.4.14", true, false, `null`}, {"v7.4.14", true, false, `""`}, {"v7.4.14", true, false, `"maybe"`}, {"v7.4.14", true, true, `"disable"`},
		{"v7.2.11", false, false, ""}, {"v7.2.11", true, true, ""}, {"v7.2.11", true, true, `null`}, {"v7.2.11", true, false, `"maybe"`}, {"v7.2.11", true, false, `"enable"`},
		{"v8.0.0", false, false, ""}, {"v8.0.0", true, false, ""}, {"", false, false, ""}, {"", true, false, ""},
	} {
		conn, m := lab(t, time.Now())
		m.Version = x.version
		path, groupPath, field, object, server := fortigate.PathAddresses, fortigate.PathAddrGroups, "", `{"name":"net0","type":"ipmask","subnet":"0.0.0.0 0.0.0.0"}`, `{"name":"server","type":"ipmask","subnet":"192.0.2.10 255.255.255.255"}`
		if x.six {
			path, groupPath, field, object, server = fortigate.PathAddresses6, fortigate.PathAddrGroups6, "6", `{"name":"net0","type":"ipprefix","ip6":"::/0"}`, `{"name":"server","type":"ipprefix","ip6":"2001:db8::1/128"}`
		}
		group := `{"name":"g","member":[{"name":"net0"}]`
		if x.exclude == "" {
			m.LeaveOut = map[string][]string{groupPath: {"exclude", "exclude-member"}}
		} else {
			group += `,"exclude":` + x.exclude
		}
		if err := errors.Join(m.SetResults(path, raw(object, server)), m.SetResults(groupPath, raw(group+`}`))); err != nil {
			t.Fatal(err)
		}
		// From the group to a server, and from everywhere to everything but the group. That is nothing when it leaves nobody out.
		for lists, open := range map[string]bool{
			`"srcaddr` + field + `":[{"name":"g"}],"dstaddr` + field + `":[{"name":"server"}]`:                                     true,
			`"srcaddr` + field + `":[{"name":"all"}],"dstaddr` + field + `":[{"name":"g"}],"dstaddr` + field + `-negate":"enable"`: false,
		} {
			if err := m.SetResults(fortigate.PathPolicies, raw(`{"policyid":1,"status":"enable","action":"accept","srcintf":[{"name":"port1"}],"dstintf":[{"name":"port2"}],"service":[{"name":"RDP"}],"schedule":"always","logtraffic":"all",`+lists+`}`)); err != nil {
				t.Fatal(err)
			}
			d, _ := conn.Device("")
			rep, err := conn.Review(t.Context(), d)
			if err != nil {
				t.Fatal(err)
			}
			if found := opensRDP(rep) != ""; found != (x.known && open) || notJudged(rep) == x.known {
				t.Errorf("%+v, %s: found %t, not checked %v", x, lists, found, rep.NotChecked)
			}
		}
	}
}

// A policy whose sources may be everything may hide each later one with the same or fewer services.
func TestUnclearSourcesMayHideLaterPolicies(t *testing.T) {
	t.Parallel()
	policy := func(id int, source string) string {
		return fmt.Sprintf(`{"policyid":%d,"status":"enable","action":"accept","srcintf":[{"name":"port1"}],"dstintf":[{"name":"port2"}],"srcaddr":[{"name":%q}],"dstaddr":[{"name":"server"}],"service":[{"name":"RDP"}],"schedule":"always","logtraffic":"all"}`, id, source)
	}
	address := func(name, subnet string) string {
		return fmt.Sprintf(`{"name":%q,"type":"ipmask","subnet":%q}`, name, subnet)
	}
	for first, want := range map[string]bool{"half": true, "LAN": false} {
		conn, m := lab(t, time.Now())
		if err := errors.Join(m.SetResults(fortigate.PathPolicies, raw(policy(1, first), policy(2, "web"))),
			m.SetResults(fortigate.PathAddrGroups, raw()),
			m.SetResults(fortigate.PathAddresses, raw(address("half", "0.0.0.0 128.0.0.0"), address("LAN", "10.0.0.0 255.0.0.0"), address("web", "192.0.2.0 255.255.255.0"), address("server", "10.0.0.5 255.255.255.255")))); err != nil {
			t.Fatal(err)
		}
		d, _ := conn.Device("")
		rep, err := conn.Review(t.Context(), d)
		if err != nil {
			t.Fatal(err)
		}
		if got := slices.ContainsFunc(rep.NotChecked, func(g fortigate.Gap) bool {
			return g.ID == "FGT-006" && strings.Contains(g.Reason, "whether policy 1 hides later ones") && strings.Contains(g.Reason, "and the address objects")
		}); got != want {
			t.Errorf("the first policy is for %s: %+v", first, rep.NotChecked)
		}
	}
}

// Such an object counts in every place where "all" does, on the device and in a backup file.
func TestEverythingUnderAnotherName(t *testing.T) {
	t.Parallel()
	const everywhere = `"srcaddr":[{"name":"net0"}],"dstaddr":[{"name":"net0"}],"service":[{"name":"ALL"}]`
	object := []string{`{"name":"net0","type":"ipmask","subnet":"0.0.0.0 0.0.0.0"}`, `{"name":"low","type":"ipmask","subnet":"0.0.0.0 128.0.0.0"}`, `{"name":"FABRIC_DEVICE","type":"ipmask","subnet":"0.0.0.0 0.0.0.0"}`}
	for name, x := range map[string]struct {
		lists     string
		found     string
		notJudged string
	}{
		"from and to everywhere": {everywhere, "FGT-001", ""},
		"in IPv6":                {`"srcaddr":[{"name":"low"}],"dstaddr":[{"name":"server"}],"srcaddr6":[{"name":"group6"}],"dstaddr6":[{"name":"net6"}],"service":[{"name":"ALL"}]`, "FGT-001", ""},
		"negated":                {everywhere + `,"srcaddr-negate":"enable"`, "", ""},
		"to half of it":          {`"srcaddr":[{"name":"net0"}],"dstaddr":[{"name":"low"}],"service":[{"name":"ALL"}]`, "", "FGT-001"},
		"to a small part":        {`"srcaddr":[{"name":"net0"}],"dstaddr":[{"name":"server"}],"service":[{"name":"ALL"}]`, "", ""},
		"to the Fabric":          {`"srcaddr":[{"name":"net0"}],"dstaddr":[{"name":"FABRIC_DEVICE"}],"service":[{"name":"ALL"}]`, "", "FGT-001"},
		"switched off":           {everywhere + `,"status":"disable"`, "FGT-009", ""},
	} {
		first := `{"policyid":1,"status":"enable","action":"accept","srcintf":[{"name":"port2"}],"dstintf":[{"name":"port3"}],"schedule":"always","logtraffic":"all",` + x.lists + `}`
		second := `{"policyid":2,"status":"enable","action":"deny","srcintf":[{"name":"port2"}],"dstintf":[{"name":"port3"}],"schedule":"always","logtraffic":"all","srcaddr":[{"name":"all"}],"dstaddr":[{"name":"all"}],"service":[{"name":"ALL"}]}`
		conn, m := lab(t, time.Now())
		if err := errors.Join(m.SetResults(fortigate.PathPolicies, raw(first, second)), m.SetResults(fortigate.PathAddresses, raw(object...)),
			m.SetResults(fortigate.PathAddresses6, raw(`{"name":"net6","type":"ipprefix","ip6":"::/0"}`)), m.SetResults(fortigate.PathAddrGroups6, raw(`{"name":"group6","member":[{"name":"net6"}]}`))); err != nil {
			t.Fatal(err)
		}
		d, _ := conn.Device("")
		live, err := conn.Review(t.Context(), d)
		if err != nil {
			t.Fatal(err)
		}
		file := backupHead + "config system interface\nedit \"port2\"\nset role lan\nnext\nedit \"port3\"\nset role dmz\nnext\nend\n" +
			"config firewall address\nedit \"net0\"\nnext\nedit \"FABRIC_DEVICE\"\nnext\nedit \"low\"\nset subnet 0.0.0.0 128.0.0.0\nnext\nend\n" +
			"config firewall address6\nedit \"net6\"\nnext\nend\nconfig firewall addrgrp6\nedit \"group6\"\nset member \"net6\"\nnext\nend\nconfig firewall policy\n" + backupPolicy(t, first) + backupPolicy(t, second) + "end\n"
		saved, err := reviewBackup(t, file)
		if err != nil {
			t.Fatal(err)
		}
		for from, rep := range map[string]*fortigate.Report{"device": live, "backup": saved} {
			found, gaps := "", ""
			for _, f := range rep.Findings {
				if f.PolicyID == 1 && f.ID != "FGT-007" {
					found += f.ID
				}
				if f.ID == "FGT-006" && f.PolicyID == 2 && x.found != "FGT-001" || f.ID == "FGT-001" && !strings.Contains(f.Detail, "Its sources (net0) hold every address. Its destinations (net0) hold every address.") &&
					!strings.Contains(f.Detail, "Its IPv6 sources (group6) hold every address. Its IPv6 destinations (net6) hold every address.") {
					t.Errorf("%s, %s: %+v", name, from, f)
				}
			}
			for _, g := range rep.NotChecked {
				if g.ID < "FGT-004" && strings.Contains(g.Reason, "policy 1.") {
					gaps += g.ID
				}
			}
			// The second policy is for IPv4, so one that is open in IPv6 doesn't hide it.
			hidden := slices.ContainsFunc(rep.Findings, func(f fortigate.Finding) bool { return f.ID == "FGT-006" })
			if found != x.found || gaps != x.notJudged || hidden != (x.found == "FGT-001" && name != "in IPv6") {
				t.Errorf("%s, %s: found %q, not judged %q, hides the next %t", name, from, found, gaps, hidden)
			}
		}
	}

	// Without the right to read them, nobody knows what the names stand for.
	conn, m := lab(t, time.Now())
	m.Hidden[fortigate.PathAddresses] = true
	d, _ := conn.Device("")
	rep, err := conn.Review(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}
	addressesUnread(t, rep, "address objects for IPv4", "HTTP 403")

	// FortiOS always has objects of its own, so without any they could not be read.
	m.Hidden[fortigate.PathAddresses] = false
	if err := m.SetResults(fortigate.PathAddresses, raw()); err != nil {
		t.Fatal(err)
	}
	if rep, err = conn.Review(t.Context(), d); err != nil {
		t.Fatal(err)
	}
	addressesUnread(t, rep, "address objects for IPv4", "sent no address object at all")
}

// The objects for IPv4 and those for IPv6 are two lists. Without one of them, the review still uses the other.
func TestOneListOfAddressesIsMissing(t *testing.T) {
	t.Parallel()
	const (
		to   = `"status":"enable","action":"accept","srcintf":[{"name":"port1"}],"dstintf":[{"name":"port2"}],"service":[{"name":"ALL"}],"schedule":"always","logtraffic":"all"`
		four = `{"policyid":1,"name":"four",` + to + `,"srcaddr":[{"name":"net0"}],"dstaddr":[{"name":"net0"}]}`
		six  = `{"policyid":2,"name":"six",` + to + `,"srcaddr6":[{"name":"net0"}],"dstaddr6":[{"name":"net0"}]}`
	)
	for name, x := range map[string]struct {
		hidden []string
		open   []int // the policies that allow everything
		which  string
		reason string
	}{
		"both there": {nil, []int{1, 2}, "", ""},
		"no IPv4":    {[]string{fortigate.PathAddresses}, []int{2}, "address objects for IPv4", fortigate.PathAddresses + " returned HTTP 403"},
		"no IPv6":    {[]string{fortigate.PathAddresses6}, []int{1}, "address objects for IPv6", fortigate.PathAddresses6 + " returned HTTP 403"},
		"none":       {[]string{fortigate.PathAddresses, fortigate.PathAddresses6}, nil, "address objects", fortigate.PathAddresses + " returned HTTP 403"},
	} {
		conn, m := lab(t, time.Now())
		if err := errors.Join(m.SetResults(fortigate.PathPolicies, raw(four, six)), m.SetResults(fortigate.PathAddresses, raw(`{"name":"net0","type":"ipmask","subnet":"0.0.0.0 0.0.0.0"}`)),
			m.SetResults(fortigate.PathAddresses6, raw(`{"name":"net0","type":"ipprefix","ip6":"::/0"}`))); err != nil {
			t.Fatal(err)
		}
		for _, p := range x.hidden {
			m.Hidden[p] = true
		}
		d, _ := conn.Device("")
		rep, err := conn.Review(t.Context(), d)
		if err != nil {
			t.Fatal(err)
		}
		var open []int
		for _, f := range rep.Findings {
			if f.ID == "FGT-001" {
				open = append(open, f.PolicyID)
			}
		}
		if !slices.Equal(open, x.open) {
			t.Errorf("%s: policies %v allow everything, want %v", name, open, x.open)
		}
		if x.reason != "" {
			addressesUnread(t, rep, x.which, x.reason)
			if notes := fmt.Sprint(rep.Notes); strings.Contains(notes, "The reason for those for IPv6") { // the same one is said once
				t.Errorf("%s: %s", name, notes)
			}
		} else if strings.Contains(fmt.Sprint(rep.Notes, rep.NotChecked), "could not be read") {
			t.Errorf("%s: %v %v", name, rep.Notes, rep.NotChecked)
		}
	}
}

// After two questions in a row without an answer, the relay asks nothing for a minute. When both lists of address objects
// break off, the review still has the schedules, so a policy that has run out isn't called open. When two other lists
// break off right before the schedules, it doesn't judge a policy that has one. Without a name for IPv4, that list isn't
// asked for, so the services come right before the one for IPv6.
func TestBothListsOfAddressesBreakOff(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	const policy = `{"policyid":1,"name":"one","status":"enable","action":"accept","srcintf":[{"name":"port1"}],"dstintf":[{"name":"port2"}],"srcaddr":[{"name":"all"}],"srcaddr6":[{"name":"all"}],"dstaddr":[{"name":"a0"}],%s"service":[{"name":"RDP"}],"schedule":"Migration","logtraffic":"all"}`
	for name, x := range map[string]struct {
		breaks, fails, six string
		reason             string
		asks               bool // for the list for IPv6
		unread             bool // the schedules
	}{
		"both":                {fortigate.PathAddresses + " " + fortigate.PathAddresses6, "", `"dstaddr6":[{"name":"a0"}],`, "", true, false},
		"for its own reasons": {fortigate.PathAddresses, fortigate.PathAddresses6, `"dstaddr6":[{"name":"a0"}],`, "The reason for those for IPv6: ", true, false},
		"no name for IPv6":    {fortigate.PathAddresses, "", "", "", false, false},
		"zones":               {fortigate.PathZones + " " + fortigate.PathSDWAN, "", "", "The schedules could not be read completely.", false, true},
		"services and IPv6":   {fortigate.PathServices + " " + fortigate.PathAddresses6, "", `"dstaddr":[{"name":"all"}],"dstaddr6":[{"name":"a0"}],`, "The schedules could not be read completely.", true, true},
		"their groups, IPv6":  {fortigate.PathServiceGroups + " " + fortigate.PathAddresses6, "", `"dstaddr":[{"name":"all"}],"dstaddr6":[{"name":"a0"}],`, "The schedules could not be read completely.", true, true},
	} {
		m, ts, pin := newLab(t)
		m.Now = func() time.Time { return now }
		if err := m.SetResults(fortigate.PathPolicies, raw(fmt.Sprintf(policy, x.six))); err != nil {
			t.Fatal(err)
		}
		asked, inner := false, ts.Config.Handler
		ts.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == fortigate.PathAddresses6 {
				asked = true
			}
			switch {
			case slices.Contains(strings.Fields(x.breaks), r.URL.Path):
				w.Header().Set("Content-Length", "1000")
				_, _ = w.Write([]byte(`{"results":[`))
				panic(http.ErrAbortHandler)
			case r.URL.Path == x.fails:
				w.WriteHeader(http.StatusInternalServerError)
			default:
				inner.ServeHTTP(w, r)
			}
		})
		conn, err := fortigate.New(newClient(t, ts.URL, pin, token))
		if err != nil {
			t.Fatal(err)
		}
		fortigate.SetNowForTest(conn, func() time.Time { return now })
		d, _ := conn.Device("")
		rep, err := conn.Review(t.Context(), d)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var found []string
		for _, f := range rep.Findings {
			found = append(found, f.ID)
		}
		if notes := fmt.Sprint(rep.Notes, rep.NotChecked); slices.Contains(found, "FGT-009") == x.unread || slices.Contains(found, "FGT-003") || strings.Contains(notes, "password policy") != x.unread || strings.Contains(notes, "\n") || strings.Count(notes, x.reason) != 1 && x.reason != "" {
			t.Errorf("%s: %v, %s", name, found, notes)
		}
		if asked != x.asks {
			t.Errorf("%s: asked for the objects for IPv6: %t, want %t", name, asked, x.asks)
		}
		if _, err := d.Policies(t.Context()); err != nil && !x.unread {
			t.Errorf("%s, and then: %v", name, err)
		}
	}
}

// With the list for IPv4 there, the one for IPv6 comes right after it. So what breaks off later doesn't take a finding away.
func TestOpenInIPv6WhenLaterListsBreakOff(t *testing.T) {
	t.Parallel()
	m, ts, pin := newLab(t)
	const open = `"status":"enable","action":"accept","srcintf":[{"name":"port2"}],"dstintf":[{"name":"port3"}],"service":[{"name":"ALL"}],"logtraffic":"all"`
	if err := errors.Join(m.SetResults(fortigate.PathAddresses6, raw(`{"name":"net0","type":"ipprefix","ip6":"::/0"}`)), m.SetResults(fortigate.PathPolicies, raw(
		`{"policyid":1,"srcaddr":[{"name":"a0"}],"dstaddr":[{"name":"a0"}],"schedule":"Migration",`+open+`}`,
		`{"policyid":2,"srcaddr6":[{"name":"net0"}],"dstaddr6":[{"name":"all"}],"schedule":"always",`+open+`}`))); err != nil {
		t.Fatal(err)
	}
	inner := ts.Config.Handler
	ts.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == fortigate.PathSchedules || r.URL.Path == fortigate.PathAdminRules {
			w.Header().Set("Content-Length", "1000")
			panic(http.ErrAbortHandler)
		}
		inner.ServeHTTP(w, r)
	})
	conn, err := fortigate.New(newClient(t, ts.URL, pin, token))
	if err != nil {
		t.Fatal(err)
	}
	d, _ := conn.Device("")
	rep, err := conn.Review(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(rep.Findings, func(f fortigate.Finding) bool { return f.ID == "FGT-001" && f.PolicyID == 2 }) || !strings.Contains(fmt.Sprint(rep.Notes), "The schedules could not be read") {
		t.Errorf("%+v, %q", rep.Findings, rep.Notes)
	}
}

func addressesUnread(t *testing.T, rep *fortigate.Report, which, reason string) {
	t.Helper()
	notes := strings.Join(rep.Notes, " ")
	_, why, _ := strings.Cut(notes, "The "+which+" could not be read. The reason: ")
	want := 4
	if rep.PoliciesReviewed > 1 { // one policy alone can't hide another one
		want = 5
	}
	if n := strings.Count(fmt.Sprint(rep.NotChecked), "The "+which+" could not be read. Not judged: whether one with another name than \"all\" holds the whole internet."); n != want || !strings.Contains(why, reason) {
		t.Errorf("%d of %d checks say that the address objects are missing, want %q: %+v %q", n, want, reason, rep.NotChecked, notes)
	}
	if said := strings.Contains(fmt.Sprint(rep.NotChecked), "A policy that names such a one can hide later ones."); said != (want == 5) {
		t.Errorf("%d policies, and the check for hidden ones says that the address objects are missing: %t", rep.PoliciesReviewed, said)
	}
}

// A file without address objects, or with more than the relay reads, still gets a review.
func TestBackupWithoutAddresses(t *testing.T) {
	t.Parallel()
	const policy = "config system interface\nedit \"wan\"\nset role wan\nnext\nend\nconfig firewall policy\nedit 1\nset srcaddr \"net0\"\nset dstaddr \"server\"\nnext\nedit 2\nnext\nend\n"
	const net0 = "config firewall address\nedit \"net0\"\nnext\nend\n"
	names := strings.Repeat(` "a"`, 5_001)
	for name, x := range map[string]struct{ parts, reason string }{
		"no part":               {"", `the backup file has nothing in a part "config firewall address"`},
		"an empty part":         {"config firewall address\nend\n", `the backup file has nothing in a part "config firewall address"`},
		"too many":              {"config firewall address\n" + numbered("edit \"a%d\"\nset subnet 10.0.0.1 255.255.255.255\nnext\n", 50_001) + "end\n", `the part "config firewall address" is larger than the relay reads`},
		"a group with too many": {net0 + "config firewall addrgrp\nedit \"g\"\nset member" + names + "\nset exclude enable\nnext\nedit \"h\"\nset member" + names + "\nnext\nend\n", `the part "config firewall addrgrp" is larger than the relay reads`},
		"too many in all":       {net0 + "config firewall addrgrp\n" + numbered("edit \"g%d\"\nset member"+names[4:]+"\nnext\n", 101) + "end\n", `the part "config firewall addrgrp" is larger than the relay reads`},
	} {
		rep, err := reviewBackup(t, backupHead+x.parts+policy)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		addressesUnread(t, rep, "address objects for IPv4", x.reason)
	}

	// The same names are the same addresses, whatever they hold, so this one is hidden for sure.
	same := strings.Replace(policy, "edit 2\n", "edit 2\nset srcaddr \"net0\"\nset dstaddr \"server\"\n", 1)
	for p, hidden := range map[string]bool{policy: false, same: true, strings.Replace(policy, "edit 2\nnext\n", "", 1): false} {
		rep, err := reviewBackup(t, backupHead+p)
		if err != nil {
			t.Fatal(err)
		}
		addressesUnread(t, rep, "address objects for IPv4", "has nothing in a part")
		if found := slices.ContainsFunc(rep.Findings, func(f fortigate.Finding) bool { return f.ID == "FGT-006" }); found != hidden {
			t.Errorf("found a hidden policy: %t, want %t: %+v", found, hidden, rep.Findings)
		}
	}
}

// What the review says about names whose addresses are decided somewhere else, and about lists that
// a policy is not for.
func TestSourcesDecidedElsewhere(t *testing.T) {
	t.Parallel()
	objects := []string{`{"name":"tag","type":"dynamic"}`, `{"name":"net0","type":"ipmask","subnet":"0.0.0.0 0.0.0.0"}`}
	groups := []string{`{"name":"g","member":[{"name":"tag"}]}`, `{"name":"many","member":` + refList([]string{"c1", "c2", "c3", "c4", "c5", "c6"}) + `}`}
	for name, kind := range map[string]string{"c1": "geography", "c2": "geography", "c3": "geography", "c4": "geography", "c5": "geography", "c6": "geography", "CH": "geography",
		"route": "route-tag", "connector": "sdn", "mold": "template", "name": "fqdn", "names": "wildcard-fqdn", "mac": "mac", "net": "interface-subnet"} {
		objects = append(objects, fmt.Sprintf(`{"name":%q,"type":%q}`, name, kind))
	}
	for lists, want := range map[string]string{
		`"srcaddr":[{"name":"g"},{"name":"feed"}],"dstaddr":[{"name":"a virtual IP"}]`:                                          "Policies let these sources in: tag, feed. Which",
		`"srcaddr":[{"name":"1"},{"name":"2"},{"name":"3"},{"name":"4"},{"name":"5"},{"name":"6"}],"dstaddr":[{"name":"all"}]`:  "in: 1, 2, 3, 4, 5, and others. Which",
		`"srcaddr":[{"name":"LAN"}],"dstaddr":[{"name":"a virtual IP"}]`:                                                        "",
		`"srcaddr":[{"name":"many"}],"dstaddr":[{"name":"all"}]`:                                                                "in: c1, c2, c3, c4, c5, and others. Which",
		`"srcaddr":[{"name":"CH"}],"dstaddr":[{"name":"all"}]`:                                                                  "in: CH. Which",
		`"srcaddr":[{"name":"route"}],"dstaddr":[{"name":"all"}]`:                                                               "in: route. Which",
		`"srcaddr":[{"name":"connector"}],"dstaddr":[{"name":"all"}]`:                                                           "in: connector. Which",
		`"srcaddr":[{"name":"mold"}],"dstaddr":[{"name":"all"}]`:                                                                "in: mold. Which",
		`"srcaddr":[{"name":"name"},{"name":"names"},{"name":"mac"},{"name":"net"}],"dstaddr":[{"name":"all"}]`:                 "",
		`"srcaddr":[{"name":"feed"}],"dstaddr":[{"name":"all"}],"srcaddr-negate":"enable"`:                                      "",
		`"srcaddr":[{"name":"feed"}],"dstaddr":[{"name":"all"}],"policy-expiry":"enable","policy-expiry-date-utc":"1577836800"`: "",
		`"srcaddr":[{"name":"feed"}],"dstaddr":[{"name":"all"}],"schedule":"work"`:                                              "", // nobody can tell whether it is over
		`"srcaddr":[{"name":"feed"}],"dstaddr":[{"name":"all"}],"action":"deny"`:                                                "",
	} {
		rep := reviewSources(t, append([]string{`{"name":"LAN","type":"ipmask","subnet":"10.0.0.0 255.0.0.0"}`}, objects...), groups, nil, nil, lists)
		notes := strings.Join(rep.Notes, " ")
		if unknown := strings.Contains(lists, "negate") || strings.Contains(lists, "schedule"); notJudged(rep) != unknown { // everybody but them, or nobody knows when
			t.Errorf("%s: not judged is %t: %+v", lists, !unknown, rep.NotChecked)
		}
		if strings.Contains(notes, "Policies let these sources in") != (want != "") || !strings.Contains(notes, want) {
			t.Errorf("%s: %q, want %q", lists, notes, want)
		}
	}
	// The objects for IPv6 are asked for only when a policy names one.
	asked := map[string]int{}
	for _, source := range []string{"all", "net6"} {
		conn, m := lab(t, time.Now())
		if err := m.SetResults(fortigate.PathPolicies, raw(`{"policyid":1,"status":"enable","action":"accept","srcaddr6":`+refList([]string{source})+`,"dstaddr6":[{"name":"none"}]}`)); err != nil {
			t.Fatal(err)
		}
		d, _ := conn.Device("")
		if _, err := conn.Review(t.Context(), d); err != nil {
			t.Fatal(err)
		}
		asked[source] = m.Requests["GET"]
	}
	if asked["net6"] != asked["all"]+2 {
		t.Errorf("requests: %v, want two more for net6", asked)
	}
	rep := reviewSources(t, objects, nil, nil, nil, `"srcaddr":[{"name":"net0"}],"srcaddr-negate":"enable","dstaddr":[{"name":"all"}],"logtraffic":"disable"`)
	if s := fmt.Sprint(rep.Findings); strings.Contains(s, "hold every address") || !strings.Contains(s, "FGT-004") {
		t.Errorf("a list that the policy is not for: %s", s)
	}
}

// A policy for "everything but" some addresses is open, unless these may be all there are.
func TestEverythingBut(t *testing.T) {
	t.Parallel()
	low, high := `{"name":"low","type":"ipmask","subnet":"0.0.0.0 128.0.0.0"}`, `{"name":"high","type":"ipmask","subnet":"128.0.0.0 128.0.0.0"}`
	group := func(more string, members ...string) string {
		return `{"name":"g","member":` + refList(members) + more + `}`
	}
	const excluding = `,"exclude":"enable","exclude-member":[{"name":"LAN"}]`
	for name, x := range map[string]struct {
		objects, groups []string
		but             []string
		open, unclear   bool
	}{
		"a small network":                 {[]string{`{"name":"LAN","type":"ipmask","subnet":"10.0.0.0 255.0.0.0"}`}, nil, []string{"LAN"}, true, false},
		"half":                            {[]string{low}, nil, []string{"low"}, true, false},
		"more than half":                  {[]string{low, `{"name":"r","type":"iprange","start-ip":"100.0.0.0","end-ip":"255.255.255.254"}`}, nil, []string{"low", "r"}, true, false},
		"half, and a country":             {[]string{low, `{"name":"CH","type":"geography","country":"CH"}`}, nil, []string{"low", "CH"}, true, false},
		"a group with half, without some": {[]string{low}, []string{group(excluding, "low")}, []string{"g"}, true, false},
		"everything":                      {[]string{low, high}, nil, []string{"low", "high"}, false, false},
		"everything, without some":        {[]string{low, high}, []string{group(excluding, "low", "high")}, []string{"g"}, false, true},
		"half, and half without some":     {[]string{low, high}, []string{group(excluding, "high")}, []string{"low", "g"}, false, true},
		"a member that is no object":      {[]string{low}, []string{group("", "gone")}, []string{"g"}, false, true},
		"half, and such a member":         {[]string{low}, []string{group("", "low", "gone")}, []string{"g"}, false, true},
		"half, and a small wildcard":      {[]string{low, `{"name":"w","type":"wildcard","wildcard":"10.0.0.5 255.0.0.255"}`}, nil, []string{"low", "w"}, true, false},
		"a wildcard that holds half":      {[]string{`{"name":"w","type":"wildcard","wildcard":"0.0.0.1 0.0.0.1"}`}, nil, []string{"w"}, true, false},
		"half, and a wildcard with holes": {[]string{low, `{"name":"w","type":"wildcard","wildcard":"0.0.0.1 0.0.0.1"}`}, nil, []string{"low", "w"}, false, true},
	} {
		rep := reviewSources(t, x.objects, x.groups, nil, nil, `"srcaddr":[{"name":"all"}],"dstaddr":`+refList(x.but)+`,"dstaddr-negate":"enable"`)
		if open, unclear := opensRDP(rep) != "", notJudged(rep); open != x.open || unclear != x.unclear {
			t.Errorf("%s: open %t, want %t; not judged %t, want %t: %v", name, open, x.open, unclear, x.unclear, rep.NotChecked)
		}
	}
	rep := reviewSources(t, nil, nil, []string{`{"name":"internet","type":"ipprefix","ip6":"2000::/3"}`}, nil, `"srcaddr6":[{"name":"all"}],"dstaddr6":[{"name":"internet"}],"dstaddr6-negate":"enable"`)
	if opensRDP(rep) == "" || notJudged(rep) {
		t.Errorf("IPv6: %v", rep.NotChecked)
	}
}

// When nobody could read the address objects, what a policy keeps out can be all there is. So it is no
// finding, and the report names the policy.
func TestEverythingButWhatNobodyCouldRead(t *testing.T) {
	t.Parallel()
	// A source that isn't left out needs no word for each policy: the report says it once for all.
	conn, m := lab(t, time.Now())
	m.Hidden[fortigate.PathAddresses] = true
	if err := m.SetResults(fortigate.PathPolicies, raw(`{"policyid":1,"status":"enable","action":"accept","srcintf":[{"name":"port1"}],"dstintf":[{"name":"port2"}],"service":[{"name":"RDP"}],"schedule":"always","srcaddr":[{"name":"gw"}],"dstaddr":[{"name":"all"}]}`)); err != nil {
		t.Fatal(err)
	}
	d, _ := conn.Device("")
	rep, err := conn.Review(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(fmt.Sprint(rep.NotChecked), "policy 1.") {
		t.Errorf("named for itself: %v", rep.NotChecked)
	}
	for field, path := range map[string]string{"dstaddr": fortigate.PathAddresses, "dstaddr6": fortigate.PathAddresses6} {
		for _, negate := range []string{"disable", "enable"} {
			for _, unread := range []bool{false, true} {
				conn, m := lab(t, time.Now())
				policy := `{"policyid":1,"status":"enable","action":"accept","srcintf":[{"name":"port1"}],"dstintf":[{"name":"port2"}],"service":[{"name":"RDP"}],"schedule":"always","logtraffic":"all","` +
					strings.Replace(field, "dst", "src", 1) + `":[{"name":"all"}],"` + field + `":[{"name":"gw"}],"` + field + `-negate":"` + negate + `"}`
				if err := errors.Join(m.SetResults(fortigate.PathPolicies, raw(policy)), m.SetResults(fortigate.PathAddrGroups, raw()), m.SetResults(fortigate.PathAddrGroups6, raw()),
					m.SetResults(fortigate.PathAddresses, raw(`{"name":"gw","type":"ipmask","subnet":"10.0.0.1 255.255.255.255"}`)), m.SetResults(fortigate.PathAddresses6, raw(`{"name":"gw","type":"ipprefix","ip6":"2001:db8::1/128"}`))); err != nil {
					t.Fatal(err)
				}
				m.Hidden[path] = unread
				d, _ := conn.Device("")
				rep, err := conn.Review(t.Context(), d)
				if err != nil {
					t.Fatal(err)
				}
				want := negate == "enable" && unread
				found := slices.ContainsFunc(rep.Findings, func(f fortigate.Finding) bool { return f.ID == "FGT-003" })
				named := slices.ContainsFunc(rep.NotChecked, func(g fortigate.Gap) bool { return g.ID == "FGT-003" && strings.Contains(g.Reason, "policy 1.") })
				if found == want || named != want {
					t.Errorf("%s, negate %s, unread %t: found %t, named %t: %v", field, negate, unread, found, named, rep.NotChecked)
				}
			}
		}
	}
}

// The same for sources. FortiOS's own "none" holds one address that nobody has, and the relay needs
// no reading for it: everything but that is open.
func TestEverythingButOnePart(t *testing.T) {
	t.Parallel()
	in, out := `"srcintf":[{"name":"port1"}],"dstintf":[{"name":"port2"}],"service":[{"name":"RDP"}]`, `"srcintf":[{"name":"port2"}],"dstintf":[{"name":"port1"}],"service":[{"name":"ALL"}]`
	for name, x := range map[string]struct {
		policy, id string
		unread     bool // the finding is there without the objects too
	}{
		"from everywhere but one":      {out + `,"srcaddr":[{"name":"gw"}],"dstaddr":[{"name":"all"}],"srcaddr-negate":"enable"`, "FGT-002", false},
		"the same, IPv6":               {out + `,"srcaddr6":[{"name":"gw"}],"dstaddr6":[{"name":"all"}],"srcaddr6-negate":"enable"`, "FGT-002", false},
		"from everywhere but none":     {out + `,"srcaddr":[{"name":"none"}],"dstaddr":[{"name":"all"}],"srcaddr-negate":"enable"`, "FGT-002", true},
		"to everything but none":       {in + `,"srcaddr":[{"name":"all"}],"dstaddr":[{"name":"none"}],"dstaddr-negate":"enable"`, "FGT-003", true},
		"the same with none, IPv6":     {in + `,"srcaddr6":[{"name":"all"}],"dstaddr6":[{"name":"none"}],"dstaddr6-negate":"enable"`, "FGT-003", true},
		"to everything but none or gw": {in + `,"srcaddr":[{"name":"all"}],"dstaddr":[{"name":"none"},{"name":"gw"}],"dstaddr-negate":"enable"`, "FGT-003", false},
	} {
		for _, unread := range []bool{false, true} {
			conn, m := lab(t, time.Now())
			if err := errors.Join(m.SetResults(fortigate.PathPolicies, raw(`{"policyid":1,"status":"enable","action":"accept","schedule":"always","logtraffic":"all",`+x.policy+`}`)), m.SetResults(fortigate.PathAddrGroups, raw()), m.SetResults(fortigate.PathAddrGroups6, raw()),
				m.SetResults(fortigate.PathAddresses, raw(`{"name":"gw","type":"ipmask","subnet":"10.0.0.1 255.255.255.255"}`)), m.SetResults(fortigate.PathAddresses6, raw(`{"name":"gw","type":"ipprefix","ip6":"2001:db8::1/128"}`))); err != nil {
				t.Fatal(err)
			}
			m.Hidden[fortigate.PathAddresses], m.Hidden[fortigate.PathAddresses6] = unread, unread
			d, _ := conn.Device("")
			rep, err := conn.Review(t.Context(), d)
			if err != nil {
				t.Fatal(err)
			}
			want := !unread || x.unread
			found := slices.ContainsFunc(rep.Findings, func(f fortigate.Finding) bool { return f.ID == x.id })
			named := slices.ContainsFunc(rep.NotChecked, func(g fortigate.Gap) bool { return g.ID == x.id && strings.Contains(g.Reason, "policy 1.") })
			if found != want || named == want {
				t.Errorf("%s, unread %t: found %t, named %t: %v", name, unread, found, named, rep.NotChecked)
			}
		}
	}
}

// Groups in groups, and many policies with the same large group, take no long time. Whoever ends the
// call ends the work too.
func TestLongChainsOfGroups(t *testing.T) {
	const many = 40_000
	groups, policies := make([]string, many), make([]string, 0, 2000)
	for i := range groups {
		groups[i] = fmt.Sprintf(`{"name":"g%d","member":[{"name":"g%d"},{"name":"LAN"}]}`, i, (i+1)%many)
	}
	for i := range cap(policies) {
		policies = append(policies, fmt.Sprintf(`{"policyid":%d,"status":"enable","action":"accept","srcintf":[{"name":"port1"}],"dstintf":[{"name":"port2"}],"service":[{"name":"RDP"}],"schedule":"always","logtraffic":"all","srcaddr":[{"name":"g0"},{"name":"own%d"}],"dstaddr":[{"name":"server"}]}`, i+1, i))
	}
	conn, m := lab(t, time.Now())
	if err := errors.Join(m.SetResults(fortigate.PathPolicies, raw(policies...)), m.SetResults(fortigate.PathAddrGroups, raw(groups...)), m.SetResults(fortigate.PathAddresses, raw(`{"name":"LAN","type":"ipmask","subnet":"10.0.0.0 255.0.0.0"}`))); err != nil {
		t.Fatal(err)
	}
	d, _ := conn.Device("")
	objects, err := d.AddressObjects(t.Context(), false)
	if err != nil {
		t.Fatal(err)
	}
	list, err := d.Policies(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	began := time.Now()
	if steps := fortigate.LookInsideForTest(t.Context(), list, objects, 0); steps < many || steps > 2*many+2*len(list) || time.Since(began) > 20*time.Second {
		t.Errorf("%d steps in %s", steps, time.Since(began))
	}
	stopped, cancel := context.WithCancel(t.Context())
	cancel()
	if steps := fortigate.LookInsideForTest(stopped, list, objects, 0); steps != 0 {
		t.Errorf("%d steps after the end of the call", steps)
	}

	// The limit holds with many different groups too.
	for i := range list {
		list[i].Sources = []string{fmt.Sprintf("g%d", i)}
	}
	if steps := fortigate.LookInsideForTest(t.Context(), list, objects, 100_000); steps != 100_000 {
		t.Errorf("%d steps, the limit is 100000", steps)
	}
}

// With too much in the groups the review still says what it knows, and that it didn't look at all.
func TestTooMuchInGroups(t *testing.T) {
	t.Parallel()
	conn, m := lab(t, time.Now())
	groups := raw(`{"name":"first","member":[{"name":"half"},{"name":"net0"}]}`, `{"name":"second","member":[{"name":"half"},{"name":"net0"}]}`)
	objects := raw(`{"name":"net0","type":"ipmask","subnet":"0.0.0.0 0.0.0.0"}`, `{"name":"half","type":"ipmask","subnet":"0.0.0.0 128.0.0.0"}`)
	if err := errors.Join(m.SetResults(fortigate.PathAddrGroups, groups), m.SetResults(fortigate.PathAddresses, objects)); err != nil {
		t.Fatal(err)
	}
	d, _ := conn.Device("")
	book, err := d.AddressObjects(t.Context(), false)
	if err != nil {
		t.Fatal(err)
	}
	policy := func(id int, group string) fortigate.Policy {
		return fortigate.Policy{ID: id, Enabled: true, Action: "accept", From: []string{"wan"}, To: []string{"lan"}, Sources: []string{group}, Destinations: []string{"server"}, Services: []string{"RDP"}, Schedule: "always"}
	}
	in := fortigate.ReviewInput{Now: time.Now(), Policies: []fortigate.Policy{policy(1, "first"), policy(2, "second"), policy(3, "first")}, Addresses: book,
		Interfaces: []fortigate.Interface{{Name: "wan", Role: "wan"}, {Name: "lan"}}}
	needed := fortigate.LookInsideForTest(t.Context(), in.Policies, book, 0)
	for _, x := range []struct {
		limit   int
		found   string // policies of FGT-003
		all     bool
		unclear string
	}{{0, "123", true, ""}, {needed, "123", true, ""}, {needed - 1, "13", false, "policy 2"}, {needed / 2, "13", false, "policy 2"}, {1, "", false, "policies 1, 2, 3"}} {
		rep := fortigate.Review(fortigate.LimitForTest(in, x.limit))
		var found string
		for _, f := range rep.Findings {
			if f.ID == "FGT-003" {
				found += strconv.Itoa(f.PolicyID)
			}
		}
		var gaps []string
		for _, g := range rep.NotChecked {
			if g.ID == "FGT-003" && !strings.Contains(g.Reason, "Not judged: "+x.unclear+". How open") {
				t.Errorf("limit %d of %d: %s", x.limit, needed, g.Reason)
			}
			if strings.Contains(g.Reason, "too many names in the address groups") {
				gaps = append(gaps, g.ID)
			}
		}
		slices.Sort(gaps)
		want := []string{"FGT-001", "FGT-002", "FGT-003", "FGT-006", "FGT-011"}
		if x.all {
			want = nil
		}
		if found != x.found || !slices.Equal(gaps, want) || strings.Contains(strings.Join(rep.Notes, " "), "did not look into all of them") == x.all {
			t.Errorf("limit %d of %d: found in %q, want %q, not checked %v\n%v", x.limit, needed, found, x.found, gaps, rep.Notes)
		}
	}
	// What a policy keeps out can be everything, so without a look into the group nobody knows whether it opens anything.
	if err := m.SetResults(fortigate.PathPolicies, raw(`{"policyid":1,"status":"enable","action":"accept","srcaddr":[{"name":"all"}],"dstaddr":[{"name":"first"}],"dstaddr-negate":"enable","service":[{"name":"RDP"}]}`,
		`{"policyid":2,"status":"enable","action":"accept","srcaddr":[{"name":"all"}],"dstaddr":[{"name":"first"}],"dstaddr-negate":"enable","service":[{"name":"HTTPS"}]}`)); err != nil {
		t.Fatal(err)
	}
	if in.Policies, err = d.Policies(t.Context()); err != nil {
		t.Fatal(err)
	}
	for i := range in.Policies {
		in.Policies[i].From, in.Policies[i].To, in.Policies[i].Schedule = []string{"wan"}, []string{"lan"}, "always"
	}
	for limit, want := range map[int]string{0: "", 1: "Not judged: policy 1. How open"} {
		rep := fortigate.Review(fortigate.LimitForTest(in, limit))
		var gaps string
		for _, g := range rep.NotChecked {
			if g.ID == "FGT-003" {
				gaps += g.Reason
			}
		}
		if opensRDP(rep) != "" || !strings.Contains(gaps, want) || strings.Contains(gaps, "Not judged: polic") != (want != "") {
			t.Errorf("limit %d: found %q, not judged %q", limit, opensRDP(rep), gaps)
		}
	}
	// A name counts each time it is looked at, also when it was seen before.
	in.Policies = []fortigate.Policy{policy(1, "first")}
	in.Policies[0].Sources = []string{"first", "second"}
	if steps := fortigate.LookInsideForTest(t.Context(), in.Policies, book, 0); steps != 13 { // each group alone 3, both together 6, and the destination
		t.Errorf("%d steps, want 13", steps)
	}
	// One policy can't hide another, and the limit counts for IPv6 too.
	in.Policies = []fortigate.Policy{policy(1, "server")}
	in.Policies[0].Sources6, in.Addresses6 = []string{"first"}, book
	rep := fortigate.Review(fortigate.LimitForTest(in, 2))
	if s := fmt.Sprint(rep.NotChecked); !strings.Contains(s, "too many names") || strings.Contains(s, "can hide later ones") {
		t.Error(s)
	}
}

// backupPolicy writes a policy the way a backup file does.
func backupPolicy(t *testing.T, text string) string {
	t.Helper()
	var p map[string]any
	if err := json.Unmarshal([]byte(text), &p); err != nil {
		t.Fatal(err)
	}
	out := fmt.Sprintf("edit %v\n", p["policyid"])
	for _, f := range slices.Sorted(maps.Keys(p)) {
		switch v := p[f].(type) {
		case string:
			if f == "schedule" || f == "name" { // names have quotes
				v = strconv.Quote(v)
			}
			out += "set " + f + " " + v + "\n"
		case []any:
			out += "set " + f
			for _, n := range v {
				out += fmt.Sprintf(" %q", n.(map[string]any)["name"])
			}
			out += "\n"
		}
	}
	return out + "next\n"
}

func raw(list ...string) []json.RawMessage {
	out := []json.RawMessage{}
	for _, x := range list {
		out = append(out, json.RawMessage(x))
	}
	return out
}

func refList(names []string) string {
	list, _ := json.Marshal(refs(names...))
	return string(list)
}

func refs(names ...string) []map[string]string {
	out := []map[string]string{}
	for _, n := range names {
		out = append(out, map[string]string{"name": n})
	}
	return out
}

func opensRDP(rep *fortigate.Report) (detail string) {
	for _, f := range rep.Findings {
		if f.ID == "FGT-003" {
			detail += f.Detail
		}
	}
	return detail
}

func notJudged(rep *fortigate.Report) bool {
	return slices.ContainsFunc(rep.NotChecked, func(g fortigate.Gap) bool { return g.ID == "FGT-003" })
}

// reviewSources reviews one policy for RDP from the internet, with these address objects and groups.
func reviewSources(t *testing.T, objects, groups, objects6, groups6 []string, lists string) *fortigate.Report {
	t.Helper()
	conn, m := lab(t, time.Now())
	m.Hidden[fortigate.PathSchedules] = true // only for a policy with a schedule
	// Two that FortiOS always has.
	objects = append([]string{`{"name":"none","type":"ipmask","subnet":"0.0.0.0 255.255.255.255"}`}, objects...)
	objects6 = append([]string{`{"name":"none","type":"ipprefix","ip6":"::/128"}`}, objects6...)
	policy := `{"policyid":1,"status":"enable","action":"accept","srcintf":[{"name":"port1"}],"dstintf":[{"name":"port2"}],"service":[{"name":"RDP"}],"schedule":"always","logtraffic":"all",` + lists + `}`
	for path, list := range map[string][]string{fortigate.PathPolicies: {policy}, fortigate.PathAddresses: objects, fortigate.PathAddrGroups: groups, fortigate.PathAddresses6: objects6, fortigate.PathAddrGroups6: groups6} {
		if err := m.SetResults(path, raw(list...)); err != nil {
			t.Fatal(err)
		}
	}
	d, _ := conn.Device("")
	rep, err := conn.Review(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

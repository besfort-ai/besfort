// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package rules

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/internal/checks"
)

// Everybody but some addresses, and a service that nobody can look into: the rule is named.
func TestLookNamesAServiceNobodyKnows(t *testing.T) {
	service, lan, lost := &checks.Check{ID: "service"}, List{Names: []string{"lan"}}, List{Names: []string{"Lost"}}
	r := Rule{Label: "7", On: Yes, Allows: Yes, Logs: Yes, FromInternet: Yes, ToInternet: No, In: lan, Out: lan, Unknown: map[Question]string{}, Services: lost,
		Paths: []Path{{From: List{Names: []string{"Blocked"}, Not: true}, To: List{Names: []string{"all"}, All: true}}}, Unresolved: []Service{{Name: "Lost", Shown: "Lost"}}}
	got, err := Look(t.Context(), []Rule{r}, Options{Checks: Checks{OpensService: service}, Words: Words{Rule: "rule"}, Now: time.Now(), Stale: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.Unresolved, []string{"7 with Lost"}) || len(got.Findings) != 0 {
		t.Errorf("named are %q, found %+v", got.Unresolved, got.Findings)
	}
}

// A rule with an answer that nobody knows never looks fine: a check that needs the answer names it.
func TestLookNamesWhatNobodyKnows(t *testing.T) {
	c := Checks{AllowsEverything: &checks.Check{ID: "everything"}, AllowsAllOutbound: &checks.Check{ID: "outbound"}, OpensService: &checks.Check{ID: "service"}, NoLogging: &checks.Check{ID: "logging"},
		NeverApplies: &checks.Check{ID: "hidden"}, NeverUsed: &checks.Check{ID: "unused"}, LongUnused: &checks.Check{ID: "stale"}, SwitchedOff: &checks.Check{ID: "off"}}
	lan, anyone := List{Names: []string{"lan"}}, List{Names: []string{"all"}, All: true}
	good := func() Rule {
		return Rule{Label: "1", On: Yes, Allows: Yes, Logs: Yes, FromInternet: No, ToInternet: No, In: lan, Out: lan, Paths: []Path{{From: lan, To: lan}}, Services: lan, Unknown: map[Question]string{}}
	}
	all := []*checks.Check{c.SwitchedOff, c.AllowsEverything, c.AllowsAllOutbound, c.OpensService, c.NoLogging, c.NeverApplies, c.NeverUsed, c.LongUnused}
	reach := []*checks.Check{c.AllowsEverything, c.AllowsAllOutbound, c.OpensService, c.NoLogging}
	for name, x := range map[string]struct {
		change  func(*Rule)
		unclear []*checks.Check // named without a reason
		left    []*checks.Check // named with the reason
		on      int
	}{
		"everything is known":              {func(*Rule) {}, nil, nil, 1},
		"whether it is on":                 {func(r *Rule) { r.On = CantTell }, all, nil, 0},
		"whether it is on, with a reason":  {func(r *Rule) { r.On, r.Unknown[WhetherOn] = CantTell, "status" }, nil, all, 0},
		"only the reason is there":         {func(r *Rule) { r.Unknown[WhetherOn] = "status" }, nil, all, 0},
		"whether it lets anything through": {func(r *Rule) { r.Allows = CantTell }, reach, nil, 1},
		"the same with a reason": {func(r *Rule) {
			r.Allows, r.Unknown[WhoGoesWhere], r.Unknown[WhatIsLogged] = CantTell, "action", "action"
		}, nil, reach, 1},
		"whether it logs":                     {func(r *Rule) { r.Logs = CantTell }, reach[3:], nil, 1},
		"whether it logs, with a reason":      {func(r *Rule) { r.Logs, r.Unknown[WhatIsLogged] = CantTell, "log" }, nil, reach[3:], 1},
		"whether it logs, but it blocks":      {func(r *Rule) { r.Allows, r.Logs = No, CantTell }, nil, nil, 1},
		"who goes where, but it blocks":       {func(r *Rule) { r.Allows, r.Unknown[WhoGoesWhere] = No, "x" }, nil, nil, 1},
		"what comes first":                    {func(r *Rule) { r.Unknown[WhatComesFirst] = "schedule" }, nil, []*checks.Check{c.NeverApplies}, 1},
		"which counter is its own":            {func(r *Rule) { r.Unknown[WhetherUsed], r.Unknown[WhenUsed] = "number", "number" }, nil, []*checks.Check{c.NeverUsed, c.LongUnused}, 1},
		"when it was used, and it never was":  {func(r *Rule) { r.Unknown[WhenUsed] = "last use"; r.Hits = new(int64) }, nil, nil, 1},
		"when it was used, and it was at all": {func(r *Rule) { r.Unknown[WhenUsed] = "last use"; r.Hits = new(int64); *r.Hits = 3 }, nil, []*checks.Check{c.LongUnused}, 1},
		"the same without a reason":           {func(r *Rule) { r.Hits = new(int64); *r.Hits = 3 }, []*checks.Check{c.LongUnused}, nil, 1},
		"whether RDP is open to the internet": {func(r *Rule) { r.FromInternet, r.Paths[0].From, r.Risky = CantTell, anyone, []Service{{Name: "lan"}} }, reach[2:3], nil, 1},
		"the same for a service nobody knows": {func(r *Rule) {
			r.FromInternet, r.Paths[0].From, r.Unresolved = CantTell, anyone, []Service{{Name: "lan"}}
		}, reach[2:3], nil, 1},
		"the same for a list of the maker": {func(r *Rule) {
			r.FromInternet, r.Paths[0].From, r.Paths[0].To = CantTell, anyone, List{Names: []string{"x"}, Makers: true}
		}, reach[2:3], nil, 1},
		"the same for harmless services": {func(r *Rule) { r.FromInternet, r.Paths[0].From = CantTell, anyone }, nil, nil, 1},
		"RDP, but only for some":         {func(r *Rule) { r.FromInternet, r.Risky = CantTell, []Service{{Name: "lan"}} }, nil, nil, 1},
		"RDP, with a reason": {func(r *Rule) {
			r.FromInternet, r.Paths[0].From, r.Risky, r.Unknown[WhoGoesWhere] = CantTell, anyone, []Service{{Name: "lan"}}, "source"
		}, nil, reach[:3], 1},
	} {
		r := good()
		x.change(&r)
		got, err := Look(t.Context(), []Rule{r}, Options{Checks: c, Words: Words{Rule: "rule"}, Now: time.Now(), Stale: time.Hour, Counters: true})
		if err != nil {
			t.Fatal(err)
		}
		if got.On != x.on || got.OnKnown != (x.on == 1) || got.Active[0] != (x.on == 1) {
			t.Errorf("%s: %d are on, known is %t, active is %t", name, got.On, got.OnKnown, got.Active[0])
		}
		for _, one := range all {
			if named := len(got.Unclear[one]) > 0; named != slices.Contains(x.unclear, one) {
				t.Errorf("%s: %s names it without a reason is %t", name, one.ID, named)
			}
			if named := len(got.Left[one]) > 0; named != slices.Contains(x.left, one) {
				t.Errorf("%s: %s names it with a reason is %t: %v", name, one.ID, named, got.Left[one])
			}
		}
	}
}

// A rule of the firewall itself hides others, and nothing is found about it. A check that this kind
// of firewall doesn't have is left out.
func TestGivenRules(t *testing.T) {
	everything := List{Names: []string{"any"}, All: true}
	lan := List{Names: []string{"a", "b"}, Shown: "all interfaces"}
	rule := func(label string) Rule {
		return Rule{Label: label, On: Yes, Action: "pass", Allows: Yes, FromInternet: No, ToInternet: No, In: lan, Out: everything, Paths: []Path{{everything, everything}}, Services: everything, Logs: Yes}
	}
	own, mine := rule("1"), rule("2")
	own.Given, own.Action, own.Allows, mine.Late = true, "block", No, " Because of its kind."
	mine.Unknown = map[Question]string{WhatIsLogged: "log"}
	r, err := Look(t.Context(), []Rule{own, mine}, Options{
		Words:  Words{Rule: "rule", Everybody: "source any", Everywhere: "Everything", EveryService: "every service"},
		Checks: Checks{AllowsEverything: &checks.Check{ID: "X-1"}, NeverApplies: &checks.Check{ID: "X-2"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	var found []string
	for _, f := range r.Findings {
		found = append(found, f.ID+" "+f.Object+": "+checks.NoNames(f.Detail))
	}
	want := []string{"X-1 rule 2: Everything, every service, from all interfaces to .", "X-2 rule 2: Rule 1 comes first and matches all traffic this rule would match, so this one never applies. Because of its kind. The earlier rule has the opposite action ( instead of )."}
	if !slices.Equal(found, want) {
		t.Errorf("found\n%s\nwant\n%s", strings.Join(found, "\n"), strings.Join(want, "\n"))
	}
	if mine.Logs = CantTell; mine.Unknown != nil {
		mine.Unknown = nil
		if again, err := Look(t.Context(), []Rule{mine}, Options{Words: Words{Rule: "rule"}, Checks: Checks{AllowsEverything: &checks.Check{ID: "X-1"}}}); err != nil || len(again.Unclear) != 0 {
			t.Errorf("a check that this firewall doesn't have is named: %v, %v", again.Unclear, err)
		}
	}
	if len(r.Left) != 0 || r.On != 1 || r.Active[0] || !r.Active[1] {
		t.Errorf("%+v", r)
	}
}

// Without a check, there is no finding of it and no gap, whatever the rule is.
func TestLookWithoutChecks(t *testing.T) {
	everything, port := List{Names: []string{"any"}, All: true}, List{Names: []string{"wan"}}
	open := Rule{Label: "1", On: Yes, Allows: Yes, FromInternet: Yes, ToInternet: No, FromInside: Yes, In: port, Out: port, Paths: []Path{{everything, everything}}, Services: everything, Logs: No, Hits: new(int64)}
	with := func(change func(*Rule)) Rule { r := open; change(&r); return r }
	used, long := int64(5), time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	all := map[string]Rule{
		"open":          open,
		"off":           with(func(r *Rule) { r.On = No }),
		"ended":         with(func(r *Rule) { r.Over = "It ended." }),
		"limited":       with(func(r *Rule) { r.Limited = true }),
		"outbound":      with(func(r *Rule) { r.FromInternet, r.ToInternet = No, Yes }),
		"some outbound": with(func(r *Rule) { r.FromInternet, r.ToInternet, r.Paths = No, Yes, []Path{{port, everything}} }),
		"a risky one": with(func(r *Rule) {
			r.Services = List{Names: []string{"RDP"}}
			r.Risky = []Service{{Name: "RDP"}}
			r.Unresolved = r.Risky
		}),
		"not used long":  with(func(r *Rule) { r.Hits, r.LastUsed = &used, &long }),
		"nobody knows":   with(func(r *Rule) { r.On, r.Allows, r.Logs = CantTell, CantTell, CantTell }),
		"nothing filled": {},
	}
	options := Options{Words: Words{Rule: "rule"}, Counters: true, Now: long.AddDate(1, 0, 0), Stale: time.Hour}
	for name, r := range all {
		for _, only := range []Checks{{}, {AllowsEverything: &checks.Check{ID: "X-1"}}, {AllowsAllOutbound: &checks.Check{ID: "X-2"}}, {NeverApplies: &checks.Check{ID: "X-3"}}} {
			options.Checks = only
			got, err := Look(t.Context(), []Rule{r, r}, options)
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := got.Limited[nil]; ok || got.Left[nil] != nil || got.Unclear[nil] != nil {
				t.Errorf("%s: something is noted for no check: %+v", name, got)
			}
			for _, f := range got.Findings {
				if f.Check == nil || !slices.Contains(only.all(), f.Check) {
					t.Errorf("%s: a finding of a check that this firewall doesn't have: %+v", name, f)
				}
			}
			if only == (Checks{}) && (len(got.Findings) > 0 || len(got.SomeOut) > 0 || len(got.Unresolved) > 0 || len(got.MayHide) > 0) {
				t.Errorf("%s: %+v", name, got)
			}
		}
	}
}

// Nobody knows what a rule of the firewall itself is for. Then it may hide a later one.
func TestAGivenRuleNobodyKnowsMayHide(t *testing.T) {
	all := List{Names: []string{"any"}, All: true}
	first := Rule{Label: "1", Given: true, On: Yes, In: all, Out: all, Services: all, Paths: []Path{{all, all}}, Unknown: map[Question]string{WhatComesFirst: "source"}}
	second := first
	second.Label, second.Given, second.Unknown = "2", false, nil
	for on, want := range map[Answer][]int{Yes: {0}, CantTell: {0}, No: nil} {
		first.On = on
		r, err := Look(t.Context(), []Rule{first, second}, Options{Words: Words{Rule: "rule"}, Checks: Checks{NeverApplies: &checks.Check{ID: "X-1"}}})
		if err != nil || !slices.Equal(r.MayHide, want) || len(r.Findings) > 0 {
			t.Errorf("on %d: may hide %v, want %v; %v, %v", on, r.MayHide, want, r.Findings, err)
		}
	}
}

// Two rules that both keep traffic out are no opposites.
func TestTwoRulesThatStop(t *testing.T) {
	all := List{Names: []string{"any"}, All: true}
	first := Rule{Label: "1", On: Yes, Allows: No, Stops: true, Action: "block", In: all, Out: all, Services: all, Paths: []Path{{all, all}}}
	for action, want := range map[string]checks.Severity{"block": checks.Medium, "reject": checks.Medium, "pass": checks.High} {
		second := first
		second.Label, second.Action, second.Stops = "2", action, action != "pass"
		r, err := Look(t.Context(), []Rule{first, second}, Options{Words: Words{Rule: "rule"}, Checks: Checks{NeverApplies: &checks.Check{ID: "X-1", Severity: checks.Medium}}})
		if err != nil || len(r.Findings) != 1 || r.Findings[0].Severity != want || strings.Contains(r.Findings[0].Detail, "opposite") != (want == checks.High) {
			t.Errorf("block, then %s: %+v %v", action, r, err)
		}
	}
}

func TestAddressesAndPorts(t *testing.T) {
	ranges := func(all ...string) (out []Range) {
		for _, p := range all {
			out = append(out, PrefixRange(netip.MustParsePrefix(p)))
		}
		return out
	}
	for _, c := range []struct {
		ranges []Range
		every  bool
		size   float64
	}{
		{ranges("0.0.0.0/0"), true, 1 << 32},
		{ranges("128.0.0.0/1", "0.0.0.0/1"), true, 1 << 32},
		{ranges("0.0.0.0/1", "128.0.0.0/2", "192.0.0.0/3"), false, 1<<32 - 1<<29},
		{ranges("10.0.0.0/8", "10.1.0.0/16"), false, 1 << 24},
		{[]Range{{From: netip.MustParseAddr("0.0.0.0"), To: netip.MustParseAddr("127.255.255.254")}, ranges("128.0.0.0/1")[0]}, false, 1<<32 - 1},
		{[]Range{{netip.MustParseAddr("0.0.0.1"), netip.MustParseAddr("255.255.255.255")}}, false, 1<<32 - 1},
		{nil, false, 0},
	} {
		if e, n := EveryAddress(c.ranges), Size(c.ranges, false); e != c.every || n != c.size {
			t.Errorf("%v: %v %v", c.ranges, e, n)
		}
	}
	if !EveryAddress(ranges("::/0")) || Size(ranges("::/0"), true) != 1<<125 || Size(ranges("fd00::/8"), true) != 0 {
		t.Error("IPv6")
	}
	// IPv4 and IPv6 stay apart, and the list of the caller stays as it was.
	both := ranges("fd00::/8", "128.0.0.0/1", "0.0.0.0/1")
	before := slices.Clone(both)
	if got := Merged(both); !slices.Equal(got, ranges("0.0.0.0/0", "fd00::/8")) || !slices.Equal(both, before) {
		t.Errorf("merged %v, and the list is %v", got, both)
	}
	if got := RiskyIn("TCP", 1, 65535); len(got) != 12 || slices.Contains(got, "TFTP") {
		t.Errorf("%q", got)
	}
	for port, name := range map[int]string{1433: "MS-SQL", 1434: "MS-SQL", 5900: "VNC"} {
		if got := RiskyIn("TCP", port, port); !slices.Equal(got, []string{name}) {
			t.Errorf("port %d: %q", port, got)
		}
	}
	if got := RiskyIn("UDP", 137, 138); !slices.Equal(got, []string{"NetBIOS"}) {
		t.Errorf("%q", got)
	}
}

// What a rule lets through is a finding only when it is sure that it lets something through.
func TestLookFindsOnlyWhatIsSure(t *testing.T) {
	everything, c := List{Names: []string{"all"}, All: true}, Checks{AllowsEverything: &checks.Check{ID: "everything"}, AllowsAllOutbound: &checks.Check{ID: "outbound"}, LongUnused: &checks.Check{ID: "stale"}, NeverUsed: &checks.Check{ID: "unused"}}
	now, hits := time.Now(), int64(3)
	for name, x := range map[string]struct {
		change   func(*Rule)
		found    string
		limited  int
		noNumber bool
		noSide   int
	}{
		"open":                           {func(*Rule) {}, "everything", 0, false, 0},
		"to the internet":                {func(r *Rule) { r.ToInternet = Yes }, "outbound", 0, false, 0},
		"from the internet to it":        {func(r *Rule) { r.FromInternet, r.ToInternet = Yes, Yes }, "everything", 0, false, 0},
		"maybe from the internet to it":  {func(r *Rule) { r.FromInternet, r.ToInternet = CantTell, Yes }, "", 0, false, 1},
		"the same, but limited":          {func(r *Rule) { r.FromInternet, r.ToInternet, r.Limited = CantTell, Yes, true }, "", 1, false, 0},
		"nobody knows what it does":      {func(r *Rule) { r.Allows = CantTell }, "", 0, false, 0},
		"nobody knows who goes where":    {func(r *Rule) { r.Unknown[WhoGoesWhere] = "source" }, "", 0, false, 0},
		"its counter can't be told":      {func(r *Rule) { r.Unknown[WhetherUsed] = "number" }, "everything", 0, true, 0},
		"used exactly at the limit":      {func(r *Rule) { r.LastUsed = new(time.Time); *r.LastUsed = now.Add(-time.Hour) }, "everything", 0, false, 0},
		"used a moment before the limit": {func(r *Rule) { r.LastUsed = new(time.Time); *r.LastUsed = now.Add(-time.Hour - 1) }, "everything stale", 0, false, 0},
	} {
		r := Rule{Label: "1", On: Yes, Allows: Yes, Logs: Yes, FromInternet: No, ToInternet: No, In: everything, Out: everything, Paths: []Path{{From: everything, To: everything}}, Services: everything, Hits: &hits, Unknown: map[Question]string{}}
		x.change(&r)
		got, err := Look(t.Context(), []Rule{r}, Options{Checks: c, Words: Words{Rule: "rule"}, Now: now, Stale: time.Hour, Counters: true})
		if err != nil {
			t.Fatal(err)
		}
		var found []string
		for _, f := range got.Findings {
			found = append(found, f.Check.ID)
		}
		if strings.Join(found, " ") != x.found || len(got.Limited[c.AllowsEverything]) != x.limited || got.NoNumber != x.noNumber || len(got.NoSide) != x.noSide {
			t.Errorf("%s: found %v, limited %v, no number %t, no side %v", name, found, got.Limited, got.NoNumber, got.NoSide)
		}
	}
}

// A rule may hide a later one only when what comes first is known of both, and a counter counts only when
// it was read.
func TestLookAtTwoRules(t *testing.T) {
	c := Checks{NeverApplies: &checks.Check{ID: "hidden"}, NeverUsed: &checks.Check{ID: "unused"}}
	lan := List{Names: []string{"lan"}}
	for name, x := range map[string]struct {
		change  func(earlier, later *Rule)
		counted bool
		found   string
		mayHide int
	}{
		"the same rule twice":                {func(_, _ *Rule) {}, true, "unused hidden", 0},
		"nobody read the counters":           {func(_, _ *Rule) {}, false, "hidden", 0},
		"the earlier one is limited":         {func(earlier, _ *Rule) { earlier.Limited = true }, false, "", 1},
		"of the earlier one nobody knows it": {func(earlier, _ *Rule) { earlier.Unknown[WhatComesFirst] = "schedule" }, false, "", 0},
		"of the later one nobody knows it":   {func(_, later *Rule) { later.Unknown[WhatComesFirst] = "schedule" }, false, "", 0},
	} {
		var both [2]Rule
		for i := range both {
			both[i] = Rule{On: Yes, Allows: No, In: lan, Out: lan, Paths: []Path{{From: lan, To: lan}}, Services: lan, Hits: new(int64), Unknown: map[Question]string{}}
		}
		x.change(&both[0], &both[1])
		got, err := Look(t.Context(), both[:], Options{Checks: c, Words: Words{Rule: "rule"}, Now: time.Now(), Stale: time.Hour, Counters: x.counted})
		if err != nil {
			t.Fatal(err)
		}
		var found []string
		for _, f := range got.Findings {
			found = append(found, f.Check.ID)
		}
		if strings.Join(found, " ") != x.found || len(got.MayHide) != x.mayHide {
			t.Errorf("%s: found %v, may hide %v", name, found, got.MayHide)
		}
	}
}

// A rule for certain sources is a way out when it opens every port to the internet.
func TestLookForAWayOut(t *testing.T) {
	list := func(names ...string) List { return List{Names: names, All: slices.Contains(names, "all")} }
	c := Checks{AllowsEverything: &checks.Check{ID: "everything"}, AllowsAllOutbound: &checks.Check{ID: "outbound"}}
	for name, x := range map[string]struct {
		change               func(*Rule)
		out, noSide, limited int
		unread               bool
		title                string // the end of the title of a finding
		services             string // what its text says about the services
	}{
		"for some":                           {func(*Rule) {}, 1, 0, 0, false, "", ""},
		"to a server":                        {func(r *Rule) { r.Paths[0].To = list("server") }, 0, 0, 0, false, "", ""},
		"not to the internet":                {func(r *Rule) { r.ToInternet = No }, 0, 0, 0, false, "", ""},
		"nothing from inside":                {func(r *Rule) { r.FromInside = No }, 0, 0, 0, false, "", ""},
		"nobody knows where it leads":        {func(r *Rule) { r.ToInternet = CantTell }, 0, 1, 0, false, "", ""},
		"nobody knows where it comes from":   {func(r *Rule) { r.FromInside = CantTell }, 0, 1, 0, false, "", ""},
		"limited":                            {func(r *Rule) { r.Limited = true }, 0, 0, 1, false, "", ""},
		"all but maybe everybody":            {func(r *Rule) { r.Paths[0].From.Not, r.Paths[0].From.Unclear = true, true }, 0, 0, 1, false, "", ""},
		"for nobody, as far as is known":     {func(r *Rule) { r.Paths[0].From = List{Names: []string{"none"}, Nobody: true, Unclear: true} }, 0, 0, 1, false, "", ""},
		"all but the lan":                    {func(r *Rule) { r.Paths[0].From.Not = true }, 1, 0, 0, false, "", ""},
		"the same from next to the internet": {func(r *Rule) { r.Paths[0].From.Not, r.FromInternet = true, Yes }, 0, 0, 1, false, "", ""},
		"one port":                           {func(r *Rule) { r.Services = list("web") }, 0, 0, 0, false, "", ""},
		"every port by other names":          {func(r *Rule) { r.Services, r.EveryPort = list("low", "high"), true }, 1, 0, 0, false, "", ""},
		"maybe every port":                   {func(r *Rule) { r.Services, r.MayBeEveryPort = list("low"), true }, 0, 0, 0, true, "", ""},
		"maybe every port, not out":          {func(r *Rule) { r.Services, r.MayBeEveryPort, r.ToInternet = list("low"), true, No }, 0, 0, 0, false, "", ""},
		"maybe every port, not from inside":  {func(r *Rule) { r.Services, r.MayBeEveryPort, r.FromInside = list("low"), true, No }, 0, 0, 0, false, "", ""},
		"maybe every port for everybody": {func(r *Rule) {
			r.Services, r.MayBeEveryPort, r.ToInternet, r.Paths[0].From = list("low"), true, No, list("all")
		}, 0, 0, 0, true, "", ""},
		"everybody": {func(r *Rule) { r.Paths[0].From = list("all") }, 0, 0, 0, false, "allows every service to the internet", ", every service, "},
		"everybody by other names": {func(r *Rule) { r.Paths[0].From, r.Services, r.EveryPort = list("all"), list("low", "high"), true }, 0, 0, 0, false,
			"allows every port to the internet", ", every port, through "},
		"everybody by other names, not out": {func(r *Rule) {
			r.Paths[0].From, r.Services, r.EveryPort, r.ToInternet = list("all"), list("low", "high"), true, No
		}, 0, 0, 0, false, "allows every port from everywhere to everywhere", ", every port, through "},
		"by both names": {func(r *Rule) { r.Paths[0].From, r.Services, r.EveryPort = list("all"), list("low", "all"), true }, 0, 0, 0, false,
			"allows every service to the internet", ", every service, "},
	} {
		r := Rule{Label: "1", On: Yes, Allows: Yes, Logs: Yes, FromInternet: No, ToInternet: Yes, FromInside: Yes, In: list("lan"), Out: list("wan"),
			Paths: []Path{{From: list("lan"), To: list("all")}}, Services: list("all"), Unknown: map[Question]string{}}
		x.change(&r)
		got, err := Look(t.Context(), []Rule{r}, Options{Checks: c, Words: Words{Rule: "rule", Everywhere: "All", EveryService: "every service"}})
		if err != nil {
			t.Fatal(err)
		}
		limited := len(got.Limited[c.AllowsAllOutbound]) + len(got.Limited[c.AllowsEverything])
		if len(got.SomeOut) != x.out || len(got.SomeNoSide) != x.noSide || limited != x.limited || got.PortsUnread != x.unread || len(got.NoSide) > 0 || len(got.Findings) > 1 || (len(got.Findings) == 1) != (x.title != "") {
			t.Errorf("%s: out %v, no side %v, limited %d, unread %t, found %+v", name, got.SomeOut, got.SomeNoSide, limited, got.PortsUnread, got.Findings)
		} else if x.title != "" && (!strings.HasSuffix(got.Findings[0].Title, x.title) || !strings.HasPrefix(got.Findings[0].Detail, "All"+x.services)) {
			t.Errorf("%s: %q, %q", name, got.Findings[0].Title, got.Findings[0].Detail)
		}
	}
}

// One rule with services that nobody could look into is enough, wherever it stands.
func TestLookRemembersUnreadPorts(t *testing.T) {
	unread := Rule{Label: "1", On: Yes, Allows: Yes, Logs: Yes, FromInternet: No, ToInternet: Yes, FromInside: Yes, MayBeEveryPort: true,
		Paths: []Path{{From: List{Names: []string{"lan"}}, To: List{Names: []string{"all"}, All: true}}}, Services: List{Names: []string{"low"}}}
	other := unread
	other.Label, other.ToInternet, other.Services = "2", No, List{Names: []string{"high"}}
	for _, all := range [][]Rule{{unread, other}, {other, unread}} {
		if got, err := Look(t.Context(), all, Options{Words: Words{Rule: "rule"}}); err != nil || !got.PortsUnread {
			t.Errorf("%s comes first: %t, %v", all[0].Label, got.PortsUnread, err)
		}
	}
}

// A counter without a hit is no finding when something goes through the rule, or when the counter proves nothing.
func TestLookAtTheCounter(t *testing.T) {
	now, never := time.Now(), int64(0)
	c := Checks{NeverUsed: &checks.Check{ID: "unused"}, LongUnused: &checks.Check{ID: "stale"}}
	for name, x := range map[string]struct {
		change           func(*Rule)
		found            string
		maybe, uncounted int
	}{
		"never": {func(*Rule) {}, "unused", 0, 0},
		"long ago": {func(r *Rule) {
			r.Hits, r.LastUsed = new(int64), new(time.Time)
			*r.Hits, *r.LastUsed = 2, now.Add(-2*time.Hour)
		}, "stale", 0, 0},
		"never, and it is in use":     {func(r *Rule) { r.InUse = true }, "", 0, 0},
		"never, which proves nothing": {func(r *Rule) { r.MayBeUsed = true }, "", 1, 0},
		"long ago, which proves nothing": {func(r *Rule) {
			r.MayBeUsed, r.Hits, r.LastUsed = true, new(int64), new(time.Time)
			*r.Hits, *r.LastUsed = 2, now.Add(-2*time.Hour)
		}, "", 1, 0},
		"a moment ago, which proves it": {func(r *Rule) { r.MayBeUsed, r.Hits, r.LastUsed = true, new(int64), &now; *r.Hits = 2 }, "", 0, 0},
		"no counter, and it is in use":  {func(r *Rule) { r.InUse, r.Hits = true, nil }, "", 0, 1},
	} {
		r := Rule{Label: "1", On: Yes, Allows: No, Hits: &never, UseNote: " So it is.", More: " And more.", Unknown: map[Question]string{}}
		x.change(&r)
		got, err := Look(t.Context(), []Rule{r}, Options{Checks: c, Words: Words{Rule: "rule"}, Now: now, Stale: time.Hour, Counters: true})
		if err != nil {
			t.Fatal(err)
		}
		var found []string
		for _, f := range got.Findings {
			found = append(found, f.Check.ID)
			if !strings.HasSuffix(f.Detail, ". So it is. And more.") {
				t.Errorf("%s: %q", name, f.Detail)
			}
		}
		if strings.Join(found, " ") != x.found || len(got.MayBeUsed) != x.maybe || len(got.NoCounter) != x.uncounted {
			t.Errorf("%s: found %v, may be used %v, no counter %v", name, found, got.MayBeUsed, got.NoCounter)
		}
	}
}

// The finding says which rule is the one that comes first, for whoever wants to say more about both.
func TestLookNamesTheRuleThatHides(t *testing.T) {
	hidden := &checks.Check{ID: "hidden"}
	everything := List{Names: []string{"all"}, All: true}
	rule := func(label string, from List) Rule {
		return Rule{Label: label, On: Yes, Action: "accept", In: from, Out: everything, Services: everything, Paths: []Path{{From: everything, To: everything}}}
	}
	list := []Rule{rule("other", List{Names: []string{"dmz"}}), rule("first", List{Names: []string{"lan"}}), rule("second", List{Names: []string{"lan"}})}
	got, err := Look(t.Context(), list, Options{Checks: Checks{NeverApplies: hidden}, Words: Words{Rule: "rule"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Findings) != 1 || got.Findings[0].Place != 2 || got.Findings[0].HiddenBy != 2 || !strings.Contains(got.Findings[0].Detail, "Rule first comes first") {
		t.Errorf("found %+v", got.Findings)
	}
}

// A rule that has run out hides nothing, and nobody has to look whether it does.
func TestLookPastARuleThatHasRunOut(t *testing.T) {
	hidden := &checks.Check{ID: "hidden"}
	list := List{Names: []string{"lan"}}
	first := Rule{Label: "1", On: Yes, Ends: true, In: list, Out: list, Services: list, Paths: []Path{{From: list, To: list}}}
	second := first
	second.Label, second.Ends = "2", false
	for over, mayHide := range map[string]int{"": 1, "It ended.": 0} {
		first.Over = over
		got, err := Look(t.Context(), []Rule{first, second}, Options{Checks: Checks{NeverApplies: hidden, SwitchedOff: &checks.Check{ID: "off"}}, Words: Words{Rule: "rule"}})
		if err != nil {
			t.Fatal(err)
		}
		if len(got.MayHide) != mayHide || slices.ContainsFunc(got.Findings, func(f Finding) bool { return f.Check == hidden }) {
			t.Errorf("%q: may hide %v, found %+v", over, got.MayHide, got.Findings)
		}
	}
}

// A rule whose times could not be read can be over: it is named, and nothing else is said about it.
func TestLookDoesNotJudgeWithoutTheTimes(t *testing.T) {
	c := Checks{AllowsEverything: &checks.Check{ID: "everything"}, AllowsAllOutbound: &checks.Check{ID: "outbound"}, OpensService: &checks.Check{ID: "service"}, NoLogging: &checks.Check{ID: "logging"},
		NeverApplies: &checks.Check{ID: "hidden"}, NeverUsed: &checks.Check{ID: "unused"}, LongUnused: &checks.Check{ID: "stale"}, SwitchedOff: &checks.Check{ID: "off"}}
	anyone := List{Names: []string{"all"}, All: true}
	open := Rule{Label: "1", On: Yes, Allows: Yes, Logs: No, FromInternet: Yes, ToInternet: Yes, In: anyone, Out: anyone, Paths: []Path{{From: anyone, To: anyone}}, Services: anyone, EveryPort: true, Hits: new(int64), Unknown: map[Question]string{}}
	unread, over, off := open, open, open
	unread.Label, unread.Period, unread.TimesUnread, unread.EndUnclear = "2", "work", true, true
	over.Label, over.Over = "3", "It ended."
	off.Label, off.On, off.TimesUnread = "4", No, true
	got, err := Look(t.Context(), []Rule{unread, open, over, off}, Options{Checks: c, Words: Words{Rule: "rule"}, Now: time.Now(), Stale: time.Hour, Counters: true})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.TimesUnread, []string{"2"}) || got.Endless != nil || got.On != 3 || !slices.Equal(got.Active, []bool{false, true, false, false}) {
		t.Errorf("not judged %q, end unclear %q, %d on, active %v", got.TimesUnread, got.Endless, got.On, got.Active)
	}
	var found []string
	for _, f := range got.Findings {
		found = append(found, f.Check.ID+" "+string(rune('1'+f.Place)))
	}
	if want := []string{"everything 2", "logging 2", "unused 2", "off 3", "off 4"}; !slices.Equal(found, want) {
		t.Errorf("found %q, want %q", found, want)
	}
}

// Two actions that the reader doesn't know look the same in a sentence, and are still two.
func TestLookComparesTheActionsThemselves(t *testing.T) {
	c := Checks{AllowsEverything: &checks.Check{}, AllowsAllOutbound: &checks.Check{}, OpensService: &checks.Check{}, NoLogging: &checks.Check{}, NeverApplies: &checks.Check{Severity: checks.Medium}, SwitchedOff: &checks.Check{}}
	lan := List{Names: []string{"lan"}}
	rule := func(action, shown string) Rule {
		return Rule{Label: action, On: Yes, Allows: No, Action: action, ActionShown: shown, In: lan, Out: lan, Paths: []Path{{From: lan, To: lan}}, Services: lan, Unknown: map[Question]string{}}
	}
	for name, x := range map[string]struct {
		first, second Rule
		says          string
	}{
		"two unknown ones": {rule("learn", "another one"), rule("redirect", "another one"), "(" + checks.Name("another one") + " instead of " + checks.Name("another one") + ")"},
		"as they are":      {rule("pass", ""), rule("block", ""), "(" + checks.Name("pass") + " instead of " + checks.Name("block") + ")"},
	} {
		got, err := Look(t.Context(), []Rule{x.first, x.second}, Options{Checks: c, Words: Words{Rule: "rule"}})
		if err != nil || len(got.Findings) != 1 {
			t.Fatalf("%s: %+v, %v", name, got, err)
		}
		if f := got.Findings[0]; f.Severity != checks.High || !strings.Contains(f.Detail, x.says) {
			t.Errorf("%s: %s, %s", name, f.Severity, f.Detail)
		}
	}
}

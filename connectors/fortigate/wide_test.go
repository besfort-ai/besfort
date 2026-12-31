// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate_test

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/connectors/fortigate"
)

// wideOffice has a network, a DMZ and two ways to the internet. Its policies allow every service from
// the network to the first one.
func wideOffice(n int, change func(i int, p *fortigate.Policy)) fortigate.ReviewInput {
	in := fortigate.ReviewInput{Interfaces: []fortigate.Interface{{Name: "lan", Role: "lan"}, {Name: "dmz", Role: "dmz"}, {Name: "wan1", Role: "wan"}, {Name: "wan2", Role: "wan"}}}
	for i := range n {
		p := fortigate.Policy{ID: i + 1, Enabled: true, Action: "accept", From: []string{"lan"}, To: []string{"wan1"}, Sources: []string{fmt.Sprintf("LAN-%d", i+1)}, Destinations: []string{"all"},
			Services: []string{"ALL"}, Schedule: "always", Logging: "all", SecurityProfiles: []string{"ips"}, SSLInspection: "deep-inspection"}
		if change != nil {
			change(i, &p)
		}
		in.Policies = append(in.Policies, p)
	}
	return in
}

func wide(rep *fortigate.Report) (out []fortigate.Finding) {
	for _, f := range rep.Findings {
		if f.ID == "FGT-001" || f.ID == "FGT-002" {
			out = append(out, f)
		}
	}
	return out
}

// Policies for certain sources come together, for each way out.
func TestWidePoliciesForCertainSources(t *testing.T) {
	t.Parallel()
	rep := fortigate.Review(wideOffice(8, func(i int, p *fortigate.Policy) {
		p.Name = fmt.Sprintf("Out %d", i+1)
		switch i {
		case 2:
			p.To = []string{"wan2"}
		case 3:
			p.To = []string{"wan2", "wan1"}
		case 5:
			p.To = []string{"wan1", "wan2"}
		case 6:
			p.Sources = []string{"all"}
		}
	}))
	got := wide(rep)
	if len(got) != 4 || got[0].Object != "policy 7 (Out 7)" || got[0].PolicyID != 7 || got[0].Policies != nil {
		t.Fatalf("%+v", got)
	}
	for i, x := range []struct {
		object, title string
		policies      []int
	}{
		{"policies to wan1", "4 policies for certain sources allow every port to the internet through wan1", []int{1, 2, 5, 8}},
		{"policies to wan2", "One policy for certain sources allows every port to the internet through wan2", []int{3}},
		{"policies to wan1,wan2", "2 policies for certain sources allow every port to the internet through wan1, wan2", []int{4, 6}},
	} {
		if f := got[i+1]; f.ID != "FGT-002" || f.Severity != fortigate.Medium || f.Object != x.object || f.Title != x.title || !slices.Equal(f.Policies, x.policies) || f.PolicyID != 0 || f.Rule != "any_any_accept" || f.Recommendation == "" {
			t.Errorf("%+v", f)
		}
	}
	if rep.CountsByRule["any_any_accept"] != 4 {
		t.Errorf("%v", rep.CountsByRule)
	}
	const detail = "Destination all, and every service or at least every TCP and UDP port, but only for certain sources. "
	if d := got[1].Detail; d != detail+"They are policies 1 (Out 1), 2 (Out 2), 5 (Out 5), 8 (Out 8)." {
		t.Error(d)
	}
	if d := got[2].Detail; d != detail+"It is policy 3 (Out 3)." {
		t.Error(d)
	}
}

// Interfaces and services stand in the sentence with a blank between them.
func TestUnprotectedNamesItsLists(t *testing.T) {
	t.Parallel()
	in := wideOffice(2, func(i int, p *fortigate.Policy) {
		p.From, p.To, p.Sources, p.Destinations = []string{"wan1", "wan2"}, []string{"dmz"}, []string{"all"}, []string{"web4"}
		p.Services, p.SecurityProfiles = [][]string{{"HTTPS", "RDP"}, {"HTTPS", "HTTP"}}[i], nil
	})
	in.Policies[1].Destinations = []string{"web5"}
	s := fmt.Sprint(fortigate.Review(in).Findings)
	for _, want := range []string{"to web4 on HTTPS, RDP.", "to web5 on HTTPS, HTTP. Neither IPS"} {
		if !strings.Contains(s, "Traffic from wan1, wan2 with source all is allowed "+want) {
			t.Errorf("want %q in %s", want, s)
		}
	}
}

// The title names three interfaces, and what the finding is about names all.
func TestWidePolicyToManyInterfaces(t *testing.T) {
	t.Parallel()
	in := wideOffice(1, func(_ int, p *fortigate.Policy) { p.To = []string{"wan1", "wan2", "wan3", "wan4", "wan5"} })
	got := wide(fortigate.Review(in))
	if len(got) != 1 || got[0].Object != "policies to wan1,wan2,wan3,wan4,wan5" || !strings.HasSuffix(got[0].Title, " through wan1, wan2, wan3 and 2 more") {
		t.Errorf("%+v", got)
	}
}

// "any" is no name of an interface.
func TestWidePolicyToAnyInterface(t *testing.T) {
	t.Parallel()
	got := wide(fortigate.Review(wideOffice(1, func(_ int, p *fortigate.Policy) { p.To = []string{"any"} })))
	if len(got) != 1 || !strings.HasSuffix(got[0].Title, " to the internet through any interface") {
		t.Errorf("%+v", got)
	}
}

// The finding names five policies, and has the numbers of all. The printed report has them too.
func TestManyWidePolicies(t *testing.T) {
	t.Parallel()
	rep := fortigate.Review(wideOffice(40, func(i int, p *fortigate.Policy) {
		if i == 1 || i == 30 {
			p.ID, p.NotSent = 0, []string{"policyid"}
		}
	}))
	got := wide(rep)
	if len(got) != 1 || len(got[0].Policies) != 38 || slices.Contains(got[0].Policies, 0) || !strings.HasPrefix(got[0].Title, "40 policies ") ||
		!strings.HasSuffix(got[0].Detail, "They are policies 1, at place 2 of the list, 3, 4, 5 and 35 more. The FortiGate left out the numbers of 2.") {
		t.Fatalf("%+v", got)
	}
	if s := rep.Markdown(); !strings.Contains(s, "\n\nAll of them: 1, 3, 4, 5, 6, 7,") || !strings.Contains(s, ", 39, 40.\n") {
		t.Error(s)
	}
	if s := fortigate.Review(wideOffice(5, nil)).Markdown(); strings.Contains(s, "All of them") {
		t.Error(s)
	}
}

// Which policies count, and which nobody can judge.
func TestWhichPoliciesAreWide(t *testing.T) {
	t.Parallel()
	unread := []fortigate.Interface{{Name: "lan", Role: "lan"}, {Name: "wan1", Role: "wan"}, {Name: "port9", NotSent: []string{"role"}}}
	for name, x := range map[string]struct {
		change func(p *fortigate.Policy)
		ports  []fortigate.Interface
		want   string // the finding, or "unsure"
	}{
		"for a network":    {func(p *fortigate.Policy) {}, nil, "FGT-002 policies to wan1"},
		"for two networks": {func(p *fortigate.Policy) { p.Sources = []string{"none", "LAN"} }, nil, "FGT-002 policies to wan1"},
		"in IPv6": {func(p *fortigate.Policy) {
			p.Sources, p.Destinations, p.Sources6, p.Destinations6 = nil, nil, []string{"LAN6"}, []string{"all"}
		}, nil, "FGT-002 policies to wan1"},
		"for all in IPv4, a network in IPv6": {func(p *fortigate.Policy) {
			p.Sources, p.Sources6, p.Destinations6 = []string{"all"}, []string{"LAN6"}, []string{"all"}
		}, nil, "FGT-002 policy 1"},
		"for a list of FortiGuard":            {func(p *fortigate.Policy) { p.Sources, p.SourceServices = nil, []string{"Google-Gmail"} }, nil, "FGT-002 policies to wan1"},
		"to any interface":                    {func(p *fortigate.Policy) { p.To = []string{"any"} }, nil, "FGT-002 policies to any"},
		"for nobody":                          {func(p *fortigate.Policy) { p.Sources = []string{"none"} }, nil, ""},
		"without a source":                    {func(p *fortigate.Policy) { p.Sources = nil }, nil, ""},
		"blocked":                             {func(p *fortigate.Policy) { p.Action = "deny" }, nil, ""},
		"for a server":                        {func(p *fortigate.Policy) { p.Destinations = []string{"Server"} }, nil, ""},
		"for one service":                     {func(p *fortigate.Policy) { p.Services = []string{"HTTPS"} }, nil, ""},
		"between own networks":                {func(p *fortigate.Policy) { p.To = []string{"dmz"} }, nil, ""},
		"from the internet":                   {func(p *fortigate.Policy) { p.From, p.To = []string{"wan2"}, []string{"wan1"} }, nil, ""},
		"from any interface":                  {func(p *fortigate.Policy) { p.From = []string{"any"} }, nil, "FGT-002 policies to wan1"},
		"from any to any":                     {func(p *fortigate.Policy) { p.From, p.To = []string{"any"}, []string{"any"} }, nil, "FGT-002 policies to any"},
		"from inside and outside":             {func(p *fortigate.Policy) { p.From = []string{"wan2", "lan"} }, nil, "FGT-002 policies to wan1"},
		"from both ways outside":              {func(p *fortigate.Policy) { p.From = []string{"wan1", "wan2"} }, nil, ""},
		"from outside and nobody knows where": {func(p *fortigate.Policy) { p.From = []string{"wan1", "port9"} }, unread, "unsure"},
		"from inside and nobody knows where":  {func(p *fortigate.Policy) { p.From = []string{"port9", "lan"} }, unread, "FGT-002 policies to wan1"},
		"from a zone with both":               {func(p *fortigate.Policy) { p.From = []string{"mixed"} }, nil, "FGT-002 policies to wan1"},
		"from a zone outside":                 {func(p *fortigate.Policy) { p.From = []string{"outer"} }, nil, ""},
		"from a zone, a member left out":      {func(p *fortigate.Policy) { p.From = []string{"nameless"} }, nil, "unsure"},
		"from a zone, a member without role":  {func(p *fortigate.Policy) { p.From = []string{"half"} }, unread, "unsure"},
		"for certain users":                   {func(p *fortigate.Policy) { p.Users = []string{"IT"} }, nil, "unsure"},
		"to nobody knows where":               {func(p *fortigate.Policy) { p.To = []string{"port9"} }, unread, "unsure"},
		"from nobody knows where":             {func(p *fortigate.Policy) { p.From = []string{"port9"} }, unread, "unsure"},
	} {
		in := wideOffice(1, func(_ int, p *fortigate.Policy) { x.change(p) })
		in.Zones = map[string][]string{"mixed": {"wan2", "dmz"}, "outer": {"wan2"}, "nameless": {"wan2", ""}, "half": {"wan1", "port9"}}
		if x.ports != nil {
			in.Interfaces = x.ports
		}
		rep, got := fortigate.Review(in), ""
		for _, f := range wide(rep) {
			got = f.ID + " " + f.Object
		}
		for _, g := range rep.NotChecked {
			if g.ID == "FGT-002" && strings.Contains(g.Reason, "Not judged: policy 1. ") {
				got += "unsure"
			}
		}
		if got != x.want {
			t.Errorf("%s: %q, want %q\n%+v", name, got, x.want, rep.NotChecked)
		}
	}
}

// Without the services, only the name ALL says that every port is open. The report names both checks then.
func TestWidePoliciesWithoutTheServices(t *testing.T) {
	t.Parallel()
	for name, x := range map[string]struct {
		change func(p *fortigate.Policy)
		want   string
	}{
		"one of your own": {func(p *fortigate.Policy) { p.Services = []string{"Both"} }, "gap gap"},
		"for everybody":   {func(p *fortigate.Policy) { p.Services, p.Sources = []string{"Both"}, []string{"all"} }, "gap gap"},
		"for everybody, inside": {func(p *fortigate.Policy) {
			p.Services, p.Sources, p.To = []string{"Both"}, []string{"all"}, []string{"dmz"}
		}, "gap gap"},
		"from any interface":          {func(p *fortigate.Policy) { p.Services, p.From = []string{"Both"}, []string{"any"} }, "gap gap"},
		"every port in two":           {func(p *fortigate.Policy) { p.Services = []string{"ALL_TCP", "ALL_UDP"} }, "gap gap"},
		"ALL":                         {func(p *fortigate.Policy) {}, "FGT-002"},
		"a name of FortiOS":           {func(p *fortigate.Policy) { p.Services = []string{"RDP"} }, ""},
		"to one server":               {func(p *fortigate.Policy) { p.Services, p.Destinations = []string{"Both"}, []string{"Server"} }, ""},
		"for a network, inside":       {func(p *fortigate.Policy) { p.Services, p.To = []string{"Both"}, []string{"dmz"} }, ""},
		"for a network, from outside": {func(p *fortigate.Policy) { p.Services, p.From = []string{"Both"}, []string{"wan2"} }, ""},
		"blocked":                     {func(p *fortigate.Policy) { p.Services, p.Action = []string{"Both"}, "deny" }, ""},
	} {
		in := wideOffice(1, func(_ int, p *fortigate.Policy) { x.change(p) })
		in.ServicesUnread = errors.New("refused")
		rep := fortigate.Review(in)
		var got []string
		for _, f := range wide(rep) {
			got = append(got, f.ID)
		}
		for _, g := range rep.NotChecked {
			if (g.ID == "FGT-001" || g.ID == "FGT-002") && strings.Contains(g.Reason, "The services could not be read.") {
				got = append(got, "gap")
			}
		}
		if strings.Join(got, " ") != x.want {
			t.Errorf("%s: %q, want %q\n%+v", name, got, x.want, rep.NotChecked)
		}
	}
	in := wideOffice(1, func(_ int, p *fortigate.Policy) { p.Services, p.Sources = []string{"Both"}, []string{"all"} })
	in.Interfaces, in.ServicesUnread = nil, errors.New("refused")
	for _, reason := range []string{"The FortiGate sent no interfaces at all.", "The services could not be read."} {
		if rep := fortigate.Review(in); !slices.ContainsFunc(rep.NotChecked, func(g fortigate.Gap) bool { return g.ID == "FGT-002" && strings.Contains(g.Reason, reason) }) {
			t.Errorf("without services and interfaces, FGT-002 doesn't say %q: %+v", reason, rep.NotChecked)
		}
	}
	if rep := fortigate.Review(wideOffice(1, func(_ int, p *fortigate.Policy) { p.Services = []string{"Both"} })); strings.Contains(fmt.Sprint(rep.NotChecked), "The services could not be read.") {
		t.Errorf("a gap although nothing was refused: %+v", rep.NotChecked)
	}
}

// A list that is turned around: everybody but one is a source like others. But nobody can tell
// what everything but one destination leaves open.
func TestWidePoliciesWithNegatedLists(t *testing.T) {
	t.Parallel()
	for _, x := range []struct{ field, list, name, want string }{
		{"srcaddr-negate", "srcaddr", "PC", "FGT-002 policies to wan1"},
		{"srcaddr-negate", "srcaddr", "Most", "unsure"}, // perhaps everybody is kept out
		{"dstaddr-negate", "dstaddr", "PC", "unsure"},
		{"service-negate", "service", "HTTPS", "unsure"},
		{"service-negate", "service", "ALL", ""},
	} {
		conn, m := lab(t, time.Now())
		p := map[string]any{"policyid": 1, "action": "accept", "status": "enable", "srcintf": named("lan"), "dstintf": named("wan1"), "srcaddr": named("PC"), "dstaddr": named("all"), "service": named("ALL"), "schedule": "always", x.field: "enable"}
		p[x.list] = named(x.name)
		if err := errors.Join(m.SetResults(fortigate.PathPolicies, []any{p}),
			m.SetResults(fortigate.PathInterfaces, []any{map[string]any{"name": "lan", "role": "lan"}, map[string]any{"name": "wan1", "role": "wan"}}),
			m.SetResults(fortigate.PathAddresses, []any{map[string]any{"name": "PC", "type": "ipmask", "subnet": "10.0.0.5 255.255.255.255"}, map[string]any{"name": "World", "type": "ipmask", "subnet": "0.0.0.0 0.0.0.0"}}),
			m.SetResults(fortigate.PathAddrGroups, []any{map[string]any{"name": "Most", "member": named("World"), "exclude": "enable", "exclude-member": named("PC")}})); err != nil {
			t.Fatal(err)
		}
		d, _ := conn.Device("")
		rep, err := conn.Review(t.Context(), d)
		if err != nil {
			t.Fatal(err)
		}
		got := ""
		for _, f := range wide(rep) {
			got = f.ID + " " + f.Object
		}
		for _, g := range rep.NotChecked {
			if g.ID == "FGT-002" && strings.Contains(g.Reason, "Not judged: policy 1. ") {
				got += "unsure"
			}
		}
		if got != x.want {
			t.Errorf("%s of %s: %q, want %q\n%+v", x.field, x.name, got, x.want, rep.NotChecked)
		}
	}
}

func named(name string) []any { return []any{map[string]any{"name": name}} }

// The combined finding also says what limits a policy in time, for those that it names.
func TestWidePoliciesKeepTheirNotes(t *testing.T) {
	t.Parallel()
	got := wide(fortigate.Review(wideOffice(7, func(i int, p *fortigate.Policy) {
		if i == 1 || i == 5 {
			p.Schedule = "Office hours"
		}
	})))
	if len(got) != 1 || !strings.HasSuffix(got[0].Detail, "policies 1, 2, 3, 4, 5 and 2 more. Policy 2: It applies only during its schedule, Office hours.") {
		t.Errorf("%+v", got)
	}
}

// Services of any name that open every port together count like ALL.
func TestServicesForEveryPort(t *testing.T) {
	t.Parallel()
	zero, tcp, udp := int64(0), int64(6), int64(17)
	services := []fortigate.Service{
		{Name: "Both", Protocol: "TCP/UDP/SCTP", TCP: "1-65535", UDP: "1-65535"},
		{Name: "FromAny", Protocol: "TCP/UDP/SCTP", TCP: "1-65535:1-65535", UDP: "0-65535:0-65535"},
		{Name: "FromHigh", Protocol: "TCP/UDP/SCTP", TCP: "1-65535:1024-65535", UDP: "1-65535"},
		{Name: "OnlyTCP", Protocol: "TCP/UDP/SCTP", TCP: "1-65535"},
		{Name: "OnlyUDP", Protocol: "TCP/UDP/SCTP", UDP: "1-65535"},
		{Name: "Low", Protocol: "TCP/UDP/SCTP", TCP: "1-1023", UDP: "20000-65535 1-20000"},
		{Name: "High", Protocol: "TCP/UDP/SCTP", TCP: "1024-65535"},
		{Name: "Higher", Protocol: "TCP/UDP/SCTP", TCP: "1025-65535"},
		{Name: "NotTheLast", Protocol: "TCP/UDP/SCTP", TCP: "1-65534", UDP: "1-65535"},
		{Name: "NotTheFirst", Protocol: "TCP/UDP/SCTP", TCP: "2-65535", UDP: "1-65535"},
		{Name: "Protocols", Protocol: "IP", Number: &zero},
		{Name: "TCP", Protocol: "IP", Number: &tcp},
		{Name: "UDP", Protocol: "IP", Number: &udp},
		{Name: "Twice", Protocol: "TCP/UDP/SCTP", TCP: "1-65535 80", UDP: "1-65535 53 53-60"},
		{Name: "Unknown", Protocol: "IP"},
		{Name: "ToOne", Protocol: "TCP/UDP/SCTP", TCP: "1-65535", UDP: "1-65535", OnlyTo: []string{"192.0.2.1"}},
		{Name: "ForApps", Protocol: "TCP/UDP/SCTP", TCP: "1-65535", UDP: "1-65535", ByApp: true},
		{Name: "Group", Kind: "group", Members: []string{"Inner", "High"}},
		{Name: "Inner", Kind: "group", Members: []string{"Low", "HTTPS"}},
		{Name: "GroupWithALL", Kind: "group", Members: []string{"ALL"}},
		{Name: "Circle", Kind: "group", Members: []string{"Circle", "Low"}},
		{Name: "ALL_TCP", Protocol: "TCP/UDP/SCTP", TCP: "1-65535"},
		{Name: "ALL_UDP", Protocol: "TCP/UDP/SCTP", UDP: "1-65535"},
	}
	for names, want := range map[string]bool{
		"ALL": true, "Both": true, "FromAny": true, "OnlyTCP OnlyUDP": true, "Low High": true, "Group": true, "Protocols": true, "TCP OnlyUDP": true, "OnlyTCP UDP": true, "Twice": true, "ALL Both": true,
		"GroupWithALL": true, "ALL_TCP ALL_UDP": true, "HTTPS Both": true, "FromHigh OnlyTCP": true,
		"FromHigh": false, "OnlyTCP": false, "OnlyUDP": false, "ALL_TCP": false, "ALL_UDP": false, "Low": false, "Low Higher": false, "NotTheLast": false, "NotTheFirst": false, "TCP": false,
		"Unknown": false, "ToOne": false, "ForApps": false, "Inner": false, "Circle": false, "Missing": false, "ToOne OnlyTCP": false,
	} {
		for _, source := range []string{"all", "LAN"} {
			in := wideOffice(1, func(_ int, p *fortigate.Policy) { p.Sources, p.Services = []string{source}, strings.Fields(names) })
			in.Services = services
			got := wide(fortigate.Review(in))
			if len(got) == 1 != want {
				t.Errorf("%s for %s: %+v", names, source, got)
				continue
			}
			if want && source == "all" && names != "ALL" && names != "ALL Both" && (got[0].Title != "Outbound policy 1 allows every port to the internet" ||
				!strings.Contains(got[0].Detail, "every port, through "+strings.Join(strings.Fields(names), ", ")+", from lan")) {
				t.Errorf("%s: %+v", names, got[0])
			}
		}
	}
	in := wideOffice(1, func(_ int, p *fortigate.Policy) { p.Sources, p.Services = []string{"all"}, []string{"ALL", "Both"} })
	in.Services = services
	if got := wide(fortigate.Review(in)); len(got) != 1 || got[0].Title != "Outbound policy 1 allows every service to the internet" || !strings.Contains(got[0].Detail, "destination all, service ALL, from") {
		t.Errorf("%+v", got)
	}
	in = wideOffice(1, func(_ int, p *fortigate.Policy) {
		p.Sources, p.Services, p.To = []string{"all"}, []string{"Both"}, []string{"dmz"}
	})
	in.Services = services
	if got := wide(fortigate.Review(in)); len(got) != 1 || got[0].ID != "FGT-001" || got[0].Title != "Policy 1 allows every port from everywhere to everywhere" {
		t.Errorf("%+v", got)
	}
	in.Policies[0].Negated = true // now it is for everything but this service
	if got := wide(fortigate.Review(in)); len(got) != 0 {
		t.Errorf("%+v", got)
	}
}

// When several things are missing, a check has the reason of each. The one that explains why there
// is no finding must not be missing.
func TestWidePolicyWithSeveralRefused(t *testing.T) {
	t.Parallel()
	in := wideOffice(3, func(i int, p *fortigate.Policy) {
		switch i {
		case 1:
			p.From, p.To, p.Services = []string{"virtual-wan-link"}, []string{"lan"}, []string{"RDP"}
		case 2:
			p.To, p.SecurityProfiles, p.ProfileGroup = []string{"virtual-wan-link"}, nil, "office"
		}
	})
	in.Interfaces, in.InterfacesUnread, in.AddressesUnread = nil, true, errors.New("HTTP 403")
	reasons := map[string]string{}
	for _, g := range fortigate.Review(in).NotChecked {
		reasons[g.ID] = g.Reason
	}
	for id, second := range map[string]string{"FGT-002": "address objects for IPv4 could not be read", "FGT-003": "address objects for IPv4 could not be read", "FGT-005": "are in the profile group"} {
		if !strings.Contains(reasons[id], "may not read the interfaces") || !strings.Contains(reasons[id], second) {
			t.Errorf("%s has to say both, %q too: %s", id, second, reasons[id])
		}
	}
}

// Without the role WAN, a member of the SD-WAN without a role can lead anywhere. One with the role
// LAN or DMZ is your own, for what goes out and for what comes in.
func TestWidePolicyBetweenSDWANMembers(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		wan1, port5 string
		want        int
	}{{"wan", "undefined", 1}, {"undefined", "undefined", 0}, {"undefined", "", 0}, {"undefined", "lan", 1}, {"undefined", "dmz", 1}, {"", "lan", 1}} {
		in := wideOffice(2, func(i int, p *fortigate.Policy) {
			p.From, p.To = []string{"virtual-wan-link"}, []string{"virtual-wan-link"}
			if i == 1 { // a server for the whole internet, without IPS
				p.Sources, p.Services, p.SecurityProfiles = []string{"all"}, []string{"HTTPS"}, []string{}
			}
		})
		in.Interfaces = nil
		for name, role := range map[string]string{"wan1": c.wan1, "port5": c.port5} {
			ifc := fortigate.Interface{Name: name, Role: role}
			if role == "" {
				ifc.NotSent = []string{"role"}
			}
			in.Interfaces = append(in.Interfaces, ifc)
		}
		in.Zones = map[string][]string{"virtual-wan-link": {"wan1", "port5"}}
		if got := wide(fortigate.Review(in)); len(got) != c.want {
			t.Errorf("roles %q and %q: %d findings, want %d: %+v", c.wan1, c.port5, len(got), c.want, got)
		}
		open := 0
		for _, f := range fortigate.Review(in).Findings {
			if f.ID == "FGT-011" && strings.HasPrefix(f.Title, "Policy 2 ") {
				open++
			}
		}
		if open != c.want {
			t.Errorf("roles %q and %q: %d findings about the server, want %d", c.wan1, c.port5, open, c.want)
		}
	}
}

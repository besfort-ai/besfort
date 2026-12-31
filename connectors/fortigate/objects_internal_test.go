// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/internal/rules"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

// lookedAt has the fields of a policy that say which traffic it is for, and more for some checks.
// A new field of Policy has to go here or into notLookedAt.
var (
	lookedAt = []string{"Enabled", "Action", "From", "To", "Sources", "Destinations", "Sources6", "Destinations6", "InternetServices", "SourceServices",
		"Services", "who", "Schedule", "Expires", "OtherLimits", "negatedLists"}
	profileParts = []string{"profiles", "ProfileGroup", "NoProfileChosen"}
	notLookedAt  = []string{"ID", "Name", "Comment", "Users", "InspectionMode", "SecurityProfiles",
		"Unsure", "Negated", "from6", "to6", "againstAttacks", "textLeftOut", "inside", "unclearLists", "ends", "alsoNames", "alsoNegated", "alsoUnclear"} // these follow from others, or no check looks at them
)

// oneOfEach has two policies, and something behind each name in them. "x" is there for every kind.
func oneOfEach() ReviewInput {
	p := Policy{ID: 7, Name: "Seven", Enabled: true, Action: "accept", From: []string{"zone"}, To: []string{"wan1"}, Sources: []string{"net"}, Destinations: []string{"group", "published"},
		Services: []string{"web"}, Schedule: "summer", Logging: "all"}
	hidden := p
	hidden.ID = 8
	hidden.Sources, hidden.Destinations = []string{"all"}, []string{"all"} // so that it shares nothing with the earlier one but the interfaces
	hidden.Services, hidden.Schedule = []string{"ALL"}, "always"
	return ReviewInput{
		Policies:   []Policy{p, hidden},
		Interfaces: []Interface{{Name: "x", Role: "lan"}, {Name: "lan1", Role: "lan"}, {Name: "wan1", Role: "wan", AdminAccess: []string{"https"}, AdminAccess6: []string{"ssh"}, SecondAddresses: []SecondAddress{{Address: "192.0.2.8/24", AdminAccess: []string{"https", "ping"}}}}},
		Zones:      map[string][]string{"zone": {"lan1"}},
		Addresses:  map[string]AddressObject{"net": {}, "group": {members: []string{"inner"}}, "inner": {}, "x": {}, "host": {}},
		Addresses6: map[string]AddressObject{"x": {}},
		Forwards: [2][]NATRule{{{Name: "published", Members: []string{"server"}}, {Name: "server", Type: "server-load-balance", Outside: []string{"192.0.2.5"}, OnlyFrom: []string{"198.51.100.0/24"}, Enabled: new(bool),
			Servers: []NATServer{{Address: "10.0.0.5", Port: "443"}, {Address: "host"}}, objects: []string{"host"}, clients: []string{`""`, `""`}, Services: []string{"x"}, Comment: "x"}}},
		Services:     []Service{{Name: "web", Members: []string{"HTTP"}}, {Name: "HTTP", TCP: "80"}, {Name: "ALL"}, {Name: "x"}},
		ScheduleEnds: map[string]time.Time{"summer": time.Unix(2e9, 0)}, scheduleTimes: map[string][]string{"summer": {"1-2000000000"}},
	}
}

func markOf(in ReviewInput, f Finding) string {
	marks := in.objects(context.Background(), sdk.Fingerprint(sdk.WithFingerprint(context.Background(), []byte("one"))))(f)
	for _, mark := range marks {
		return mark
	}
	return ""
}

// change gives a field another value than the one it has.
func change(t *testing.T, v reflect.Value) {
	t.Helper()
	switch v.Kind() {
	case reflect.Bool:
		v.SetBool(!v.Bool())
	case reflect.Int:
		v.SetInt(v.Int() + 1)
	case reflect.String:
		v.SetString(v.String() + "x")
	case reflect.Slice:
		v.Set(reflect.Append(v, reflect.ValueOf("x")))
	default:
		t.Fatalf("a field of the kind %s", v.Kind())
	}
}

// Each field of a policy counts for the checks that look at it, and for no other one.
func TestEveryFieldOfAPolicy(t *testing.T) {
	t.Parallel()
	traffic := func(more ...string) []string { return slices.Concat(lookedAt, more) }
	for id, fields := range map[string][]string{
		"FGT-001": traffic(), "FGT-003": traffic(), "FGT-006": traffic(append(profileParts, "SSLInspection", "Logging", "NAT")...), "FGT-007": traffic(), "FGT-008": traffic(),
		"FGT-002": traffic(append(profileParts, "Logging")...), "FGT-004": traffic(append(profileParts, "Logging")...),
		"FGT-005": traffic(append(profileParts, "SSLInspection")...),
		"FGT-009": {"Enabled", "Action", "Schedule", "Expires"},
		"FGT-011": traffic(profileParts...),
	} {
		f := Finding{PolicyID: 8, hiddenBy: 1}
		f.ID = id
		before := markOf(oneOfEach(), f)
		if before == "" {
			t.Fatalf("%s has no fingerprint", id)
		}
		policy := reflect.TypeFor[Policy]()
		for i := range policy.NumField() {
			name := policy.Field(i).Name
			in := oneOfEach()
			p := &in.Policies[1]
			switch name {
			case "NotSent":
				p.NotSent = []string{"nat"}
				if got := markOf(in, f); got != "" {
					t.Errorf("%s: something is missing, and there is a fingerprint", id)
				}
				continue
			case "ownServices", "unsaid":
				p.ownServices, p.unsaid = name == "ownServices", name == "unsaid"
				if got := markOf(in, f); (got == "") != slices.Contains(fields, "Services") {
					t.Errorf("%s, %s: %q", id, name, got)
				}
				continue
			case "Expires":
				p.Expires, p.ends = "x", time.Unix(3e9, 0)
			case "Schedule":
				p.Schedule = "summer"
			case "profiles":
				p.profiles = []string{"ips-sensor: default"}
			case "who":
				p.who = []string{"groups: x"}
			case "negatedLists":
				p.negatedLists = []string{"srcaddr"}
			case "from6", "to6", "againstAttacks", "textLeftOut", "inside", "unclearLists", "ends", "alsoNames", "alsoNegated", "alsoUnclear", "ID",
				"toProxy", "inbound", "outbound", // only find_deciding_rule looks at these three
				"handling": // only for the change that a finding proposes. No check looks at it
				continue
			default:
				change(t, reflect.ValueOf(p).Elem().Field(i))
			}
			known := slices.Concat(lookedAt, notLookedAt, profileParts, []string{"Logging", "SSLInspection", "NAT"})
			if !slices.Contains(known, name) {
				t.Errorf("a new field, %s: does a check look at it?", name)
			}
			if got := markOf(in, f); got == "" || (got != before) != slices.Contains(fields, name) {
				t.Errorf("%s, another %s: changed %v", id, name, got != before)
			}
		}
	}
}

// The same for what is behind the names, for a check that looks at the traffic. The earlier policy
// has the names here, so it also tests what a finding about a hidden policy keeps of that one.
func TestEverythingBehindTheNamesOfAPolicy(t *testing.T) {
	t.Parallel()
	for name, x := range map[string]struct {
		change func(in *ReviewInput)
		gone   bool // there is no fingerprint any more
	}{
		"the earlier action":         {func(in *ReviewInput) { in.Policies[0].Action = "deny" }, false},
		"the earlier sources":        {func(in *ReviewInput) { in.Policies[0].Sources = []string{"inner"} }, false},
		"the earlier one incomplete": {func(in *ReviewInput) { in.Policies[0].NotSent = []string{"nat"} }, true},
		"another earlier one":        {func(in *ReviewInput) { in.Policies[0].ID = 6 }, false},
		"a range": {func(in *ReviewInput) {
			in.Addresses["inner"] = AddressObject{ranges: []rules.Range{{From: netip.MustParseAddr("10.0.0.1"), To: netip.MustParseAddr("10.0.0.9")}}}
		}, false},
		"a DNS name":                        {func(in *ReviewInput) { in.Addresses["inner"] = AddressObject{exact: []string{"example.com"}} }, false},
		"an unclear object":                 {func(in *ReviewInput) { in.Addresses["inner"] = AddressObject{unclear: true} }, true},
		"decided somewhere else":            {func(in *ReviewInput) { in.Addresses["inner"] = AddressObject{hazy: true} }, true},
		"no such object":                    {func(in *ReviewInput) { delete(in.Addresses, "inner") }, true},
		"no such service":                   {func(in *ReviewInput) { in.Services = in.Services[2:] }, true},
		"no such interface":                 {func(in *ReviewInput) { in.Policies[0].From = []string{"gone"} }, true},
		"a zone with one nameless":          {func(in *ReviewInput) { in.Zones["zone"] = []string{"lan1", ""} }, true},
		"a port of a zone without its name": {func(in *ReviewInput) { in.Zones[""] = []string{"x"} }, true},
		"a nameless interface in a zone": {func(in *ReviewInput) {
			in.Zones["zone"], in.Interfaces = []string{"lan1", ""}, append(in.Interfaces, Interface{Role: "lan"})
		}, true},
		"an unknown one left out": {func(in *ReviewInput) {
			in.Addresses["group"] = AddressObject{members: []string{"inner"}, excludes: true, leftOut: []string{"gone"}}
		}, true},
		"a member left out": {func(in *ReviewInput) {
			in.Addresses["group"] = AddressObject{members: []string{"inner"}, excludes: true, leftOut: []string{"x"}}
		}, false},
		"a group in itself": {func(in *ReviewInput) { in.Addresses["inner"] = AddressObject{members: []string{"group"}} }, true},
		"IPv6":              {func(in *ReviewInput) { in.Policies[0].Sources6 = []string{"x"} }, false},
		"an unclear object, IPv6": {func(in *ReviewInput) {
			in.Policies[0].Sources6 = []string{"x"}
			in.Addresses6["x"] = AddressObject{hazy: true}
		}, true},
		"a virtual IP over IPv6": {func(in *ReviewInput) {
			in.Policies[0].Destinations6 = []string{"six"}
			in.Forwards[1] = []NATRule{{Name: "six"}}
		}, false},
		"none over IPv6":            {func(in *ReviewInput) { in.Policies[0].Destinations6 = []string{"server"} }, true},
		"another computer":          {func(in *ReviewInput) { in.Forwards[0][1].Servers[0].Address = "10.0.0.6" }, false},
		"another port inside":       {func(in *ReviewInput) { in.Forwards[0][1].Servers[0].Port = "80" }, false},
		"another name inside":       {func(in *ReviewInput) { in.Addresses["host"] = AddressObject{exact: []string{"example.com"}} }, false},
		"an unknown name inside":    {func(in *ReviewInput) { delete(in.Addresses, "host") }, true},
		"another service forwarded": {func(in *ReviewInput) { in.Services[3].TCP = "81" }, false},
		"an unknown one forwarded":  {func(in *ReviewInput) { in.Forwards[0][1].Services = []string{"gone"} }, true},
		"another virtual IP":        {func(in *ReviewInput) { in.Forwards[0][0].Members = append(in.Forwards[0][0].Members, "x") }, false},
		"another outside address":   {func(in *ReviewInput) { in.Forwards[0][1].Outside = []string{"192.0.2.6-192.0.2.9"} }, false},
		"a comment of a virtual IP": {func(in *ReviewInput) { in.Forwards[0][1].Comment = "y" }, false},
		"a virtual IP incomplete":   {func(in *ReviewInput) { in.Forwards[0][1].NotSent = []string{"extip"} }, true},
		"servers in another place":  {func(in *ReviewInput) { in.Forwards[0][1].Type = "access-proxy" }, true},
		"virtual IPs unread":        {func(in *ReviewInput) { in.ForwardsUnread = errors.New("x") }, true},
		"an exception": {func(in *ReviewInput) {
			in.Addresses["group"] = AddressObject{members: []string{"inner"}, excludes: true}
		}, false},
		"a port":                            {func(in *ReviewInput) { in.Services[1].UDP = "53" }, false},
		"SCTP":                              {func(in *ReviewInput) { in.Services[1].SCTP = "53" }, false},
		"UDP-Lite":                          {func(in *ReviewInput) { in.Services[1].UDPLite = "53" }, false},
		"a protocol":                        {func(in *ReviewInput) { in.Services[1].Protocol = "IP" }, false},
		"the number of a protocol":          {func(in *ReviewInput) { in.Services[1].Number = new(int64) }, false},
		"a type of ICMP":                    {func(in *ReviewInput) { in.Services[1].ICMPType = new(int64) }, false},
		"a code of ICMP":                    {func(in *ReviewInput) { in.Services[1].ICMPCode = new(int64) }, false},
		"a limit of the service":            {func(in *ReviewInput) { in.Services[1].OnlyTo = []string{"192.0.2.1"} }, false},
		"a service by application":          {func(in *ReviewInput) { in.Services[1].ByApp = true }, true},
		"a comment of the service":          {func(in *ReviewInput) { in.Services[1].Comment, in.Services[1].Category = "x", "x" }, false},
		"a service incomplete":              {func(in *ReviewInput) { in.Services[1].NotSent = []string{"protocol"} }, true},
		"the zone":                          {func(in *ReviewInput) { in.Zones["zone"] = []string{"lan1", "x"} }, false},
		"the role in the zone":              {func(in *ReviewInput) { in.Interfaces[1].Role = "dmz" }, false},
		"no role in the zone":               {func(in *ReviewInput) { in.Interfaces[1].NotSent = []string{"role"} }, true},
		"another field of the port":         {func(in *ReviewInput) { in.Interfaces[1].NotSent = []string{"alias"} }, false},
		"the times of the schedule":         {func(in *ReviewInput) { in.scheduleTimes["summer"] = []string{"1-3000000000"} }, false},
		"interfaces unread":                 {func(in *ReviewInput) { in.InterfacesUnread = true }, true},
		"zones unread":                      {func(in *ReviewInput) { in.ZonesUnread = errors.New("x") }, true},
		"SD-WAN unread":                     {func(in *ReviewInput) { in.SDWANUnread = errors.New("x") }, true},
		"services unread":                   {func(in *ReviewInput) { in.ServicesUnread = errors.New("x") }, true},
		"addresses unread":                  {func(in *ReviewInput) { in.AddressesUnread = errors.New("x") }, true},
		"addresses for IPv6 unread":         {func(in *ReviewInput) { in.Addresses6Unread = errors.New("x") }, true},
		"schedules unread":                  {func(in *ReviewInput) { in.SchedulesUnread = errors.New("x") }, true},
		"a schedule that comes again":       {func(in *ReviewInput) { delete(in.scheduleTimes, "summer") }, true},
		"others outside may use it":         {func(in *ReviewInput) { in.Forwards[0][1].OnlyFrom = nil }, false},
		"a virtual IP switched on":          {func(in *ReviewInput) { *in.Forwards[0][1].Enabled = true }, false},
		"others may use a server":           {func(in *ReviewInput) { in.Forwards[0][1].clients[1] = `"192.0.2.1"` }, false},
		"nobody knows who may use it":       {func(in *ReviewInput) { in.Forwards[0][1].clients[1] = "" }, true},
		"what the earlier one does with it": {func(in *ReviewInput) { in.Policies[0].Logging = "utm" }, false},
		"the NAT of the earlier one":        {func(in *ReviewInput) { in.Policies[0].NAT = true }, false},
		"the profiles of the earlier one":   {func(in *ReviewInput) { in.Policies[0].profiles = []string{"ips-sensor: x"} }, false},
		"the SSL inspection of the earlier": {func(in *ReviewInput) { in.Policies[0].SSLInspection = "x" }, false},
	} {
		in := oneOfEach()
		x.change(&in)
		same := strings.Contains(name, "comment") || strings.Contains(name, "another field")
		f := Finding{PolicyID: 8, hiddenBy: 1}
		f.ID = "FGT-006"
		if before, got := markOf(oneOfEach(), f), markOf(in, f); (got == "") != x.gone || !x.gone && (got == before) != same {
			t.Errorf("%s: %q, before %q", name, got, before)
		}
	}
	// An address and a service can have the same name, and each of them counts.
	twins := func(change func(in *ReviewInput)) string {
		in := oneOfEach()
		in.Policies[1].Destinations = []string{"web"}
		in.Policies[1].Services = []string{"web"}
		in.Addresses["web"] = AddressObject{exact: []string{"example.com"}}
		change(&in)
		f := Finding{PolicyID: 8}
		f.ID = "FGT-007"
		return markOf(in, f)
	}
	before := twins(func(*ReviewInput) {})
	if got := twins(func(in *ReviewInput) { in.Addresses["web"] = AddressObject{exact: []string{"example.net"}} }); got == "" || got == before {
		t.Errorf("another address with the name of a service: %q, before %q", got, before)
	}
	if got := twins(func(in *ReviewInput) { in.Services[1].TCP = "81" }); got == "" || got == before {
		t.Errorf("another service with the name of an address: %q, before %q", got, before)
	}
	// Without the earlier policy nobody knows what the check looked at.
	f := Finding{PolicyID: 8}
	f.ID = "FGT-006"
	if got := markOf(oneOfEach(), f); got != "" {
		t.Errorf("hidden by nothing: %q", got)
	}
	// Two checks that look at the same have a fingerprint each.
	first, second := Finding{PolicyID: 8}, Finding{PolicyID: 8}
	first.ID, second.ID = "FGT-007", "FGT-008"
	if markOf(oneOfEach(), first) == markOf(oneOfEach(), second) {
		t.Error("two checks have the same fingerprint")
	}
}

func TestFieldsOfAnInterface(t *testing.T) {
	t.Parallel()
	f := Finding{Interface: "wan1"}
	f.ID = "FGT-010"
	before := markOf(oneOfEach(), f)
	for name, x := range map[string]struct {
		change func(i *Interface)
		want   string
	}{
		"role":                    {func(i *Interface) { i.Role = "lan" }, "another"},
		"admin access":            {func(i *Interface) { i.AdminAccess = []string{"http"} }, "another"},
		"admin access over IPv6":  {func(i *Interface) { i.AdminAccess6 = nil }, "another"},
		"access of a second one":  {func(i *Interface) { i.SecondAddresses[0].AdminAccess = []string{"http"} }, "another"},
		"address of a second one": {func(i *Interface) { i.SecondAddresses[0].Address = "192.0.2.7/24" }, "another"},
		"a second one without it": {func(i *Interface) { i.SecondAddresses[0].Address = "" }, "none"},
		"ping of a second one":    {func(i *Interface) { i.SecondAddresses[0].AdminAccess = []string{"https"} }, "same"},
		"one more second one": {func(i *Interface) {
			i.SecondAddresses = append(i.SecondAddresses, SecondAddress{AdminAccess: []string{"ping", "fgfm"}})
		}, "same"},
		"one more with the same access": {func(i *Interface) {
			i.SecondAddresses = append(i.SecondAddresses, SecondAddress{Address: "192.0.2.9/24", AdminAccess: []string{"https"}})
		}, "another"},
		"ping":                      {func(i *Interface) { i.AdminAccess = append(i.AdminAccess, "ping") }, "same"},
		"address, alias and status": {func(i *Interface) { i.Address, i.Alias, i.Status, i.Description = "x", "x", "down", "x" }, "same"},
		"something missing":         {func(i *Interface) { i.NotSent = []string{"allowaccess"} }, "none"},
		"access unread":             {func(i *Interface) { i.accessUnread = true }, "none"},
		"another name":              {func(i *Interface) { i.Name = "wan2" }, "none"},
	} {
		in := oneOfEach()
		x.change(&in.Interfaces[2])
		got := map[string]string{before: "same", "": "none"}[markOf(in, f)]
		if got == "" {
			got = "another"
		}
		if before == "" || got != x.want {
			t.Errorf("%s: %s, want %s", name, got, x.want)
		}
	}
}

// When the call is over, nobody works out what the names stand for.
func TestNoObjectsAfterTheEndOfTheCall(t *testing.T) {
	t.Parallel()
	for over, want := range map[bool]int{false: 1, true: 0} {
		ctx, stop := context.WithCancel(t.Context())
		if over {
			stop()
		}
		made := 0
		oneOfEach().objects(ctx, func(any) (string, error) { made++; return "x", nil })(Finding{ID: "FGT-006", PolicyID: 8, hiddenBy: 1})
		if stop(); made != want {
			t.Errorf("over %v: %d fingerprints", over, made)
		}
	}
}

// A server behind a virtual IP for IPv6 has no kind, and that is fine.
func TestServerWithoutItsKind(t *testing.T) {
	t.Parallel()
	var e entry[vip]
	if err := json.Unmarshal([]byte(`{"type":"server-load-balance","realservers":[{"ip":"x"}]}`), &e); err != nil || forward(e, true).odd || !forward(e, false).odd {
		t.Error("nobody knows where it leads:", err)
	}
}

// Without its "not" switch, a tag can mean everybody but those who have it. Only newer versions have the switch.
func TestATagWithoutItsSwitch(t *testing.T) {
	t.Parallel()
	for _, x := range []struct {
		version string
		negate  any
		unsaid  bool
	}{{"v7.6.9", nil, true}, {"v7.6.9", "disable", false}, {"v7.6.9", "enable", false}, {"v7.4.14", nil, false}} {
		var p Policy
		limits(map[string]any{"ztna-ems-tag": []any{map[string]any{"name": "A"}}, "ztna-ems-tag-negate": x.negate}, x.version, &p)
		if p.unsaid != x.unsaid {
			t.Errorf("%s, %v: unsaid %v", x.version, x.negate, p.unsaid)
		}
	}
}

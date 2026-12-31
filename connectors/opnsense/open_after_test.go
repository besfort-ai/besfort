// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense_test

import (
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	mock "github.com/besfort-ai/besfort/mock/opnsense"
)

// moreAliases are lists for the rules that block.
func moreAliases(sim *mock.Server) {
	for _, a := range [][3]string{
		{"Both_servers", "host", "SRV_FILES\n192.0.2.81"}, {"Twin", "host", "192.0.2.80"}, {"Web_ports", "port", "80\n443"}, {"Low", "network", "0.0.0.0/1"}, {"High", "network", "128.0.0.0/1"},
		{"Lands", "geoip", "CH\nLI"}, {"Bad_net", "network", "198.51.100.0/24"}, {"Bad_list", "urltable", "https://lists.example.com/bad.txt"}, {"Odd", "newer", "x"}, {"But_one", "network", "192.0.2.0/24\n!192.0.2.80"},
		{"World", "geoip", strings.Join(lands(100), "\n")},
		{"Names", "host", "shop.example"}, {"Holes", "network", "0.0.0.0/255.255.255.255"}, {"Group", "networkgroup", "Farm\nTwin"}, {"Off_ports", "port", ""},
		{"Desk_and_web", "port", "443\n3389"}, {"Three_ports", "port", "Desk_and_web\n8443"}, {"WAN_IP", "host", "203.0.113.2\n127.0.0.1"}, {"Only_own", "networkgroup", "WAN_IP\nLAN_IP"}, {"LAN_IP", "host", "192.0.2.1"},
		{"All_own", "host", "203.0.113.2\n192.168.1.1"}, {"Private_and_other", "host", "192.168.1.1\n203.0.113.7"}, {"Private_net", "network", "192.168.1.0/24"},
		{"Own_and_server", "host", "203.0.113.2\n192.0.2.80"}, {"Own_and_two", "host", "WAN_IP\n192.0.2.80\n192.0.2.81"},
	} {
		sim.Answers[aliasesAt] = append(sim.Answers[aliasesAt].([]any), object{"name": a[0], "type": a[1], "enabled": "1", "content": a[2]})
	}
}

func lands(n int) (all []string) {
	for i := range n {
		all = append(all, string(rune('A'+i/26))+string(rune('A'+i%26)))
	}
	return all
}

const (
	partly     = "an earlier rule blocks a part of this"
	blockedToo = "OPN-002 and OPN-007 also name a rule or port forward when earlier ones block all of its traffic."
)

// Before the last rule comes one that blocks, or several. In doubt means that the note names the last one.
func TestOpenToInternetAfterABlock(t *testing.T) {
	const server = "SRV_FILES|192.0.2.80|||TCP 443"
	for name, x := range map[string]struct {
		first []object
		last  object
		want  string
		doubt bool
		named bool // a finding names it, so the note may not say "found nothing"
	}{
		"the same":                   {first: []object{{}}},
		"rejected":                   {first: []object{{"action": "reject"}}},
		"a list with it":             {first: []object{{"destination_net": "Both_servers"}}},
		"its address":                {first: []object{{"destination_net": "192.0.2.80"}}},
		"its network":                {first: []object{{"destination_net": "192.0.2.0/24"}}},
		"another name for it":        {first: []object{{"destination_net": "Twin"}}},
		"a list of ports":            {first: []object{{"destination_port": "Web_ports"}}},
		"every protocol":             {first: []object{{"protocol": "any", "destination_port": ""}}},
		"two halves":                 {first: []object{{"source_net": "Low"}, {"source_net": "High"}}},
		"two halves, a risky port":   {first: []object{{"source_net": "Low", "destination_port": "3389"}, {"source_net": "High", "destination_port": "3389"}}, last: object{"destination_port": "3389"}, named: true},
		"OPNsense lets it in itself": {first: []object{{"action": "pass", "is_automatic": true, "sort_order": "100000.0000001", "destination_port": "3389"}}, last: object{"destination_port": "3389"}, named: true},
		"two parts of the ports":     {first: []object{{"destination_port": "400-500"}, {"destination_port": "501-600"}}, last: object{"destination_port": "450-550"}},
		"each server on its own":     {first: []object{{}, {"destination_net": "192.0.2.81"}}, last: object{"destination_net": "Both_servers"}},
		"on every interface":         {first: []object{{"interface": "", "%interface": ""}}},
		"everything but another":     {first: []object{{"destination_net": "192.0.2.81", "destination_not": "1"}}},
		"both versions":              {first: []object{{"ipprotocol": "inet46", "destination_net": "any"}}, last: object{"ipprotocol": "inet46", "destination_net": "any"}},
		"without quick, but later":   {first: []object{{}}, last: object{"quick": "0"}},

		"only the firewall is left": {first: []object{{}}, last: object{"destination_net": "Own_and_server"}},

		"at some hours":              {first: []object{{"sched": "Office_hours"}}, doubt: true},
		"certain ports of a sender":  {first: []object{{"source_port": "1024"}}, doubt: true},
		"with a tag":                 {first: []object{{"tagged": "x"}}, doubt: true},
		"sources nobody can read":    {first: []object{{"source_net": "Odd"}}, doubt: true},
		"a list that isn't there":    {first: []object{{"destination_net": "Gone"}}, doubt: true},
		"a port nobody can read":     {first: []object{{"destination_port": "Gone"}}, doubt: true},
		"a list that leaves one out": {first: []object{{"destination_net": "But_one"}}, doubt: true},
		"half of the internet":       {first: []object{{"source_net": "Low"}}, doubt: true},
		"all but one country":        {first: []object{{"source_net": "Lands", "source_not": "1"}}, doubt: true},
		"most countries":             {first: []object{{"source_net": "World"}}, doubt: true},
		"on a group":                 {first: []object{{"interface": "Inside", "%interface": "Inside"}}, doubt: true},
		"on the way out":             {first: []object{{"direction": "out", "interface": "lan", "%interface": "LAN"}}, doubt: true},
		"an unknown action":          {first: []object{{"action": "perhaps"}}, doubt: true},
		"match with quick":           {first: []object{{"action": "match"}}, doubt: true},

		"with a gateway":         {first: []object{{"gateway": "WAN_GW"}}, doubt: true},
		"a computer by its name": {first: []object{{"destination_net": "Names"}}, doubt: true},
		"a mask with holes":      {first: []object{{"source_net": "Holes"}}, doubt: true},
		"a list that is off":     {first: []object{{"source_net": "Off_now"}}, doubt: true},
		"on the way out, later":  {last: object{"quick": "1"}, first: []object{{"quick": "0", "direction": "any", "interface": "", "%interface": ""}}, doubt: true},
		"a computer in the list": {first: []object{{"destination_net": "192.0.2.80"}}, last: object{"destination_net": "Mixed"}, doubt: true},

		"the firewall in an alias":    {last: object{"destination_net": "WAN_IP"}},
		"both of its addresses":       {last: object{"destination_net": "Only_own", "protocol": "any", "destination_port": ""}},
		"the firewall and a server":   {last: object{"destination_net": "Own_and_server"}, want: "Own_and_server||192.0.2.80||TCP 443"},
		"the firewall and two others": {first: []object{{}}, last: object{"destination_net": "Own_and_two"}, want: "Own_and_two||192.0.2.81|" + partly + "|TCP 443"},
		"the same name of a computer": {first: []object{{"destination_net": "Names"}}, last: object{"destination_net": "Names"}},
		"a list in a list":            {first: []object{{"destination_net": "Group"}}, last: object{"destination_net": "Farm"}},
		"the network of the LAN":      {first: []object{{"destination_net": "lan"}}},
		"to countries, on every way":  {first: []object{{"direction": "any", "interface": "", "%interface": "", "destination_net": "Lands", "protocol": "any", "destination_port": ""}}, last: object{"destination_net": "10.0.0.7"}, want: "|10.0.0.7|||TCP 443"},
		"to the way out on WAN":       {first: []object{{"direction": "out"}}, want: server},
		"another protocol":            {first: []object{{"protocol": "ICMP", "destination_port": ""}}, want: server},
		"a list of a list, without":   {first: []object{{"destination_net": "Twin"}}, last: object{"destination_net": "Group"}, want: "Group||Farm|" + partly + "|TCP 443"},
		"off":                         {first: []object{{"enabled": "0"}}, want: server},
		"countries and lists":         {first: []object{{"source_net": "Lands", "destination_net": "any", "protocol": "any", "destination_port": ""}, {"source_net": "Bad_list,Bad_net"}}, want: server},
		"to the firewall":             {first: []object{{"destination_net": "(self)", "protocol": "any", "destination_port": ""}, {"destination_net": "wanip"}}, want: server},
		"another server":              {first: []object{{"destination_net": "192.0.2.81"}}, want: server},
		"another port":                {first: []object{{"destination_port": "3389"}}, want: server},
		"on the inside":               {first: []object{{"interface": "lan", "%interface": "LAN"}}, want: server},
		"match on the way out":        {first: []object{{"action": "match", "quick": "0", "direction": "out", "interface": "lan", "%interface": "LAN"}}, want: server},
		"match without quick":         {first: []object{{"action": "match", "quick": "0"}}, want: server},
		"without quick":               {first: []object{{"quick": "0"}}, want: server},
		"only IPv4":                   {first: []object{{}}, last: object{"ipprotocol": "inet46", "destination_net": "SRV_FILES,2001:db8::9"}, want: "|2001:db8::9|||TCP 443"},
		"one port of all":             {first: []object{{"destination_port": "3389"}}, last: object{"protocol": "any", "destination_port": ""}, want: "SRV_FILES|192.0.2.80|||every port (without TCP 3389)"},
		"one of a list":               {first: []object{{}}, last: object{"destination_net": "Both_servers"}, want: "Both_servers||192.0.2.81|" + partly + "|TCP 443"},
		"one server of all":           {first: []object{{}}, last: object{"destination_net": "any"}, want: "everything behind the firewall|||" + partly + "|TCP 443"},
		"IPv4 of everything":          {first: []object{{"destination_net": "any"}}, last: object{"destination_net": "any", "ipprotocol": "inet46"}, want: "everything behind the firewall|||over IPv6|TCP 443"},
		"one port, and one in doubt":  {first: []object{{"destination_port": "3389", "sched": "Office_hours"}}, last: object{"destination_port": "443,3389"}, want: server, doubt: true},
		"it was let in before":        {first: []object{{"action": "pass"}}, want: server + "|rule 1"},
		"a list with two IP versions": {last: object{"ipprotocol": "inet46", "destination_net": "192.0.2.80,2001:db8::9"}, want: "|192.0.2.80|||TCP 443;|2001:db8::9|||TCP 443"},
	} {
		var all []any
		for i, more := range append(x.first, x.last) {
			one := object{}
			if i < len(x.first) {
				one["action"] = "block"
			}
			for k, v := range more {
				one[k] = v
			}
			all = append(all, web(i+1, one))
		}
		sim, ask := openLab(t, all, nil)
		moreAliases(sim)
		list, r, _ := ask(`{}`)
		for i := range list {
			list[i] = strings.TrimSuffix(list[i], fmt.Sprintf("|rule %d", len(all)))
		}
		if got := strings.Join(list, ";"); got != x.want {
			t.Errorf("%s: %q, want %q", name, got, x.want)
		}
		if strings.Contains(r.OpenNote, blockedToo) != x.named || strings.Contains(r.OpenNote, "found nothing") != (x.want == "" && !x.doubt && !x.named) {
			t.Errorf("%s: the note is %q", name, r.OpenNote)
		}
		if named := strings.Contains(r.OpenNote, fmt.Sprintf(": rule %d.", len(all))); named != x.doubt {
			t.Errorf("%s: in doubt %t, want %t: %s", name, named, x.doubt, r.OpenNote)
		}
	}
}

// An earlier port forward takes its traffic away from a later one, and a block can stop the ones with a rule of their own.
func TestOpenToInternetAfterAnotherPortForward(t *testing.T) {
	const first, last = "|192.0.2.81|||TCP 443|port forward 1", "|192.0.2.80|||TCP 443|port forward 2"
	for name, x := range map[string]struct {
		rules       []any
		first, last object
		want        []string
		doubt       bool
		named       bool
	}{
		"the same traffic":                   {want: []string{first}},
		"another port":                       {first: object{"destination.port": "80", "local-port": "80"}, want: []string{"|192.0.2.81|||TCP 80|port forward 1", last}},
		"every port before":                  {first: object{"destination.port": "", "local-port": ""}, want: []string{"|192.0.2.81|||TCP (FTP, SSH, TELNET, NetBIOS, SNMP, LDAP, SMB, MS-SQL, WINS, MYSQL, RDP, VNC)|port forward 1"}},
		"every port after":                   {last: object{"destination.port": "", "local-port": "", "protocol": "any"}, want: []string{"|192.0.2.80|||every port (without TCP 443)|port forward 2", first}},
		"a range to other ports":             {first: object{"destination.port": "8005", "local-port": "443"}, last: object{"destination.port": "8000-8010", "local-port": "9000"}, want: []string{first, "|192.0.2.80|||TCP 9000-9010 (without TCP 9005)|port forward 2"}},
		"off":                                {first: object{"disabled": "1"}, want: []string{last}},
		"for one partner":                    {first: object{"source.network": "198.51.100.7"}, want: []string{last}},
		"an exception":                       {first: object{"nordr": "1", "target": "", "pass": ""}},
		"an exception for a risky port":      {first: object{"nordr": "1", "target": "", "pass": "", "destination.port": "3389"}, last: object{"destination.port": "3389", "local-port": "3389"}, named: true},
		"an exception, perhaps":              {first: object{"nordr": "1", "target": "", "pass": "", "tagged": "x"}, doubt: true},
		"another address outside":            {first: object{"destination.network": "203.0.113.7"}, last: object{"destination.network": "203.0.113.8"}, want: []string{first, last}},
		"the address by its name":            {first: object{"destination.network": "wanip"}, last: object{"destination.network": "203.0.113.2"}, want: []string{first}},
		"the name by its address":            {first: object{"destination.network": "203.0.113.2"}, last: object{"destination.network": "wanip"}, want: []string{first}},
		"the firewall, whatever address":     {first: object{"destination.network": "(self)"}, last: object{"destination.network": "wanip"}, want: []string{first}},
		"everything but the firewall":        {first: object{"destination.network": "wanip", "destination.not": "1"}, last: object{"destination.network": "wanip"}, doubt: true, want: []string{first}},
		"only one IP version":                {first: object{"ipprotocol": "inet6", "target": "2001:db8::9"}, want: []string{"|2001:db8::9|||TCP 443|port forward 1", last}},
		"two ports to one, and one is left":  {last: object{"destination.port": "Web_ports", "local-port": "8080"}, want: []string{first, "|192.0.2.80|||TCP 8080|port forward 2"}},
		"two ports to one, and none is left": {first: object{"destination.port": "Web_ports", "local-port": "443"}, last: object{"destination.port": "Web_ports", "local-port": "8080"}, want: []string{first}},
		"two protocols to one port":          {first: object{"protocol": "tcp"}, last: object{"protocol": "tcp/udp"}, want: []string{first, "|192.0.2.80|||UDP 443|port forward 2"}},
		"an alias to the same ports":         {first: object{"destination.port": "3389", "local-port": "3389"}, last: object{"destination.port": "Desk_and_web", "local-port": "Desk_and_web"}, want: []string{"|192.0.2.81|||TCP 3389 (RDP)|port forward 1", "|192.0.2.80|||TCP Desk_and_web (without TCP 3389)|port forward 2"}},
		"gone, and with a tag":               {last: object{"tagged": "x"}, want: []string{first}},
		"one that OPNsense doesn't apply":    {first: object{"target": ""}, want: []string{last}},
		"a rule only on the way out":         {rules: []any{web(1, object{"action": "block", "direction": "out", "interface": "lan", "%interface": "LAN", "destination_net": "192.0.2.80"})}, last: object{"destination.port": "444"}, want: []string{first}, doubt: true},
		"only with a rule that it lacks":     {first: object{"pass": ""}},
		"on the inside":                      {first: object{"interface": "lan", "%interface": "LAN"}, want: []string{last}},
		"with its own rule, after a list":    {rules: []any{web(1, object{"action": "block", "source_net": "Lands", "destination_net": "any"})}, last: object{"pass": "rule", "destination.port": "444"}, want: []string{first, last}},
		"with its own rule, after a block":   {rules: []any{web(1, object{"action": "block", "destination_net": "Twin"})}, last: object{"pass": "rule", "destination.port": "444"}, want: []string{first}},
		"with its own rule, after the same":  {rules: []any{web(1, object{"destination_net": "192.0.2.80"})}, last: object{"pass": "rule", "destination.port": "444"}, want: []string{"|192.0.2.80|||TCP 443|rule 1", first}},
	} {
		var all []any
		for i, more := range []object{x.first, x.last} {
			row := mock.Forward(i+1, object{"destination.port": "443", "target": []string{"192.0.2.81", "192.0.2.80"}[i], "local-port": "443", "pass": "pass"})
			for k, v := range more {
				row[k] = v
			}
			all = append(all, row)
		}
		sim, ask := openLab(t, x.rules, all)
		moreAliases(sim)
		list, r, _ := ask(`{}`)
		if !slices.Equal(list, x.want) {
			t.Errorf("%s: %q, want %q", name, list, x.want)
		}
		if strings.Contains(r.OpenNote, blockedToo) != x.named || strings.Contains(r.OpenNote, "found nothing") != (len(x.want) == 0 && !x.doubt && !x.named) {
			t.Errorf("%s: the note is %q", name, r.OpenNote)
		}
		if named := strings.Contains(r.OpenNote, ": port forward 2."); named != x.doubt {
			t.Errorf("%s: in doubt %t, want %t: %s", name, named, x.doubt, r.OpenNote)
		}
	}
}

// A usual firewall blocks some countries and lists first, and the rest stays as useful as before.
func TestOpenToInternetAfterCountries(t *testing.T) {
	sim, ask := openLab(t, []any{web(1, object{"action": "block", "source_net": "Lands", "destination_net": "any", "protocol": "any", "destination_port": ""}), web(2, object{"action": "block", "source_net": "Bad_list"}), web(3, object{"destination_port": "3389"}), web(4, nil)}, nil)
	moreAliases(sim)
	list, r, _ := ask(`{}`)
	if want := []string{"SRV_FILES|192.0.2.80|||TCP 3389 (RDP)|rule 3", "SRV_FILES|192.0.2.80|||TCP 443|rule 4"}; !slices.Equal(list, want) || strings.Contains(r.OpenNote, "not sure what these open") || !strings.Contains(r.OpenNote, "such as a country") {
		t.Errorf("%q: %s", list, r.OpenNote)
	}
}

// Behind the firewall a LAN has a private address, and nobody on the internet asks for that one.
func TestOpenToInternetOnlyThePrivateAddressIsLeft(t *testing.T) {
	const first, last = "|192.0.2.81|||TCP 3389 (RDP)|port forward 1", "|192.0.2.80|||TCP 3389 (RDP)|port forward 2"
	for name, x := range map[string]struct {
		first, last string
		lan         string // its address, and perhaps a virtual one
		want        []string
		doubt       bool
	}{
		"a private one is left":    {"wanip", "(self)", "192.168.1.1/24", []string{first}, true},
		"nobody knows this one":    {"wanip", "(self)", "", []string{first}, true},
		"a public one is left":     {"wanip", "(self)", "198.51.100.1/24", []string{first, last}, false},
		"nothing is taken":         {"203.0.113.7", "(self)", "192.168.1.1/24", []string{first, last}, false},
		"nothing is left":          {"(self)", "(self)", "192.168.1.1/24", []string{first}, false},
		"only for the private one": {"203.0.113.7", "lanip", "192.168.1.1/24", []string{first}, true},
		"in an alias":              {"wanip", "All_own", "192.168.1.1/24", []string{first}, true},
		"the alias, all of it":     {"203.0.113.7", "All_own", "192.168.1.1/24", []string{first, last}, false},
		"the alias twice":          {"All_own", "All_own", "192.168.1.1/24", []string{first}, false},
		"the alias and both names": {"All_own", "(self)", "192.168.1.1/24", []string{first}, false},
		"with one that is left":    {"wanip", "Private_and_other", "192.168.1.1/24", []string{first, last}, false},
		"written out":              {"wanip", "192.168.1.1", "192.168.1.1/24", []string{first}, true},
		"written out twice":        {"192.168.1.1", "192.168.1.1", "192.168.1.1/24", nil, false},
		"written out, by itself":   {"", "192.168.1.1", "192.168.1.1/24", nil, true},
		"by its name, by itself":   {"", "lanip", "192.168.1.1/24", nil, true},
		"every computer's own":     {"wanip", "WAN_IP", "192.168.1.1/24", []string{first}, true},
		"of another computer":      {"wanip", "192.168.1.1", "192.168.1.2/24", []string{first, last}, false},
		"a virtual one, private":   {"wanip", "192.168.1.9", "192.168.1.1/24 192.168.1.9/24", []string{first}, true},
		"a virtual one, public":    {"wanip", "(self)", "192.168.1.1/24 198.51.100.9/24", []string{first, last}, false},
		"by the name, both":        {"198.51.100.9", "lanip", "192.168.1.1/24 198.51.100.9/24", []string{first}, true},
		"its whole network":        {"wanip", "Private_net", "192.168.1.1/24", []string{first, last}, false},
	} {
		sim, ask := openLab(t, nil, []any{
			mock.Forward(1, object{"destination.network": x.first, "destination.port": "3389", "target": "192.0.2.81", "local-port": "3389", "pass": "pass", "disabled": map[bool]string{true: "1", false: "0"}[x.first == ""]}),
			mock.Forward(2, object{"destination.network": x.last, "destination.port": "3389", "target": "192.0.2.80", "local-port": "3389", "pass": "pass"})})
		moreAliases(sim)
		lan, virtual, _ := strings.Cut(x.lan, " ")
		side := sim.Answers[networksAt].([]any)[1].(object)
		if side["addr4"] = lan; virtual != "" {
			side["ipv4"] = []any{object{"ipaddr": lan}, object{"ipaddr": virtual}}
		}
		list, r, _ := ask(`{}`)
		if named := strings.Contains(r.OpenNote, ": port forward 2."); !slices.Equal(list, x.want) || named != x.doubt {
			t.Errorf("%s: %q, want %q, in doubt %t: %s", name, list, x.want, named, r.OpenNote)
		}
	}
}

// Behind the router of a provider the WAN has a private address itself, and that one counts.
func TestOpenToInternetWithAPrivateAddressOutside(t *testing.T) {
	for _, to := range []string{"192.168.5.2", "wanip"} {
		sim, ask := openLab(t, nil, []any{mock.Forward(1, object{"destination.network": to, "destination.port": "3389", "target": "192.0.2.80", "local-port": "3389", "pass": "pass"})})
		sim.Answers[networksAt].([]any)[0].(object)["addr4"] = "192.168.5.2/24"
		if list, r, _ := ask(`{}`); len(list) != 1 || strings.Contains(r.OpenNote, "not complete") {
			t.Errorf("%s: %q, %s", to, list, r.OpenNote)
		}
	}
}

// Made-up pairs of port forwards with aliases, each compared with a look at every single port.
func TestOpenToInternetAliasesOneByOne(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 4))
	numbers := map[string][]int{"443": {443}, "3389": {3389}, "8443": {8443}, "Desk_and_web": {443, 3389}, "Web_ports": {80, 443}, "Three_ports": {443, 3389, 8443}}
	names := slices.Sorted(maps.Keys(numbers))
	entries, parts := 0, 0
	for n := range 150 {
		outside := []string{names[r.IntN(len(names))], names[r.IntN(len(names))]}
		sim, ask := openLab(t, nil, []any{
			mock.Forward(1, object{"destination.port": outside[0], "target": "192.0.2.81", "local-port": outside[0], "pass": "pass"}),
			mock.Forward(2, object{"destination.port": outside[1], "target": "192.0.2.80", "local-port": outside[1], "pass": "pass"})})
		moreAliases(sim)
		list, note, _ := ask(`{}`)
		var lost []string
		for _, p := range numbers[outside[1]] {
			if slices.Contains(numbers[outside[0]], p) {
				lost = append(lost, fmt.Sprint("TCP ", p))
			}
		}
		at := slices.IndexFunc(list, func(one string) bool { return strings.HasPrefix(one, "|192.0.2.80|") })
		if whole := len(lost) == len(numbers[outside[1]]); whole != (at < 0) || strings.Contains(note.OpenNote, "not complete") {
			t.Fatalf("case %d, %q: %q, %s", n, outside, list, note.OpenNote)
		} else if whole {
			continue
		}
		entries++
		without := ""
		if len(lost) > 0 {
			parts++
			without = "without " + strings.Join(lost, ", ")
		}
		if got := list[at]; without == "" && strings.Contains(got, "without") || !strings.Contains(got, without) || strings.Contains(got, "RDP") != (slices.Contains(numbers[outside[1]], 3389) && !slices.Contains(lost, "TCP 3389")) {
			t.Fatalf("case %d, %q: %q, want %q", n, outside, got, without)
		}
	}
	if entries < 30 || parts < 10 {
		t.Errorf("the cases are too much alike: %d entries, %d with a part", entries, parts)
	}
}

// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/connectors/fortigate"
	"github.com/besfort-ai/besfort/internal/guard"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

// marks is each finding of a review as a Besfort server gets it, by its check and its objects:
// "FGT-004 root/policy 2" with its fingerprint. A finding without objects is under its check alone.
func marks(t *testing.T, conn *fortigate.Connector, secret string) map[string]string {
	t.Helper()
	out, err := toolByName(t, conn, "review_firewall").Call(sdk.WithFingerprint(t.Context(), []byte(secret)), json.RawMessage(`{"limit":200}`))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, f := range out.(*fortigate.ReviewPage).Findings {
		if f.Objects == nil {
			got[f.ID] = "none"
		}
		for object, mark := range f.Objects {
			if len(mark) != 32 {
				t.Errorf("%s %s: %q", f.ID, object, mark)
			}
			got[f.ID+" "+object] = mark
		}
	}
	return got
}

// table is one of the lists of the made-up firewall, by the name or the number of each entry.
func table(t *testing.T, file, key string) (list []map[string]any, by map[string]map[string]any) {
	t.Helper()
	raw, err := os.ReadFile("../../mock/fortios/fixtures/7.4/" + file)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		t.Fatal(err)
	}
	by = map[string]map[string]any{}
	for _, e := range list {
		by[fmt.Sprint(e[key])] = e
	}
	return list, by
}

var objectsDay = time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)

// Every finding of the made-up firewall says what it is about, and only when a server asks.
func TestObjectsOnlyWhenAsked(t *testing.T) {
	t.Parallel()
	conn, m := lab(t, objectsDay)
	if err := m.SetResults(fortigate.PathAdminRules, json.RawMessage(`{"status":"disable"}`)); err != nil {
		t.Fatal(err)
	}
	out, err := toolByName(t, conn, "review_firewall").Call(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if raw, _ := json.Marshal(out); strings.Contains(string(raw), `"objects"`) {
		t.Errorf("an AI client gets them: %s", raw)
	}
	got := marks(t, conn, "one")
	want := []string{"FGT-001 root/policy 9", "FGT-002 root/policy 1", "FGT-003 root/policy 3", "FGT-004 root/policy 2", "FGT-004 root/policy 4", "FGT-004 root/policy 9",
		"FGT-005 root/policy 2", "FGT-005 root/policy 5", "FGT-006 root/policy 5", "FGT-006 root/policy 6", "FGT-007 root/policy 4", "FGT-008 root/policy 7", "FGT-009 root/policy 8",
		"FGT-010 root/interface port1", "FGT-012 setting password policy"}
	if keys := slices.Sorted(maps.Keys(got)); !slices.Equal(keys, want) {
		t.Errorf("objects %q", keys)
	}
	if again := marks(t, conn, "one"); !maps.Equal(got, again) {
		t.Errorf("the same firewall has other fingerprints: %v, %v", got, again)
	}
	seen := map[string]bool{}
	for _, all := range []map[string]string{got, marks(t, conn, "two")} {
		for object, mark := range all {
			if seen[mark] {
				t.Errorf("%s has the fingerprint of another one", object)
			}
			seen[mark] = true
		}
	}
}

// A Besfort server keeps the fingerprint of each finding that somebody accepted. When the relay makes another one for the
// same settings, all of these findings are open again after an update. So a new wording or a new name for a field must
// not change them. Is a change right all the same, because a check looks at more now? Then the notes of the release have to say so.
func TestFingerprintsStayTheSame(t *testing.T) {
	t.Parallel()
	conn, m := lab(t, objectsDay)
	list, by := table(t, "firewall_policy.json", "policyid")
	id := 100
	more := func(set map[string]any) {
		p := maps.Clone(by["4"]) // it has no logs
		p["policyid"], p["name"], p["service"], p["dstaddr"] = id, fmt.Sprint(id), refsTo("SSH"), refsTo("DMZ-Fileserver")
		maps.Copy(p, set)
		list, id = append(list, p), id+1
	}
	for _, set := range []map[string]any{ // one for each kind of limit, 100 to 119
		{},
		{"fabric-policy": map[string]any{"from": refsTo("edge"), "to": refsTo("core")}},
		{"internet-service6": "enable", "internet-service6-name": refsTo("Google-DNS")},
		{"internet-service6-src": "enable", "internet-service6-src-name": refsTo("Google-DNS"), "internet-service6-src-negate": "enable"},
		{"match-vip-only": "enable"},
		{"nat46": "enable"},
		{"nat64": "enable"},
		{"reputation-minimum": 3, "reputation-direction": "destination"},
		{"reputation-minimum6": 3, "reputation-direction6": "source"},
		{"sgt-check": "enable", "sgt": []map[string]any{{"id": 7}}},
		{"src-vendor-mac": []map[string]any{{"id": 7}}},
		{"tos-mask": "0xff", "tos": "0x10", "tos-negate": "enable"},
		{"vlan-filter": "1-7"},
		{"ztna-device-ownership": "enable"},
		{"ztna-ems-tag": refsTo("DMZ-Fileserver"), "ztna-ems-tag-secondary": refsTo("RDP-Server"), "ztna-tags-match-logic": "and"},
		{"internet-service": "enable", "internet-service-name": refsTo("Google-DNS"), "internet-service-negate": "enable"},
		{"groups": refsTo("Branch"), "users": refsTo("anna")},
		{"srcaddr-negate": "enable", "service-negate": "enable"},
		{"schedule": "always", "policy-expiry": "enable", "policy-expiry-date-utc": "1803859200"},
		{"ssl-ssh-profile": "certificate-inspection", "utm-status": "enable", "ips-sensor": "default"},
		// Virtual IPs, from 120 on.
		{"dstaddr": refsTo("RDP-Public")},
		{"dstaddr": refsTo("Whole-Server")},
		{"dstaddr": refsTo("Web-Farm")},
		{"dstaddr": refsTo("Published")},
		{"dstaddr6": refsTo("Web-6"), "srcaddr6": refsTo("all")},
		// A server that is open to the internet, and a zone.
		{"srcintf": refsTo("port1"), "srcaddr": refsTo("all"), "dstaddr": refsTo("Whole-Server"), "service": refsTo("HTTPS"), "logtraffic": "all"},
		{"srcintf": refsTo("Inside")},
		// Schedules that end on a day to come.
		{"schedule": "next summer"},
		{"schedule": "two summers"},
	} {
		more(set)
	}
	vips, vip := table(t, "firewall_vip.json", "name")
	vip["Web-Farm"]["realservers"].([]any)[1].(map[string]any)["address"] = "RDP-Server" // the made-up firewall doesn't have the one in it
	once, _ := table(t, "firewall.schedule_onetime.json", "name")
	once = append(once, map[string]any{"name": "next summer", "start-utc": "1811808000", "end-utc": "1819670400"}, map[string]any{"name": "the one after", "start-utc": "1843430400", "end-utc": "1851292800"})
	groups := []map[string]any{{"name": "two summers", "member": refsTo("next summer", "the one after")}}
	ports, port := table(t, "system_interface.json", "name")
	second := maps.Clone(port["port1"])
	second["name"], second["ip"], second["secondary-IP"] = "port9", "198.51.100.9 255.255.255.0", "enable"
	second["secondaryip"] = []map[string]any{{"id": 1, "ip": "198.51.100.10 255.255.255.0", "allowaccess": "https ssh"}, {"id": 2, "ip": "198.51.100.11 255.255.255.0", "allowaccess": "ping"}}
	if err := errors.Join(m.SetResults(fortigate.PathSchedules, once), m.SetResults(fortigate.PathScheduleGroups, groups), m.SetResults(fortigate.PathInterfaces, append(ports, second)),
		m.SetResults(fortigate.PathPolicies, list), m.SetResults(fortigate.PathVIPs, vips), m.SetResults(fortigate.PathAdminRules, json.RawMessage(`{"status":"disable"}`))); err != nil {
		t.Fatal(err)
	}
	var got []string
	for object, mark := range marks(t, conn, "one") {
		if mark == "none" {
			t.Errorf("%s: a finding has no fingerprint", object)
		}
		got = append(got, object+" "+mark)
	}
	slices.Sort(got)
	if text := strings.Join(got, "\n"); text != strings.TrimSpace(firstFingerprints) {
		t.Errorf("other fingerprints:\n%s", text)
	}
}

// firstFingerprints are the ones of the first version that made them.
const firstFingerprints = `
FGT-001 root/policy 9 42bb852120906d17bbe2ea0022179851
FGT-002 root/policy 1 021f17eb537f7f9dbffa41a2450c9c80
FGT-003 root/policy 3 af57e5489fe2f611f586da0e62099af5
FGT-004 root/policy 100 abdb9451935e93af945f8210e6975dea
FGT-004 root/policy 101 70a6508b8d994d4047969a4dd40d28c2
FGT-004 root/policy 102 ba2bbf5d4ea473dd4ef7919a031430b7
FGT-004 root/policy 103 4b097914d0762002ddd06187cddf4fe8
FGT-004 root/policy 104 511b5d0e2d92165b41ce09d42e89c8bb
FGT-004 root/policy 105 30b84102fec09fd310233c020c2aed4c
FGT-004 root/policy 106 049ed82cb90b506b5d20bcc4dbdc32a3
FGT-004 root/policy 107 f22624c82d5b59c4d757f4b9f9b4ec4c
FGT-004 root/policy 108 17948bd5cef813d061b01a94aaf12fd1
FGT-004 root/policy 109 9f17f0d7a5d57556ab0beb1420075460
FGT-004 root/policy 110 6cf7d80fa5d61b91bc6db4ca35cb1e1b
FGT-004 root/policy 111 38623da9337c00911c6b2eaf8f096d30
FGT-004 root/policy 112 3a27429aff5649022c08fee0cae6e513
FGT-004 root/policy 113 5747124b2cd839c291a542face64e816
FGT-004 root/policy 114 265c939007d301ebe57bccaadb16f972
FGT-004 root/policy 115 821d4a16426ef23147439a7d741b604c
FGT-004 root/policy 116 3269a4bfb0cd9b69e4484e9b0c9556b4
FGT-004 root/policy 117 4bd2d444e3e8592783f49c7ed7ee4d7d
FGT-004 root/policy 118 a83a338639af0050c349ca02a8b8e633
FGT-004 root/policy 120 29afcb63a4a2e7f482b05582ac9f3832
FGT-004 root/policy 121 365f0f3ac5fc1e1b43ae63c7dea1c543
FGT-004 root/policy 122 db95a8dec071eabead6436f999839190
FGT-004 root/policy 123 2df57c3207eb464c357118e973969d57
FGT-004 root/policy 124 2fcf12213527f25db3fd6eec8b83c3c4
FGT-004 root/policy 126 948aba6fb3dac6d7432272294299e675
FGT-004 root/policy 127 1ff2aaeb2b21e19e7f7df9d2b8666bf8
FGT-004 root/policy 128 83a23b5848ce3416108a43e9f74acb5b
FGT-004 root/policy 2 61f2461c6fbdc87dd6a71a29d0d1a9da
FGT-004 root/policy 4 8db960bbd1ad20cd98e5117b391db5d8
FGT-004 root/policy 9 1052efab24dc6b0169da39c56e20e9be
FGT-005 root/policy 2 0263bbcb151945cb3b58de0f484819fb
FGT-005 root/policy 5 9ebde64bd4e414c2db71f1c829d9764e
FGT-006 root/policy 100 723863e03bde4728e5d47d1d6d54de1f
FGT-006 root/policy 101 9e1be893d7459d7a8d4b419fbe0baeb8
FGT-006 root/policy 102 01bf7c432c4d92d3663bfdd627e2733a
FGT-006 root/policy 103 727ed798ce93f0dcd739f067a6e13792
FGT-006 root/policy 104 7e24dd7ff512a1398cb6eabad41a4d85
FGT-006 root/policy 105 6d03f9ead6ae20e6ed597ac0e76c7a6a
FGT-006 root/policy 106 8fe2a0f5941d25bee98ee39f98528c93
FGT-006 root/policy 107 cc46b78c1fccde647e761c85dc723e47
FGT-006 root/policy 108 142707cb23f1b64955b0a3e2fe0e79de
FGT-006 root/policy 109 21ee160f170249d27bf95c0e0529f80d
FGT-006 root/policy 110 e60383c735e476e3915f0f81df4ba01a
FGT-006 root/policy 111 a224d39c4db8979770a1ffd0864cb7d1
FGT-006 root/policy 112 d1769d1cc4c521b8cd3e2117c4d4d605
FGT-006 root/policy 113 f57ef675f70a9f0dd51b28b56e0f4fdf
FGT-006 root/policy 114 bd31747a4acd48f23b4f72681a8f0b70
FGT-006 root/policy 115 fbcd4245fdb6e8b28d8c0eb703ecb136
FGT-006 root/policy 116 6767e33ce0db66de0ab8bc7c7a3eeb1c
FGT-006 root/policy 117 bd1c2e92eeb14e89a8f7321676ca4c2d
FGT-006 root/policy 118 b86cb8eb54c9554cd70fe2d275e5f552
FGT-006 root/policy 119 f7cfbf7fa3cc78542cb897ee706f4e8e
FGT-006 root/policy 120 2ff84b1c948a98f31b816f9841f61317
FGT-006 root/policy 121 95be090d0d4821c238b1a7e5ee45c14f
FGT-006 root/policy 122 353cc1ea22f23acdcd8c38a60e05a6a3
FGT-006 root/policy 123 83032fbd313c3f7e8284ec1cac8e4064
FGT-006 root/policy 127 8d18c5099f2e83a27a471792f01766e4
FGT-006 root/policy 128 fbe216ffa6733ea404ea62bef30da850
FGT-006 root/policy 5 36e06ae331471970563ad60f0f12bf11
FGT-006 root/policy 6 79387dfd4776fb4e4f078a9bfce09f8a
FGT-007 root/policy 4 c55c3867b04ef188c863d39a612a6d54
FGT-008 root/policy 7 d15ec36f2d94d26556b8257a0f3060ba
FGT-009 root/policy 8 f2a009cdbfb55718cc86aafd36f28d9d
FGT-010 root/interface port1 c0794afee6b2d4d8e388f3e3bd5ecc71
FGT-010 root/interface port9 1e450e4d1f296e90683e96abce3fd20f
FGT-011 root/policy 125 dad48a60677883ea71572f105b6ee9ef
FGT-012 setting password policy 3582669b74ba29c0650ce6c6ec1d50e1
`

// A change opens exactly the findings whose check looked at it. Every other fingerprint stays.
func TestObjectsFollowTheChange(t *testing.T) {
	t.Parallel()
	const (
		policies  = "firewall_policy.json"
		ifcs      = "system_interface.json"
		addresses = "firewall_address.json"
		groups    = "firewall_addrgrp.json"
		services  = "firewall.service_custom.json"
		members   = "firewall.service_group.json"
	)
	paths := map[string][2]string{policies: {fortigate.PathPolicies, "policyid"}, ifcs: {fortigate.PathInterfaces, "name"}, addresses: {fortigate.PathAddresses, "name"},
		groups: {fortigate.PathAddrGroups, "name"}, services: {fortigate.PathServices, "name"}, members: {fortigate.PathServiceGroups, "name"}}
	conn, m := lab(t, objectsDay)
	before := marks(t, conn, "one")
	for name, x := range map[string]struct {
		file, entry string
		set         map[string]any
		want        string // the findings that change, without those that come or go
	}{
		"name and comment":              {policies, "9", map[string]any{"name": "Another", "comments": "Another"}, ""},
		"NAT":                           {policies, "9", map[string]any{"nat": "enable"}, ""},
		"another logging":               {policies, "2", map[string]any{"logtraffic": "utm"}, "FGT-004 root/policy 2"},
		"logging to the internet":       {policies, "1", map[string]any{"logtraffic": "utm"}, "FGT-002 root/policy 1, FGT-006 root/policy 5, FGT-006 root/policy 6"},
		"no attack protection any more": {policies, "1", map[string]any{"ips-sensor": ""}, "FGT-002 root/policy 1, FGT-006 root/policy 5, FGT-006 root/policy 6"},
		"another source":                {policies, "3", map[string]any{"dstaddr": refsTo("DMZ-Fileserver")}, "FGT-003 root/policy 3"},
		"one more destination":          {policies, "4", map[string]any{"dstaddr": refsTo("DMZ-Fileserver", "RDP-Server")}, "FGT-004 root/policy 4, FGT-007 root/policy 4"},
		"one more service":              {policies, "2", map[string]any{"service": refsTo("Web Access", "DNS", "SSH")}, "FGT-004 root/policy 2, FGT-005 root/policy 2"},
		"the same in another order":     {policies, "2", map[string]any{"service": refsTo("DNS", "Web Access")}, ""},
		"an inspection":                 {policies, "2", map[string]any{"ssl-ssh-profile": "certificate-inspection"}, "FGT-005 root/policy 2"},
		"the inspection of the earlier": {policies, "1", map[string]any{"ssl-ssh-profile": "deep-inspection"}, "FGT-006 root/policy 5, FGT-006 root/policy 6"},
		"the earlier policy":            {policies, "1", map[string]any{"srcaddr": refsTo("all", "LAN-Subnet")}, "FGT-002 root/policy 1, FGT-006 root/policy 5, FGT-006 root/policy 6"},
		"a user group":                  {policies, "7", map[string]any{"groups": refsTo("Branch")}, "FGT-008 root/policy 7"},
		"an end":                        {policies, "7", map[string]any{"policy-expiry": "enable", "policy-expiry-date-utc": "1803859200"}, "FGT-008 root/policy 7"},
		"a disabled policy":             {policies, "8", map[string]any{"service": refsTo("SSH")}, ""},
		"an address":                    {addresses, "RDP-Server", map[string]any{"subnet": "192.168.10.51 255.255.255.255"}, "FGT-003 root/policy 3"},
		"an address in a group":         {addresses, "Tor-Exit-1", map[string]any{"subnet": "198.51.100.8 255.255.255.255"}, "FGT-006 root/policy 6"},
		"a group":                       {groups, "Tor-Exit-Nodes", map[string]any{"member": refsTo("Tor-Exit-1")}, "FGT-006 root/policy 6"},
		"a service":                     {services, "SMB", map[string]any{"tcp-portrange": "445 139"}, "FGT-004 root/policy 4, FGT-007 root/policy 4"},
		"a service in a group":          {services, "HTTP", map[string]any{"tcp-portrange": "80 8080"}, "FGT-004 root/policy 2, FGT-005 root/policy 2"},
		"a service group":               {members, "Web Access", map[string]any{"member": refsTo("HTTP")}, "FGT-004 root/policy 2, FGT-005 root/policy 2"},
		"admin access":                  {ifcs, "port1", map[string]any{"allowaccess": "ping https ssh snmp fgfm"}, "FGT-010 root/interface port1"},
		"admin access somewhere else":   {ifcs, "port3", map[string]any{"allowaccess": "ping https"}, ""},
		"the description of a port":     {ifcs, "port1", map[string]any{"description": "Another", "alias": "Another"}, ""},
		"a role":                        {ifcs, "port3", map[string]any{"role": "undefined"}, "FGT-001 root/policy 9, FGT-004 root/policy 2, FGT-004 root/policy 4, FGT-004 root/policy 9, FGT-005 root/policy 2, FGT-007 root/policy 4"},
	} {
		list, by := table(t, x.file, paths[x.file][1])
		if by[x.entry] == nil {
			t.Fatalf("%s: no %s", name, x.entry)
		}
		old := maps.Clone(by[x.entry])
		maps.Copy(by[x.entry], x.set)
		if err := m.SetResults(paths[x.file][0], list); err != nil {
			t.Fatal(err)
		}
		var changed []string
		for object, mark := range marks(t, conn, "one") {
			if before[object] != "" && before[object] != mark {
				changed = append(changed, object)
			}
		}
		slices.Sort(changed)
		if got := strings.Join(changed, ", "); got != x.want {
			t.Errorf("%s: %q, want %q", name, got, x.want)
		}
		clear(by[x.entry])
		maps.Copy(by[x.entry], old)
		if err := m.SetResults(paths[x.file][0], list); err != nil {
			t.Fatal(err)
		}
		if again := marks(t, conn, "one"); !maps.Equal(again, before) {
			t.Fatalf("%s: put back, and the fingerprints are not", name)
		}
	}
}

// Another rule or its objects change nothing, also when they are the reason why the relay reads the
// address objects or the schedules at all.
func TestObjectsStandAlone(t *testing.T) {
	t.Parallel()
	conn, m := lab(t, objectsDay)
	list, by := table(t, "firewall_policy.json", "policyid")
	if err := m.SetResults(fortigate.PathPolicies, []any{by["2"]}); err != nil {
		t.Fatal(err)
	}
	alone := marks(t, conn, "one")
	by["7"]["schedule"] = "past"
	if err := errors.Join(m.SetResults(fortigate.PathSchedules, []any{map[string]string{"name": "past", "start-utc": "1000000000", "end-utc": "2000000000"}}), m.SetResults(fortigate.PathPolicies, list)); err != nil {
		t.Fatal(err)
	}
	all := marks(t, conn, "one")
	for _, object := range []string{"FGT-004 root/policy 2", "FGT-005 root/policy 2"} {
		if alone[object] == "" || all[object] != alone[object] {
			t.Errorf("%s: alone %q, with the others %q", object, alone[object], all[object])
		}
	}
	// The end of a schedule belongs to the policy that has it.
	if err := m.SetResults(fortigate.PathSchedules, []any{map[string]string{"name": "past", "start-utc": "1000000000", "end-utc": "2100000000"}}); err != nil {
		t.Fatal(err)
	}
	later := marks(t, conn, "one")
	for object := range all {
		if changed := later[object] != all[object]; changed != (object == "FGT-008 root/policy 7") {
			t.Errorf("another end of the schedule, %s: changed %v", object, changed)
		}
	}
}

// Without something that the check looked at, a finding has no objects, so nobody can accept it.
func TestObjectsWithoutAPart(t *testing.T) {
	t.Parallel()
	usual := func(string) bool { return false }
	starts := func(ids ...string) func(string) bool {
		return func(object string) bool {
			return slices.ContainsFunc(ids, func(id string) bool { return strings.HasPrefix(object, id) })
		}
	}
	onlyOwn := starts("FGT-009", "FGT-010", "FGT-012") // these need nothing but the policy or the interface
	for name, x := range map[string]struct {
		hide  string
		field string // of policy 9
		gone  func(object string) bool
	}{
		"everything there":     {"", "", usual},
		"no address objects":   {fortigate.PathAddresses, "", starts("FGT-003 root/policy 3", "FGT-006", "FGT-007", "FGT-008", "FGT-004 root/policy 4", "FGT-005 root/policy 5")},
		"no zones":             {fortigate.PathZones, "", func(o string) bool { return !onlyOwn(o) }},
		"no services":          {fortigate.PathServices, "", func(o string) bool { return !onlyOwn(o) }},
		"a field of a policy":  {"", "nat", starts("FGT-001 root/policy 9", "FGT-004 root/policy 9")},
		"the number of policy": {"", "policyid", starts("FGT-001 root/policy 9", "FGT-004 root/policy 9")},
	} {
		conn, m := lab(t, objectsDay)
		before := marks(t, conn, "one")
		if x.hide != "" {
			m.Hidden[x.hide] = true
		}
		if x.field != "" {
			list, by := table(t, "firewall_policy.json", "policyid")
			by["9"][x.field] = nil
			if err := m.SetResults(fortigate.PathPolicies, list); err != nil {
				t.Fatal(err)
			}
		}
		after := marks(t, conn, "one")
		for object, mark := range before {
			if got := after[object]; x.gone(object) && got != "" || !x.gone(object) && got != mark {
				t.Errorf("%s, %s: %q, before %q", name, object, got, mark)
			}
		}
	}
}

// The finding about several policies has an entry for each, so that a new one is seen.
func TestObjectsOfSeveralPolicies(t *testing.T) {
	t.Parallel()
	of := func(in fortigate.ReviewInput) map[string]string {
		t.Helper()
		got := wide(fortigate.Review(in))
		if len(got) != 1 {
			t.Fatalf("%d findings", len(got))
		}
		// Everything that the policies name is there.
		in.Services, in.Addresses = []fortigate.Service{{Name: "ALL"}}, map[string]fortigate.AddressObject{}
		for _, p := range in.Policies {
			in.Addresses[p.Sources[0]] = fortigate.AddressObject{}
		}
		return fortigate.ObjectsForTest(in, got[0])
	}
	three, four := of(wideOffice(3, nil)), of(wideOffice(4, nil))
	if keys := slices.Sorted(maps.Keys(four)); !slices.Equal(keys, []string{"policy 1", "policy 2", "policy 3", "policy 4"}) {
		t.Errorf("objects %q", keys) // without a VDOM in the settings, no name in front
	}
	delete(four, "policy 4")
	if !maps.Equal(three, four) {
		t.Errorf("a new policy changed the others: %v, %v", three, four)
	}
	if n := len(of(wideOffice(1000, nil))); n != 1000 {
		t.Errorf("%d of 1,000 objects", n)
	}
	if got := of(wideOffice(1001, nil)); got != nil {
		t.Errorf("%d objects of 1,001", len(got))
	}
	if got := of(wideOffice(3, func(i int, p *fortigate.Policy) {
		if i == 1 {
			p.ID, p.NotSent = 0, []string{"policyid"}
		}
	})); got != nil {
		t.Errorf("one policy has no number: %v", got)
	}
	in := wideOffice(1, nil)
	in.VDOM = strings.Repeat("v", 191)
	if got := of(in); len(got) != 1 { // 200 characters together
		t.Errorf("%v", got)
	}
	in.VDOM += "v"
	if got := of(in); got != nil {
		t.Errorf("a longer name than the server takes: %v", got)
	}
	in.VDOM, in.Device = "", "another"
	if got := of(in); got["policy 1"] == three["policy 1"] {
		t.Error("two devices have the same fingerprint")
	}
}

func refsTo(names ...string) []map[string]string {
	out := []map[string]string{}
	for _, n := range names {
		out = append(out, map[string]string{"name": n})
	}
	return out
}

// What the names stand for, as the FortiGate sends it: another computer behind a virtual IP, another
// country or another DNS name opens the finding again. When the relay can't say everything about it,
// there is no fingerprint.
func TestObjectsBehindTheNames(t *testing.T) {
	t.Parallel()
	const same, other, none = "same", "other", "none"
	conn, m := lab(t, objectsDay)
	policies, rule := table(t, "firewall_policy.json", "policyid")
	files := map[string][2]string{"policy": {"firewall_policy.json", fortigate.PathPolicies}, "vip": {"firewall_vip.json", fortigate.PathVIPs}, "vipgrp": {"firewall_vipgrp.json", fortigate.PathVIPGroups},
		"address": {"firewall_address.json", fortigate.PathAddresses}, "group": {"firewall_addrgrp.json", fortigate.PathAddrGroups}, "zone": {"system_zone.json", fortigate.PathZones},
		"schedule": {"firewall.schedule_onetime.json", fortigate.PathSchedules}, "service": {"firewall.service_custom.json", fortigate.PathServices}, "passwords": {"", fortigate.PathAdminRules}}
	lists := map[string][]map[string]any{"policy": policies, "schedule": {{"name": "summer", "start-utc": "1000000000", "end-utc": "2000000000"}}, "passwords": {{"name": "", "status": "disable", "apply-to": "admin-password"}}}
	for kind, f := range files {
		if lists[kind] == nil {
			lists[kind], _ = table(t, f[0], "name")
		}
	}
	// Policy 3 leads from the internet to virtual IPs, and policy 5 has one of each kind of address.
	rule["3"]["dstaddr"] = refsTo("Published")
	rule["5"]["groups"] = refsTo("vpn")
	rule["5"]["schedule"], rule["5"]["utm-status"], rule["5"]["ips-sensor"] = "summer", "enable", "default"
	rule["5"]["srcaddr"] = refsTo("LAN-Subnet", "Maker", "Land", "Holes", "Cards", "Port", "Some", "Outdoor")
	lists["address"] = append(lists["address"],
		map[string]any{"name": "Maker", "type": "fqdn", "fqdn": "example.com"},
		map[string]any{"name": "Land", "type": "geography", "country": "CH"},
		map[string]any{"name": "Holes", "type": "wildcard", "wildcard": "10.0.0.5 255.0.0.255"},
		map[string]any{"name": "Cards", "type": "mac", "macaddr": []map[string]string{{"macaddr": "00:00:5e:00:53:01"}}},
		map[string]any{"name": "Port", "type": "interface-subnet", "interface": "port3", "subnet": "192.168.10.0 255.255.255.0"},
		map[string]any{"name": "Outdoor", "type": "iprange", "start-ip": "192.0.2.1", "end-ip": "192.0.2.9"},
		map[string]any{"name": "Web-2", "type": "fqdn", "fqdn": "web-2.example.com"})
	lists["group"] = append(lists["group"], map[string]any{"name": "Some", "member": refsTo("LAN-Subnet"), "exclude": "enable", "exclude-member": refsTo("RDP-Server", "Tor-Exit-1")})
	send := func(kind string) {
		t.Helper()
		var v any = lists[kind]
		if kind == "passwords" {
			v = lists[kind][0]
		}
		if err := m.SetResults(files[kind][1], v); err != nil {
			t.Fatal(err)
		}
	}
	for kind := range files {
		send(kind)
	}
	before := marks(t, conn, "one")
	farm := func(clients any) map[string]any {
		return map[string]any{"realservers": []map[string]any{{"id": 1, "type": "ip", "ip": "192.168.20.11", "port": 8443, "status": "active", "client-ip": ""},
			{"id": 2, "type": "address", "address": "Web-2", "ip": "0.0.0.0", "port": 8443, "status": "standby", "client-ip": clients}}}
	}
	const rdp, inspect, rules = "FGT-003 root/policy 3", "FGT-005 root/policy 5", "FGT-012 setting password policy"
	for _, object := range []string{rdp, inspect, rules} {
		if before[object] == "" {
			t.Fatalf("no %s in %v", object, before)
		}
	}
	for _, x := range []struct {
		name, kind, entry string
		set               map[string]any
		finding, want     string
	}{
		{"another computer behind it", "vip", "RDP-Public", map[string]any{"mappedip": []map[string]string{{"range": "192.168.10.99"}}}, rdp, other},
		{"one more virtual IP", "vipgrp", "Published", map[string]any{"member": refsTo("RDP-Public", "Web-Farm", "Whole-Server")}, rdp, other},
		{"another server of a farm", "vip", "Web-Farm", map[string]any{"realservers": []map[string]any{{"id": 1, "type": "ip", "ip": "192.168.20.99", "port": 8443, "status": "active", "client-ip": ""}}}, rdp, other},
		{"a server with a name", "address", "Web-2", map[string]any{"fqdn": "web-3.example.com"}, rdp, other},
		{"a comment of a virtual IP", "vip", "RDP-Public", map[string]any{"comment": "Another"}, rdp, same},
		{"a virtual IP without its target", "vip", "RDP-Public", map[string]any{"mappedip": nil}, rdp, none},
		{"another DNS name", "address", "Maker", map[string]any{"fqdn": "example.net"}, inspect, other},
		{"another country", "address", "Land", map[string]any{"country": "LI"}, inspect, other},
		{"other holes", "address", "Holes", map[string]any{"wildcard": "172.0.0.5 255.0.0.255"}, inspect, other},
		{"another network card", "address", "Cards", map[string]any{"macaddr": []map[string]string{{"macaddr": "00:00:5e:00:53:02"}}}, inspect, other},
		{"the network of a port", "address", "Port", map[string]any{"subnet": "192.168.11.0 255.255.255.0"}, inspect, other},
		{"a longer range", "address", "Outdoor", map[string]any{"end-ip": "192.0.2.10"}, inspect, other},
		{"one less left out", "group", "Some", map[string]any{"exclude-member": refsTo("RDP-Server")}, inspect, other},
		{"another one left out", "address", "Tor-Exit-1", map[string]any{"subnet": "198.51.100.9 255.255.255.255"}, inspect, other},
		{"nobody knows who is left out", "group", "Some", map[string]any{"exclude-member": nil}, inspect, none},
		{"nobody knows whether one is", "group", "Some", map[string]any{"exclude": "new"}, inspect, none},
		{"an address without its value", "address", "LAN-Subnet", map[string]any{"subnet": nil}, inspect, none},
		{"a name without its value", "address", "Maker", map[string]any{"fqdn": nil}, inspect, none},
		{"addresses from somewhere else", "address", "Maker", map[string]any{"type": "dynamic"}, inspect, none},
		{"a kind that nobody knows", "address", "Maker", map[string]any{"type": "new"}, inspect, none},
		{"a profile of another kind", "policy", "5", map[string]any{"ips-sensor": "", "file-filter-profile": "default"}, inspect, other},
		{"another end", "schedule", "summer", map[string]any{"end-utc": "2100000000"}, inspect, other},
		{"another start", "schedule", "summer", map[string]any{"start-utc": "900000000"}, inspect, other},
		{"a start that nobody knows", "schedule", "summer", map[string]any{"start-utc": nil}, inspect, none},
		{"a service for certain applications", "service", "HTTPS", map[string]any{"app-service-type": "app-id", "application": []map[string]int{{"id": 15832}}}, inspect, none},
		{"a limit that the relay doesn't know", "policy", "5", map[string]any{"brand-new-limit": "one"}, inspect, none},
		{"an unknown part of a known one", "policy", "5", map[string]any{"fabric-policy": map[string]any{"new": "one"}}, inspect, none},
		{"a virtual IP from certain addresses", "vip", "RDP-Public", map[string]any{"src-filter": []map[string]string{{"range": "198.51.100.0/24"}}}, rdp, other},
		{"a virtual IP switched off", "vip", "RDP-Public", map[string]any{"status": "disable"}, rdp, other},
		{"a server for certain addresses", "vip", "Web-Farm", farm("198.51.100.0/24"), rdp, other},
		{"nobody knows for which", "vip", "Web-Farm", farm(nil), rdp, none},
		{"the port of an address", "address", "Port", map[string]any{"interface": "port4"}, inspect, other},
		{"an end of its own that nobody can read", "policy", "5", map[string]any{"policy-expiry": "enable", "policy-expiry-date-utc": "soon"}, inspect, none},
		{"an end that nobody knows", "schedule", "summer", map[string]any{"end-utc": nil}, inspect, none},
		{"a schedule that comes again", "policy", "5", map[string]any{"schedule": "office-hours"}, inspect, none},
		{"an internet service of the maker", "policy", "5", map[string]any{"internet-service": "enable", "internet-service-name": refsTo("Google-DNS"), "dstaddr": refsTo()}, inspect, other},
		{"one that somebody set up", "policy", "5", map[string]any{"internet-service": "enable", "internet-service-custom": refsTo("Own"), "dstaddr": refsTo()}, inspect, none},
		{"a group of those", "policy", "5", map[string]any{"internet-service": "enable", "internet-service-custom-group": refsTo("Own"), "dstaddr": refsTo()}, inspect, none},
		{"one without its name", "policy", "5", map[string]any{"internet-service": "enable", "dstaddr": refsTo()}, inspect, none},
		{"one without its name, IPv6", "policy", "5", map[string]any{"internet-service6": "enable"}, inspect, none},
		{"a user", "policy", "5", map[string]any{"users": refsTo("vpn"), "groups": refsTo()}, inspect, other},
		{"a known limit in an unknown form", "policy", "5", map[string]any{"ztna-ems-tag": map[string]any{"new": "one"}}, inspect, none},
		{"a tag that nobody knows", "policy", "5", map[string]any{"sgt-check": "enable"}, inspect, none},
		{"a tag", "policy", "5", map[string]any{"sgt-check": "enable", "sgt": []map[string]int{{"id": 7}}}, inspect, other},
		{"the virtual IPs in another order", "vipgrp", "Published", map[string]any{"member": refsTo("Web-Farm", "RDP-Public")}, rdp, same},
		{"a group of them", "policy", "5", map[string]any{"internet-service": "enable", "internet-service-group": refsTo("Own"), "dstaddr": refsTo()}, inspect, none},
		{"one that changes by itself", "policy", "5", map[string]any{"internet-service": "enable", "network-service-dynamic": refsTo("Own"), "dstaddr": refsTo()}, inspect, none},
		{"a tag without its name", "policy", "5", map[string]any{"ztna-ems-tag": []any{map[string]any{"name": "A"}, map[string]any{"name": nil}}}, inspect, none},
		{"a hardware maker without its number", "policy", "5", map[string]any{"src-vendor-mac": []any{map[string]any{"id": 1}, map[string]any{"id": nil}}}, inspect, none},
		{"a group tag without its number", "policy", "5", map[string]any{"sgt-check": "enable", "sgt": []any{map[string]any{"id": 1}, map[string]any{"id": nil}}}, inspect, none},
		{"a second internet service without its name", "policy", "5", map[string]any{"internet-service": "enable", "internet-service-name": []any{map[string]any{"name": "Google-DNS"}, map[string]any{"name": nil}}, "dstaddr": refsTo()}, inspect, none},
		{"the same for IPv6", "policy", "5", map[string]any{"internet-service6": "enable", "internet-service6-name": []any{map[string]any{"name": "Google-DNS"}, map[string]any{"name": nil}}}, inspect, none},
		{"an own service without its name", "policy", "5", map[string]any{"internet-service": "enable", "internet-service-name": refsTo("Google-DNS"), "network-service-dynamic": []any{map[string]any{"name": nil}}, "dstaddr": refsTo()}, inspect, none},
		{"a part of the fabric", "policy", "5", map[string]any{"fabric-policy": map[string]any{"from": refsTo("A")}}, inspect, other},
		{"one without its name, from there", "policy", "5", map[string]any{"fabric-policy": map[string]any{"from": []any{map[string]any{"name": "A"}, map[string]any{"name": nil}}}}, inspect, none},
		{"one without its name, to there", "policy", "5", map[string]any{"fabric-policy": map[string]any{"to": []any{map[string]any{"name": "A"}, map[string]any{"name": nil}}}}, inspect, none},
		{"a mark", "policy", "5", map[string]any{"tos": "0x10", "tos-mask": "0xf0", "tos-negate": "disable"}, inspect, other},
		{"a mark that nobody knows", "policy", "5", map[string]any{"tos": nil, "tos-mask": "0xf0", "tos-negate": "disable"}, inspect, none},
		{"a mark, or everything but it", "policy", "5", map[string]any{"tos": "0x10", "tos-mask": "0xf0", "tos-negate": nil}, inspect, none},
		{"a network card without its address", "address", "Cards", map[string]any{"macaddr": []any{map[string]any{"macaddr": "00:00:5e:00:53:01"}, map[string]any{"macaddr": nil}}}, inspect, none},
		{"a protocol that nobody knows", "service", "HTTPS", map[string]any{"protocol": "TCP/UDP/SCTP/NEW", "new-portrange": "1-65535"}, "FGT-004 root/policy 2", other},
		{"a reputation", "policy", "5", map[string]any{"reputation-minimum": 3, "reputation-direction": "source"}, inspect, other},
		{"a reputation of nobody knows whom", "policy", "5", map[string]any{"reputation-minimum": 3, "reputation-direction": nil}, inspect, none},
		{"two tags", "policy", "5", map[string]any{"ztna-ems-tag": refsTo("A", "B"), "ztna-tags-match-logic": "and"}, inspect, other},
		{"two tags, both or one of them", "policy", "5", map[string]any{"ztna-ems-tag": refsTo("A", "B"), "ztna-tags-match-logic": nil}, inspect, none},
		{"a kind of virtual IP that nobody knows", "vip", "RDP-Public", map[string]any{"type": "brand-new"}, rdp, none},
		{"another known kind", "vip", "RDP-Public", map[string]any{"type": "load-balance"}, rdp, other},
		{"a server of a new kind", "vip", "Web-Farm", map[string]any{"realservers": []map[string]any{{"id": 1, "type": "brand-new", "ip": "192.168.20.11", "address": "Web-2", "port": 8443, "status": "active", "client-ip": ""}}}, rdp, none},
		{"the longer name of FortiOS 7.6", "service", "HTTPS", map[string]any{"protocol": "TCP/UDP/UDP-Lite/SCTP", "udplite-portrange": ""}, inspect, same},
		{"only for other passwords", "passwords", "", map[string]any{"status": "enable", "apply-to": "ipsec-preshared-key"}, rules, other},
	} {
		key := "name"
		if x.kind == "policy" {
			key = "policyid"
		}
		at := slices.IndexFunc(lists[x.kind], func(e map[string]any) bool { return fmt.Sprint(e[key]) == x.entry })
		if at < 0 {
			t.Fatalf("%s: no %s", x.name, x.entry)
		}
		old := lists[x.kind][at]
		lists[x.kind][at] = maps.Clone(old)
		maps.Copy(lists[x.kind][at], x.set)
		send(x.kind)
		got := map[string]string{before[x.finding]: same, "": none}[marks(t, conn, "one")[x.finding]]
		if got == "" {
			got = other
		}
		if got != x.want {
			t.Errorf("%s: %s, want %s", x.name, got, x.want)
		}
		lists[x.kind][at] = old
		send(x.kind)
	}
	if again := marks(t, conn, "one"); !maps.Equal(again, before) {
		t.Error("all put back, and the fingerprints are not")
	}
	m.Hidden[fortigate.PathVIPs] = true
	if hidden := marks(t, conn, "one"); hidden[rdp] != "" || hidden[inspect] != before[inspect] {
		t.Errorf("without the virtual IPs: %q, %q", hidden[rdp], hidden[inspect])
	}
}

// Of a group of schedules each one counts, also one that starts or ends before the others.
func TestObjectsOfAGroupOfSchedules(t *testing.T) {
	t.Parallel()
	conn, m := lab(t, objectsDay)
	list, by := table(t, "firewall_policy.json", "policyid")
	by["5"]["schedule"] = "seasons"
	if err := m.SetResults(fortigate.PathPolicies, list); err != nil {
		t.Fatal(err)
	}
	mark := func(group []map[string]string, start any) string {
		t.Helper()
		schedules := []map[string]any{{"name": "summer", "start-utc": start, "end-utc": "2000000000"}, {"name": "winter", "start-utc": "1000000000", "end-utc": "1900000000"}}
		if err := errors.Join(m.SetResults(fortigate.PathSchedules, schedules), m.SetResults(fortigate.PathScheduleGroups, []map[string]any{{"name": "seasons", "member": group}})); err != nil {
			t.Fatal(err)
		}
		return marks(t, conn, "one")["FGT-005 root/policy 5"]
	}
	one, both := refsTo("summer"), refsTo("summer", "winter")
	seen := map[string]bool{}
	for name, got := range map[string]string{"one": mark(one, "1500000000"), "another start": mark(one, "1400000000"), "one more that ends earlier": mark(both, "1500000000")} {
		if got == "" || seen[got] {
			t.Errorf("%s: %q", name, got)
		}
		seen[got] = true
	}
	if mark(both, "1500000000") != mark(refsTo("winter", "summer"), "1500000000") {
		t.Error("another order changes the fingerprint")
	}
	for name, got := range map[string]string{"a start that nobody knows": mark(both, nil), "one that comes again": mark(refsTo("summer", "always"), "1500000000"), "an unknown one": mark(refsTo("summer", ""), "1500000000"), "none": mark(refsTo(), "1500000000")} {
		if got != "" {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// An address object can have a name that looks like an address. What it stands for counts, not its name.
func TestObjectsWithTheNameOfAnAddress(t *testing.T) {
	t.Parallel()
	conn, m := lab(t, objectsDay)
	list, by := table(t, "firewall_policy.json", "policyid")
	vips, vip := table(t, "firewall_vip.json", "name")
	addresses, _ := table(t, "firewall_address.json", "name")
	mark := func(name, dns string) string {
		t.Helper()
		if err := errors.Join(m.SetResults(fortigate.PathPolicies, list), m.SetResults(fortigate.PathVIPs, vips),
			m.SetResults(fortigate.PathAddresses, append(slices.Clone(addresses), map[string]any{"name": name, "type": "fqdn", "fqdn": dns}))); err != nil {
			t.Fatal(err)
		}
		return marks(t, conn, "one")["FGT-003 root/policy 3"]
	}
	const name = "192.168.10.50"
	target, outside, farm := maps.Clone(vip["RDP-Public"]), maps.Clone(vip["RDP-Public"]), maps.Clone(vip["Web-Farm"])
	target["type"], target["mapped-addr"] = "fqdn", name
	outside["extaddr"] = refsTo(name)
	farm["realservers"] = []map[string]any{{"id": 1, "type": "address", "ip": "0.0.0.0", "address": name, "port": 80, "status": "active", "client-ip": ""}}
	for what, x := range map[string]map[string]any{"the target": target, "the outside": outside, "a server of a farm": farm} {
		by["3"]["dstaddr"] = refsTo(x["name"].(string))
		for i := range vips {
			if vips[i]["name"] == x["name"] {
				vips[i] = x
			}
		}
		before, after, gone := mark(name, "a.example.com"), mark(name, "b.example.com"), mark("another", "a.example.com")
		if before == "" || after == "" || before == after || gone != "" {
			t.Errorf("%s: %q, another DNS name %q, without the object %q", what, before, after, gone)
		}
	}
}

// The text of FGT-004 says when a policy ends and that its objects hold every address. When that
// changes, the finding opens again.
func TestObjectsOfAPolicyWithoutLogs(t *testing.T) {
	t.Parallel()
	conn, m := lab(t, objectsDay)
	list, by := table(t, "firewall_policy.json", "policyid")
	addresses, address := table(t, "firewall_address.json", "name")
	mark := func() string {
		t.Helper()
		if err := errors.Join(m.SetResults(fortigate.PathPolicies, list), m.SetResults(fortigate.PathAddresses, addresses)); err != nil {
			t.Fatal(err)
		}
		return marks(t, conn, "one")["FGT-004 root/policy 2"]
	}
	by["2"]["srcaddr"] = refsTo("LAN-Subnet")
	seen := map[string]string{mark(): "the policy as it is"}
	by["2"]["policy-expiry"], by["2"]["policy-expiry-date-utc"] = "enable", "1803859200"
	next := func(what string) {
		t.Helper()
		if m := mark(); m == "" || seen[m] != "" {
			t.Errorf("%s: %q, the same as %s", what, m, seen[m])
		} else {
			seen[m] = what
		}
	}
	next("with an end")
	by["2"]["policy-expiry-date"] = "2027-03-01 00:00:00"
	if m := mark(); seen[m] != "with an end" {
		t.Errorf("the same end with a text for people: %q, before %v", m, seen)
	}
	by["2"]["policy-expiry-date-utc"] = "1803855600"
	next("with the same text for another end")
	by["2"]["policy-expiry"] = "disable"
	address["LAN-Subnet"]["subnet"] = "0.0.0.0 0.0.0.0"
	next("for every address")
}

// The relay's check of every answer takes some names for the name of a secret, and would put the
// same words in place of each fingerprint. Then there is none.
func TestObjectsWithTheNameOfASecret(t *testing.T) {
	t.Parallel()
	conn, m := lab(t, objectsDay)
	list, by := table(t, "system_interface.json", "name")
	for name, there := range map[string]bool{"port1": true, "wan1": true, "Uplink 1": true, "pass-through": false, "wan-key": false, "token": false, "secret": false} {
		by["port1"]["name"] = name
		if err := m.SetResults(fortigate.PathInterfaces, list); err != nil {
			t.Fatal(err)
		}
		out, err := toolByName(t, conn, "review_firewall").Call(sdk.WithFingerprint(t.Context(), []byte("one")), json.RawMessage(`{"limit":200}`))
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, f := range out.(*fortigate.ReviewPage).Findings {
			if f.ID != "FGT-010" {
				continue
			}
			found = true
			if mark := f.Objects["root/interface "+name]; (mark != "") != there || (f.Objects != nil) != there {
				t.Errorf("%s: %v", name, f.Objects)
			}
			res, err := guard.Check(map[string]any{"objects": f.Objects}, 0)
			if err != nil || len(res.Warnings) > 0 {
				t.Errorf("%s: %+v, %v", name, res, err)
			}
		}
		if !found {
			t.Errorf("%s: no finding", name)
		}
	}
}

// Many policies with the same large group are worked out quickly, and a call that is over ends it.
func TestObjectsOfManyPoliciesWithALargeGroup(t *testing.T) {
	in := wideOffice(1000, func(_ int, p *fortigate.Policy) { p.Sources = []string{"Large"} })
	in.Services, in.Addresses = []fortigate.Service{{Name: "ALL"}}, fortigate.LargeGroupForTest("Large", 20000)
	findings := wide(fortigate.Review(in))
	if len(findings) != 1 || len(findings[0].Policies) != 1000 {
		t.Fatalf("%d findings", len(findings))
	}
	start := time.Now()
	if n := len(fortigate.ObjectsForTest(in, findings[0])); n != 1000 {
		t.Errorf("%d objects", n)
	}
	if took := time.Since(start); took > 10*time.Second { // without remembering the group: minutes
		t.Errorf("it took %s", took)
	}
	over, stop := context.WithCancel(t.Context())
	stop()
	if got := fortigate.ObjectsForTestIn(over, in, findings[0]); got != nil {
		t.Errorf("%d objects after the end of the call", len(got))
	}
}

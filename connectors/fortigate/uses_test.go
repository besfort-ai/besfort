// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/connectors/fortigate"
	"github.com/besfort-ai/besfort/mock/fortios"
)

// usesLab is a small office: groups in groups, two groups that hold each other, and rules that name
// an object in every way.
func usesLab(t *testing.T) (*fortigate.Client, *fortios.Server) {
	t.Helper()
	conn, m := lab(t, time.Now())
	rule := func(id int, more string) json.RawMessage {
		return json.RawMessage(fmt.Sprintf(`{"policyid":%d,"name":"Rule %d","status":"enable","action":"accept","srcaddr":[{"name":"all"}],"dstaddr":[{"name":"all"}],"service":[{"name":"ALL"}],"srcaddr-negate":"disable","dstaddr-negate":"disable","service-negate":"disable"%s}`, id, id, more))
	}
	if err := errors.Join(
		m.SetResults(fortigate.PathAddresses, raw(`{"name":"all"}`, `{"name":"PC-Anna"}`, `{"name":"PC-Ben"}`, `{"name":"Printer"}`, `{"name":"Both"}`, `{"name":"Lonely"}`, `{"name":"PC\u200b-Eve"}`, `{"name":"Tag"}`, `{"name":"PC "}`, `{"name":"PC"}`)),
		m.SetResults(fortigate.PathAddrGroups, raw(
			`{"name":"Sales","exclude":"disable","member":[{"name":"PC-Anna"},{"name":"PC-Ben"}]}`,
			`{"name":"Office","exclude":"disable","member":[{"name":"Sales"},{"name":"Printer"}]}`,
			`{"name":"Not Anna","exclude":"enable","member":[{"name":"Office"}],"exclude-member":[{"name":"PC-Anna"}]}`,
			`{"name":"Floor","exclude":"disable","member":[{"name":"Not Anna"},{"name":"PC\u200b-Eve"}]}`,
			`{"name":"Ring A","exclude":"disable","member":[{"name":"Ring B"},{"name":"Lonely"}]}`,
			`{"name":"Ring B","exclude":"disable","member":[{"name":"Ring A"}]}`)),
		m.SetResults(fortigate.PathVIPs, raw(`{"name":"Web-VIP","type":"static-nat","extaddr":[],"service":[]}`, `{"name":"Turned\u200b","type":"static-nat","extaddr":[{"name":"Not Anna"}],"service":[]}`, `{"name":"By name","type":"fqdn","extaddr":[{"name":"Lonely"},{"name":"Office"}],"service":[],"mapped-addr":"Lonely"}`, `{"name":"Hidden","type":"fqdn","extaddr":[],"service":[],"mapped-addr":"PC\u200b-Eve"}`,
			`{"name":"Farm","type":"server-load-balance","extaddr":[],"service":[{"name":"HTTPS"},{"name":"Both"}],"realservers":[{"id":1,"type":"address","address":"Both"},{"id":2,"type":"ip","ip":"192.0.2.2"},{"id":3,"ip":"192.0.2.3"}]}`)),
		m.SetResults(fortigate.PathVIPGroups, raw(`{"name":"VIPs","member":[{"name":"Web-VIP"}]}`)),
		m.SetResults(fortigate.PathAddresses6, raw(`{"name":"all"}`, `{"name":"srv6"}`, `{"name":"Tag6"}`)),
		m.SetResults(fortigate.PathAddrGroups6, raw(`{"name":"Six","exclude":"disable","member":[{"name":"srv6"}]}`)),
		m.SetResults(fortigate.PathVIPs6, raw(`{"name":"Web-VIP6"}`)), m.SetResults(fortigate.PathVIPGroups6, raw(`{"name":"VIPs6","member":[{"name":"Web-VIP6"}]}`)),
		m.SetResults(fortigate.PathServices, raw(`{"name":"ALL"}`, `{"name":"Both"}`, `{"name":"HTTPS"}`)),
		m.SetResults(fortigate.PathServiceGroups, raw(`{"name":"Web","member":[{"name":"HTTPS"}]}`)),
		m.SetResults(fortigate.PathPolicies, []json.RawMessage{
			rule(1, `,"srcaddr":[{"name":"PC-Anna"}]`),
			rule(2, `,"srcaddr":[{"name":"Office"}],"dstaddr":[{"name":"Sales"},{"name":"Office"}],"status":"disable"`),
			rule(3, `,"dstaddr":[{"name":"Not Anna"}]`),
			rule(4, `,"srcaddr":[{"name":"PC-Ben"}],"srcaddr-negate":"enable"`),
			rule(5, `,"dstaddr":[{"name":"VIPs"}],"service":[{"name":"Web"}],"action":"deny"`),
			rule(7, `,"srcaddr":[{"name":"Floor"}],"dstaddr":[{"name":"PC\u200b-Eve"}],"dstaddr6":[{"name":"VIPs6"}]`),
			rule(6, `,"srcaddr6":[{"name":"Six"}],"service":[{"name":"Both"}],"dstaddr":[{"name":"Both"}]`),
			rule(8, `,"ztna-status":"enable","ztna-ems-tag":[{"name":"Tag"}],"ztna-ems-tag-negate":"enable","ztna-ems-tag-secondary":[{"name":"Tag"}],"ztna-geo-tag":[{"name":"Tag"}],"ztna-ems-tag6":[{"name":"Tag6"}],"rtp-nat":"enable","rtp-addr":[{"name":"Office"}]`),
			rule(9, `,"srcaddr":[{"name":"PC "}]`),
		}),
	); err != nil {
		t.Fatal(err)
	}
	d, err := conn.Device("")
	if err != nil {
		t.Fatal(err)
	}
	return d, m
}

// inShort writes down the rules and groups of an answer.
func inShort(o *fortigate.ObjectUses) string {
	var out []string
	for _, r := range o.Items {
		for _, u := range r.Uses {
			s := fmt.Sprintf("%d %s", r.ID, strings.Join(append([]string{u.As}, u.Through...), " > "))
			if u.LeftOut {
				s += " not"
			}
			if !r.Enabled {
				s += " off"
			}
			out = append(out, s)
		}
		if r.Unsure != nil {
			out = append(out, fmt.Sprintf("%d? %s", r.ID, strings.Join(r.Unsure, " ")))
		}
	}
	for _, g := range o.Groups {
		s := "in " + g.Name
		if g.LeftOut {
			s = "not " + s
		}
		out = append(out, s)
	}
	for _, v := range o.VIPs {
		s := fmt.Sprintf("%s %s", v.Name, strings.Join(append([]string{v.As}, v.Through...), " > "))
		if v.LeftOut {
			s += " not"
		}
		out = append(out, s)
	}
	return strings.Join(out, ", ")
}

func TestWhereAnObjectIsUsed(t *testing.T) {
	t.Parallel()
	d, _ := usesLab(t)
	for name, want := range map[string]string{
		"PC-Anna":        "1 source, 2 source > Sales > Office off, 2 destination > Sales off, 3 destination > Sales > Office > Not Anna, 3 destination > Not Anna not, 7 source > Sales > Office > Not Anna > Floor, 7 source > Not Anna > Floor not, 8 address for RTP > Sales > Office, in Sales, not in Not Anna, Turned external address > Sales > Office > Not Anna, Turned external address > Not Anna not, By name external address > Sales > Office",
		"PC-Ben":         "2 source > Sales > Office off, 2 destination > Sales off, 3 destination > Sales > Office > Not Anna, 4 source not, 7 source > Sales > Office > Not Anna > Floor, 8 address for RTP > Sales > Office, in Sales, Turned external address > Sales > Office > Not Anna, By name external address > Sales > Office",
		"Sales":          "2 source > Office off, 2 destination off, 3 destination > Office > Not Anna, 7 source > Office > Not Anna > Floor, 8 address for RTP > Office, in Office, Turned external address > Office > Not Anna, By name external address > Office",
		"Not Anna":       "3 destination, 7 source > Floor, in Floor, Turned external address",
		" PC-Eve\u200b ": "7 source > Floor, 7 destination, in Floor, Hidden mapped address",
		"Web-VIP6":       "7 IPv6 destination > VIPs6, in VIPs6",
		"Lonely":         "in Ring A, By name external address, By name mapped address",
		"Tag":            "8 ZTNA tag not, 8 second ZTNA tag, 8 ZTNA country tag",
		"Tag6":           "8 IPv6 ZTNA tag",
		"PC ":            "9 source",
		"PC":             "nothing",
		"By name":        "nothing",
		"Ring A":         "in Ring B",
		"Web-VIP":        "5 destination > VIPs, in VIPs",
		"HTTPS":          "5 service > Web, in Web, Farm service",
		"srv6":           "6 IPv6 source > Six, in Six",
		"Both":           "6 destination, 6 service, Farm address of a server, Farm service",
	} {
		o, err := d.Uses(t.Context(), fortigate.UsesArgs{Name: name})
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if want == "nothing" {
			want = ""
		}
		if got := inShort(o); got != want {
			t.Errorf("%s:\n got %s\nwant %s", name, got, want)
		}
		kinds := map[string]string{"Both": "address object, service", "PC-Anna": "address object", "Sales": "address group", "Web-VIP": "virtual IP", "HTTPS": "service", "srv6": "IPv6 address object", " PC-Eve\u200b ": "address object", "Web-VIP6": "IPv6 virtual IP"}
		if got := strings.Join(o.Kinds, ", "); kinds[name] != "" && got != kinds[name] {
			t.Errorf("%s is a %s, want %s", name, got, kinds[name])
		}
		// Whoever reads only this must not think that it is safe to delete the object.
		for _, s := range []string{"only reads. It deletes nothing.", "nothing in this answer means that it is unused or can be deleted", "click the number in the column Ref."} {
			if !strings.Contains(o.Note, s) {
				t.Errorf("%s: the note doesn't say %q: %s", name, s, o.Note)
			}
		}
		for part, due := range map[string]bool{"Several things have this name": name == "Both", "no rule that names it or one of these groups": strings.HasPrefix(want, "in Ring"), "no rule, no group and no virtual IP": want == "",
			"left_out means": want != "" && !strings.HasPrefix(want, "in Ring"), "ask again with its name": o.VIPsTotal > 0, "could not read": false, "left out names": false, "sent no": false} {
			if strings.Contains(o.Note, part) != due {
				t.Errorf("%s: %q in the note: %v, want %v: %s", name, part, !due, due, o.Note)
			}
		}
	}
	for _, name := range []string{"", "  ", "pc-anna", "Printer 1", strings.Repeat("x", 501)} {
		_, err := d.Uses(t.Context(), fortigate.UsesArgs{Name: name})
		if err != nil && len(name) < 500 && strings.TrimSpace(name) != "" && !strings.Contains(err.Error(), "click the number in the column Ref.") {
			t.Errorf("%s: nobody says where to see all places: %v", name, err)
		}
		if want := map[bool]string{true: "missing or too long", false: "no address object, service, virtual IP or group with this name"}[len(name) > 500 || strings.TrimSpace(name) == ""]; err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%.20q: %v, want %s", name, err, want)
		}
	}
}

// What nobody knows is said, and an object that may be there is not called missing.
func TestWhereAnObjectIsUsedWithGaps(t *testing.T) {
	t.Parallel()
	for what, c := range map[string]struct {
		change func(m *fortios.Server) error
		name   string
		want   string // the start of the answer in short, or of the error with "error: "
		note   string
	}{
		"groups refused":  {func(m *fortios.Server) error { m.Hidden[fortigate.PathAddrGroups] = true; return nil }, "PC-Anna", "1 source", "could not read the address groups, so"},
		"objects refused": {func(m *fortios.Server) error { return m.SetResults(fortigate.PathAddresses, raw()) }, "Nobody", "error: ", "could not read the address objects, so uses through them can be missing, and the object can be one"},
		"no list read":    {func(m *fortios.Server) error { return m.SetResults(fortigate.PathServices, raw()) }, "HTTPS", "5 service > Web, in Web, Farm service", "could not read the services, so"},
		"no IPv6 objects": {func(m *fortios.Server) error { return m.SetResults(fortigate.PathAddresses6, raw()) }, "srv6", "6 IPv6 source > Six, in Six", "could not read the IPv6 address objects, so"},
		"an object with no name": {func(m *fortios.Server) error {
			return m.SetResults(fortigate.PathAddresses, raw(`{"name":"PC-Anna"}`, `{"name":null}`))
		}, "HTTPS", "5 service > Web, in Web, Farm service", "left out names or members of some address objects, so"},
		"a group with no name": {func(m *fortios.Server) error {
			return m.SetResults(fortigate.PathAddrGroups, raw(`{"name":null,"exclude":"disable","member":[{"name":"PC-Anna"}]}`))
		}, "PC-Anna", "1 source", "left out names or members of some address groups, so"},
		"an object that only a group names": {func(m *fortios.Server) error {
			return errors.Join(m.SetResults(fortigate.PathAddrGroups, raw(`{"name":"G","exclude":"disable","member":[{"name":"Ghost"}]}`)), m.SetResults(fortigate.PathPolicies, raw(`{"policyid":9,"status":"enable","action":"accept","srcaddr":null,"dstaddr":[],"service":[]}`)))
		}, "Ghost", "9? source, in G", "In 1 of the rules"},
		"an unread object in a list that is left out": {func(m *fortios.Server) error {
			return errors.Join(m.SetResults(fortigate.PathAddresses, raw()), m.SetResults(fortigate.PathPolicies, raw(`{"policyid":9,"status":"enable","action":"accept","srcaddr":null,"dstaddr":[{"name":"Loose"}],"service":[]}`)))
		}, "Loose", "9 destination, 9? source", "In 1 of the rules"},
		"no groups": {func(m *fortios.Server) error { return m.SetResults(fortigate.PathAddrGroups, raw()) }, "PC-Anna", "1 source", "sent no address groups. That is normal when there are none"},
		"members left out": {func(m *fortios.Server) error {
			return m.SetResults(fortigate.PathAddrGroups, raw(`{"name":"G","exclude":"disable"}`))
		}, "PC-Anna", "1 source", "left out names or members of some address groups, so"},
		"a member with no name": {func(m *fortios.Server) error {
			return m.SetResults(fortigate.PathAddrGroups, raw(`{"name":"G","exclude":"disable","member":[{"id":1}]}`))
		}, "PC-Anna", "1 source", "left out names or members of some address groups, so"},
		"exclude left out": {func(m *fortios.Server) error {
			return m.SetResults(fortigate.PathAddrGroups, raw(`{"name":"G","exclude":null,"member":[],"exclude-member":[{"name":"PC-Anna"}]}`))
		}, "PC-Anna", "1 source, not in G", ""},
		"exclude switched off": {func(m *fortios.Server) error {
			return m.SetResults(fortigate.PathAddrGroups, raw(`{"name":"G","exclude":"disable","member":[],"exclude-member":[{"name":"PC-Anna"}]}`))
		}, "PC-Anna", "1 source", ""},
		"a list of a rule": {func(m *fortios.Server) error {
			return m.SetResults(fortigate.PathPolicies, raw(`{"policyid":9,"name":"x","status":"enable","action":"accept","srcaddr":null,"dstaddr":[{"name":"PC-Anna"}],"service":[]}`))
		}, "PC-Anna", "9 destination, 9? source, in Sales, not in Not Anna, Turned external address > Sales > Office > Not Anna, Turned external address > Not Anna not, By name external address > Sales > Office", "In 1 of the rules"},
		"the list of another kind": {func(m *fortios.Server) error {
			return m.SetResults(fortigate.PathPolicies, raw(`{"policyid":9,"name":"x","status":"enable","action":"accept","service":null,"dstaddr":[{"name":"PC-Anna"}],"srcaddr":[]}`))
		}, "PC-Anna", "9 destination, in Sales, not in Not Anna, Turned external address > Sales > Office > Not Anna, Turned external address > Not Anna not, By name external address > Sales > Office", ""},
		"no rules at all":              {func(m *fortios.Server) error { return m.SetResults(fortigate.PathPolicies, raw()) }, "Printer", "in Office, Turned external address > Office > Not Anna, By name external address > Office", "sent no firewall rules at all"},
		"no rules, and no such object": {func(m *fortios.Server) error { return m.SetResults(fortigate.PathPolicies, raw()) }, "Ghost", "error: ", "sent no firewall rules at all"},
		"nothing names it, and a rule is incomplete": {func(m *fortios.Server) error {
			return m.SetResults(fortigate.PathPolicies, raw(`{"policyid":9,"status":"enable","action":"accept","srcaddr":[],"dstaddr":[],"service":[],"rtp-nat":"enable"}`))
		}, "PC-Ben", "9? address for RTP, in Sales, Turned external address > Sales > Office > Not Anna, By name external address > Sales > Office", "In 1 of the rules"},
		"a group without its members, and no such object": {func(m *fortios.Server) error {
			return m.SetResults(fortigate.PathAddrGroups, raw(`{"name":"G","exclude":"disable"}`))
		}, "Ghost", "error: ", "left out names or members of some address groups, so"},
		"what a group leaves out is missing": {func(m *fortios.Server) error {
			return m.SetResults(fortigate.PathAddrGroups, raw(`{"name":"G","exclude":"enable","member":[{"name":"all"}],"exclude-member":null}`))
		}, "PC-Anna", "1 source", "left out names or members of some address groups, so"},
		"what a group leaves out has no name": {func(m *fortios.Server) error {
			return m.SetResults(fortigate.PathAddrGroups, raw(`{"name":"G","exclude":"enable","member":[{"name":"all"}],"exclude-member":[{"name":null}]}`))
		}, "PC-Anna", "1 source", "left out names or members of some address groups, so"},
		"a virtual IP without its addresses": {func(m *fortios.Server) error {
			return m.SetResults(fortigate.PathVIPs, raw(`{"name":"V","type":"static-nat","service":[]}`))
		}, "Printer", "2 source > Office off, 2 destination > Office off, 3 destination > Office > Not Anna, 7 source > Office > Not Anna > Floor, 8 address for RTP > Office, in Office", "left out names or members of some virtual IPs, so"},
		"a virtual IP without its service": {func(m *fortios.Server) error {
			return m.SetResults(fortigate.PathVIPs, raw(`{"name":"V","type":"static-nat","extaddr":[]}`))
		}, "Tag6", "8 IPv6 ZTNA tag", "left out names or members of some virtual IPs, so"},
		"a virtual IP without its servers": {func(m *fortios.Server) error {
			return m.SetResults(fortigate.PathVIPs, raw(`{"name":"V","type":"server-load-balance","extaddr":[],"service":[]}`))
		}, "Tag6", "8 IPv6 ZTNA tag", "left out names or members of some virtual IPs, so"},
		"a virtual IP without its target": {func(m *fortios.Server) error {
			return m.SetResults(fortigate.PathVIPs, raw(`{"name":"V","type":"fqdn","extaddr":[],"service":[]}`))
		}, "Tag6", "8 IPv6 ZTNA tag", "left out names or members of some virtual IPs, so"},
		"a virtual IP without its kind": {func(m *fortios.Server) error {
			return m.SetResults(fortigate.PathVIPs, raw(`{"name":"V","type":null,"extaddr":[],"service":[]}`))
		}, "Tag6", "8 IPv6 ZTNA tag", "left out names or members of some virtual IPs, so"},
		"a virtual IP without its kind, and nothing else is missing": {func(m *fortios.Server) error {
			return m.SetResults(fortigate.PathVIPs, raw(`{"name":"V","type":null,"extaddr":[],"service":[],"mapped-addr":"","realservers":[]}`))
		}, "Tag6", "8 IPv6 ZTNA tag", ""},
		"a server without its name": {func(m *fortios.Server) error {
			return m.SetResults(fortigate.PathVIPs, raw(`{"name":"V","type":"server-load-balance","extaddr":[],"service":[],"realservers":[{"id":1,"type":"address","address":null}]}`))
		}, "Tag6", "8 IPv6 ZTNA tag", "left out names or members of some virtual IPs, so"},
		"a server without everything": {func(m *fortios.Server) error {
			return m.SetResults(fortigate.PathVIPs, raw(`{"name":"V","type":"server-load-balance","extaddr":[],"service":[],"realservers":[{"id":1,"ip":"0.0.0.0"}]}`))
		}, "Tag6", "8 IPv6 ZTNA tag", "left out names or members of some virtual IPs, so"},
		"a server with neither, but nobody named one": {func(m *fortios.Server) error {
			return m.SetResults(fortigate.PathVIPs, raw(`{"name":"V","type":"server-load-balance","extaddr":[],"service":[],"realservers":[{"id":1,"type":"ip"}]}`))
		}, "Tag6", "8 IPv6 ZTNA tag", ""},
		"a service, and addresses that nobody could read": {func(m *fortios.Server) error {
			return errors.Join(m.SetResults(fortigate.PathAddresses, raw()), m.SetResults(fortigate.PathPolicies, raw(`{"policyid":9,"status":"enable","action":"accept","srcaddr":null,"dstaddr":[],"service":[{"name":"HTTPS"}]}`)))
		}, "HTTPS", "9 service, 9? source, in Web, Farm service", "In 1 of the rules"},
		"a tag without its name": {func(m *fortios.Server) error {
			return m.SetResults(fortigate.PathPolicies, raw(`{"policyid":9,"status":"enable","action":"accept","srcaddr":[],"dstaddr":[],"service":[],"ztna-ems-tag":[{"name":null}]}`))
		}, "PC", "9? ZTNA tag", "In 1 of the rules"},
		"an IPv6 tag without its name": {func(m *fortios.Server) error {
			return m.SetResults(fortigate.PathPolicies, raw(`{"policyid":9,"status":"enable","action":"accept","srcaddr":[],"dstaddr":[],"service":[],"ztna-ems-tag6":[{"name":null}]}`))
		}, "Tag6", "9? IPv6 ZTNA tag", "In 1 of the rules"},
		"one of two addresses for RTP without its name": {func(m *fortios.Server) error {
			return m.SetResults(fortigate.PathPolicies, raw(`{"policyid":9,"status":"enable","action":"accept","srcaddr":[],"dstaddr":[],"service":[],"rtp-nat":"enable","rtp-addr":[{"name":null},{"name":"PC"}]}`))
		}, "PC", "9 address for RTP, 9? address for RTP", "In 1 of the rules"},
		"a list from the internet, and a rule without its source": {func(m *fortios.Server) error {
			return m.SetResults(fortigate.PathPolicies, raw(`{"policyid":1,"srcaddr":[{"name":"Feed"}],"dstaddr":[],"service":[]}`, `{"policyid":2,"srcaddr":null,"dstaddr":[],"service":[]}`))
		}, "Feed", "1 source, 2? source", "In 1 of the rules"},
		"only a rule without its source": {func(m *fortios.Server) error {
			return m.SetResults(fortigate.PathPolicies, raw(`{"policyid":1,"srcaddr":[],"dstaddr":[],"service":[]}`, `{"policyid":7,"srcaddr":null,"dstaddr":[],"service":[]}`))
		}, "Feed", "error: ", "left out what is in a list of 1 of the rules, such as 7."},
		"an IPv6 group without what it leaves out": {func(m *fortios.Server) error {
			return m.SetResults(fortigate.PathAddrGroups6, raw(`{"name":"Six","exclude":"enable","member":[{"name":"srv6"}],"exclude-member":null}`))
		}, "PC", "", "left out names or members of some IPv6 address groups, so"},
		"an IPv6 group of a FortiGate that can't leave anything out": {func(m *fortios.Server) error {
			m.Version = "v7.2.10"
			return m.SetResults(fortigate.PathAddrGroups6, raw(`{"name":"Six","exclude":"enable","member":[{"name":"srv6"}],"exclude-member":null}`))
		}, "PC", "", ""},
	} {
		d, m := usesLab(t)
		if err := c.change(m); err != nil {
			t.Fatal(err)
		}
		o, err := d.Uses(t.Context(), fortigate.UsesArgs{Name: c.name})
		got, note := "", ""
		if err != nil {
			got, note = "error: ", err.Error()
		} else {
			got, note = inShort(o), o.Note
		}
		gap := strings.Contains(note, "could not read") || strings.Contains(note, "left out names") || strings.Contains(note, "of the rules") || strings.Contains(note, "sent no")
		if got != c.want || !strings.Contains(note, c.note) || gap != (c.note != "") {
			t.Errorf("%s: %q, want %q and %q: %s", what, got, c.want, c.note, note)
		}
	}
}

// What the FortiGate left out of a rule is named, and a rule without its number can still be found.
func TestWhereAnObjectIsUsedInAnIncompleteRule(t *testing.T) {
	t.Parallel()
	d, m := usesLab(t)
	if err := m.SetResults(fortigate.PathPolicies, raw(`{"policyid":1,"srcaddr":[{"name":"PC-Ben"}],"dstaddr":[],"service":[]}`, `{"policyid":null,"name":null,"status":null,"action":null,"srcaddr-negate":null,"dstaddr-negate":null,"srcaddr":[{"name":"PC-Anna"}],"dstaddr":[],"service":[]}`)); err != nil {
		t.Fatal(err)
	}
	o, err := d.Uses(t.Context(), fortigate.UsesArgs{Name: "PC-Anna"})
	if err != nil {
		t.Fatal(err)
	}
	if len(o.Items) != 1 || o.Items[0].Place != 2 {
		t.Fatalf("want the second rule: %+v", o.Items)
	}
	if got := strings.Join(o.Items[0].NotSent, " "); got != "srcaddr-negate policyid status action" {
		t.Errorf("left out are %s", got)
	}
}

// Whether a tag is meant or everything but it is said to be missing only by a FortiGate that has the switch.
func TestUsesOfATagWithoutItsSwitch(t *testing.T) {
	t.Parallel()
	for version, want := range map[string]string{"v7.4.14": "", "v7.6.0": "", "v7.6.1": "ztna-ems-tag-negate", "v8.0.0": "ztna-ems-tag-negate", "v8.0.1": "ztna-ems-tag-negate ztna-ems-tag6-negate"} {
		for sent, want := range map[string]string{`,"ztna-ems-tag-negate":null,"ztna-ems-tag6-negate":null`: want, `,"ztna-ems-tag-negate":"disable","ztna-ems-tag6-negate":"disable"`: ""} {
			d, m := usesLab(t)
			m.Version = version
			if err := errors.Join(m.SetResults(fortigate.PathAddresses, raw(`{"name":"Tag"}`)), m.SetResults(fortigate.PathAddresses6, raw(`{"name":"Tag"}`)),
				m.SetResults(fortigate.PathPolicies, raw(`{"policyid":1,"status":"enable","action":"accept","srcaddr":[],"dstaddr":[],"service":[],"ztna-ems-tag":[{"name":"Tag"}],"ztna-geo-tag":[{"name":"Tag"}],"ztna-ems-tag6":[{"name":"Tag"}]`+sent+`}`))); err != nil {
				t.Fatal(err)
			}
			o, err := d.Uses(t.Context(), fortigate.UsesArgs{Name: "Tag"})
			if err != nil || len(o.Items) != 1 || len(o.Items[0].Uses) != 3 {
				t.Fatalf("%s: %+v, %v", version, o, err)
			}
			if got := strings.Join(o.Items[0].NotSent, " "); got != want {
				t.Errorf("%s%s: %q, want %q", version, sent, got, want)
			}
		}
	}
}

// A space at the end counts when a rule, a group or a virtual IP has it in the name.
func TestUsesOfANameWithASpace(t *testing.T) {
	t.Parallel()
	d, m := usesLab(t)
	if err := errors.Join(m.SetResults(fortigate.PathAddrGroups, raw(`{"name":"G","exclude":"disable","member":[{"name":"In group "}]}`)),
		m.SetResults(fortigate.PathVIPs, raw(`{"name":"V","type":"fqdn","extaddr":[],"service":[],"mapped-addr":"In VIP "}`)),
		m.SetResults(fortigate.PathPolicies, raw(`{"policyid":1,"status":"enable","srcaddr":[{"name":"In rule "}],"dstaddr":[],"service":[]}`))); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"In group ": "in G", "In VIP ": "V mapped address", "In rule ": "1 source"} {
		if o, err := d.Uses(t.Context(), fortigate.UsesArgs{Name: name}); err != nil || o.Name != name || inShort(o) != want {
			t.Errorf("%q: %+v, %v", name, o, err)
		}
	}
}

// A long chain of groups takes neither much memory nor much of the answer.
func TestUsesThroughManyGroups(t *testing.T) {
	d, m := usesLab(t)
	const long = 20_000
	groups := make([]string, long)
	for i := range groups {
		groups[i] = fmt.Sprintf(`{"name":"G%d","exclude":"disable","member":[{"name":"G%d"}]}`, i+1, i)
	}
	if err := errors.Join(m.SetResults(fortigate.PathAddresses, raw(`{"name":"G0"}`)), m.SetResults(fortigate.PathAddrGroups, raw(groups...)),
		m.SetResults(fortigate.PathPolicies, raw(`{"policyid":1,"srcaddr":[{"name":"G20"}],"dstaddr":[{"name":"G21"}],"service":[]}`, `{"policyid":2,"srcaddr":[{"name":"G20000"}],"dstaddr":[],"service":[]}`))); err != nil {
		t.Fatal(err)
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	start := time.Now()
	o, err := d.Uses(t.Context(), fortigate.UsesArgs{Name: "G0"})
	two := time.Since(start)
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatal(err)
	}
	if len(o.Items) != 2 || len(o.Items[0].Uses) != 2 {
		t.Fatalf("%+v", o.Items)
	}
	if used := (after.TotalAlloc - before.TotalAlloc) >> 20; used > 500 {
		t.Errorf("%d MB for %d groups", used, long)
	}
	for i, want := range []struct {
		use     fortigate.Use
		skipped int
		last    string
	}{{o.Items[0].Uses[0], 0, "G20"}, {o.Items[0].Uses[1], 1, "G21"}, {o.Items[1].Uses[0], long - 20, "G20000"}} {
		way := want.use.Through
		if len(way) != 20 || way[0] != "G1" || way[18] != "G19" || way[19] != want.last || want.use.Skipped != want.skipped {
			t.Errorf("%d: %d groups are not named of %q", i, want.use.Skipped, way)
		}
	}
	// Many rules with a long way each: it must not go back all the way for each of them. So 500 rules take
	// about as long as two. The computer can be busy with something else, so a slow try gets another one.
	rules := make([]string, 500)
	for i := range rules {
		rules[i] = fmt.Sprintf(`{"policyid":%d,"srcaddr":[{"name":"G20000"}],"dstaddr":[{"name":"G19999"}],"service":[]}`, i+1)
	}
	if err := m.SetResults(fortigate.PathPolicies, raw(rules...)); err != nil {
		t.Fatal(err)
	}
	for try := 1; ; try++ {
		start = time.Now()
		if o, err = d.Uses(t.Context(), fortigate.UsesArgs{Name: "G0", Limit: 500}); err != nil || len(o.Items) != 500 || o.Items[499].Uses[1].Skipped != long-21 {
			t.Fatalf("%v, %+v", err, o)
		}
		took := time.Since(start)
		if took <= 2*two+time.Second {
			break
		}
		if try == 5 {
			t.Errorf("500 rules take %s, two take %s", took, two)
			break
		}
	}
	// Whoever asks can stop it.
	ctx, stop := context.WithCancel(t.Context())
	stop()
	if _, err := d.Uses(ctx, fortigate.UsesArgs{Name: "G0"}); !errors.Is(err, context.Canceled) {
		t.Errorf("stopped: %v", err)
	}
}

// Many rules come in pages, and of many groups the answer names the first and how many there are.
func TestWhereAnObjectIsUsedOften(t *testing.T) {
	t.Parallel()
	d, m := usesLab(t)
	var rules, groups []string
	for i := range 130 {
		rules = append(rules, fmt.Sprintf(`{"policyid":%d,"srcaddr":[{"name":"G%d"}],"dstaddr":[],"service":[]}`, i+1, i))
		groups = append(groups, fmt.Sprintf(`{"name":"G%d","exclude":"disable","member":[{"name":"PC-Anna"}]}`, i))
	}
	if err := errors.Join(m.SetResults(fortigate.PathPolicies, raw(rules...)), m.SetResults(fortigate.PathAddrGroups, raw(groups...))); err != nil {
		t.Fatal(err)
	}
	o, err := d.Uses(t.Context(), fortigate.UsesArgs{Name: "PC-Anna", Offset: 120})
	if err != nil {
		t.Fatal(err)
	}
	if o.Total != 130 || len(o.Items) != 10 || o.Items[0].ID != 121 || o.More || o.GroupsTotal != 130 || len(o.Groups) != 100 || !strings.Contains(o.Note, "Only the first 100 of 130 groups") {
		t.Errorf("total %d, %d items, more %v, %d of %d groups: %s", o.Total, len(o.Items), o.More, len(o.Groups), o.GroupsTotal, o.Note)
	}
	if o, err = d.Uses(t.Context(), fortigate.UsesArgs{Name: "PC-Anna", Limit: 3}); err != nil || len(o.Items) != 3 || !o.More || o.Items[2].ID != 3 {
		t.Errorf("three rules: %+v, %v", o, err)
	}
	// The same for virtual IPs. The name stands only there: no list of objects has it.
	var vips []string
	for i := range 130 {
		vips = append(vips, fmt.Sprintf(`{"name":"V%d","type":"fqdn","extaddr":[],"service":[],"mapped-addr":"Elsewhere"}`, i))
	}
	if err := m.SetResults(fortigate.PathVIPs, raw(vips...)); err != nil {
		t.Fatal(err)
	}
	if o, err = d.Uses(t.Context(), fortigate.UsesArgs{Name: "Elsewhere"}); err != nil || o.VIPsTotal != 130 || len(o.VIPs) != 100 || !strings.Contains(o.Note, "Only the first 100 of 130 places in virtual IPs") {
		t.Errorf("many virtual IPs: %+v, %v", o, err)
	}
}

// A name that the relay hides gets the same answer whether it is there or not.
func TestUsesOfAHiddenName(t *testing.T) {
	t.Parallel()
	d, m := usesLab(t)
	const hidden = "password=Winter2026-Office"
	var said []string
	for _, objects := range [][]json.RawMessage{raw(`{"name":"all"}`), raw(`{"name":"all"}`, `{"name":"`+hidden+`"}`)} {
		if err := m.SetResults(fortigate.PathAddresses, objects); err != nil {
			t.Fatal(err)
		}
		_, err := d.Uses(t.Context(), fortigate.UsesArgs{Name: hidden})
		said = append(said, fmt.Sprint(err))
	}
	if said[0] != said[1] || !strings.Contains(said[0], "hides texts like this name") || strings.Contains(said[0], "Winter") {
		t.Errorf("%q", said)
	}
}

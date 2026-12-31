// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/connectors/fortigate"
	"github.com/besfort-ai/besfort/mock/fortios"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

// found is the answer of list_address_objects with a search.
type found struct {
	Total int
	More  bool
	Items []struct {
		Name   string
		Unsure bool
	}
	OnDevice int    `json:"objects_on_device"`
	Unsure   int    `json:"unsure_objects"`
	Note     string `json:"search_note"`
}

func (f found) String() string {
	var out []string
	for _, i := range f.Items {
		if i.Unsure {
			i.Name += "?"
		}
		out = append(out, i.Name)
	}
	return strings.Join(out, " ")
}

func objects(t *testing.T, conn *fortigate.Connector, search, more string) (f found, err error) {
	t.Helper()
	args, _ := json.Marshal(search)
	out, err := toolByName(t, conn, "list_address_objects").Call(t.Context(), json.RawMessage(`{"search":`+string(args)+more+`}`))
	if err != nil {
		return f, err
	}
	b, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	return f, nil
}

const hiddenComment = "password: Winter-2026-xK9"

// whole adds the texts that a FortiGate always sends, also when they are empty.
func whole(fields []string, list ...string) []json.RawMessage {
	out := raw(list...)
	for i, x := range out {
		for _, f := range fields {
			if !strings.Contains(string(x), `"`+f+`"`) {
				x = json.RawMessage(strings.TrimSuffix(string(x), "}") + `,"` + f + `":""}`)
			}
		}
		out[i] = x
	}
	return out
}

func searchLab(t *testing.T, addresses ...string) (*fortigate.Connector, *fortios.Server) {
	t.Helper()
	conn, m := lab(t, time.Now())
	addresses = append(addresses, `{"name":"all","type":"ipmask","subnet":"0.0.0.0 0.0.0.0"}`, `{"name":"Büro","type":"ipmask","subnet":"192.168.10.0 255.255.255.0","associated-interface":"port2"}`,
		`{"name":"PC-0077","type":"ipmask","subnet":"192.168.10.77 255.255.255.255","comment":"Marco, 2nd floor"}`, `{"name":"PC-0007","type":"ipmask","subnet":"192.168.10.7 255.255.255.255","comment":"`+hiddenComment+`"}`,
		`{"name":"Range","type":"iprange","start-ip":"192.168.10.70","end-ip":"192.168.10.80"}`, `{"name":"Shop","type":"fqdn","fqdn":"shop.example.com"}`)
	if err := errors.Join(m.SetResults(fortigate.PathAddresses, whole([]string{"associated-interface", "comment"}, addresses...)), m.SetResults(fortigate.PathAddrGroups, whole([]string{"comment"},
		`{"name":"Sales","member":[{"name":"PC-0077"}],"exclude":"disable"}`, `{"name":"Others","member":[{"name":"Büro"}],"exclude":"enable","exclude-member":[{"name":"PC-0077"}]}`, `{"name":"Guests","member":[],"exclude":"other"}`))); err != nil {
		t.Fatal(err)
	}
	return conn, m
}

func TestSearchForObjects(t *testing.T) {
	t.Parallel()
	conn, _ := searchLab(t)
	for search, want := range map[string]string{
		"marco":               "PC-0077",
		"  MARCO ":            "PC-0077",
		"BÜRO":                "Büro Others",
		"pc-0077":             "PC-0077 Sales Others", // member, and left out
		"port2":               "Büro",
		"EXAMPLE.com":         "Shop",
		"192.168.10.":         "Büro PC-0077 PC-0007 Range",
		"192.168.10.0/24":     "Büro",
		"192.168.10.77":       "PC-0077 all Büro Range Sales Shop? Others?",
		"192.168.10.7/32":     "PC-0007 all Büro Shop? Others?",
		"::ffff:10.0.0.1":     "all Shop?",
		"::ffff:10.0.0.1/128": "all Shop?",
		"fqdn":                "",      // the kind of Shop
		"sa\u200bles":         "Sales", // copied with a character that nobody sees
		"nobody":              "",
		"Winter-2026":         "", // the relay hides this comment
		"password":            "",
		"removed by":          "", // of the notice in its place
	} {
		f, err := objects(t, conn, search, "")
		if err != nil {
			t.Errorf("%q: %v", search, err)
			continue
		}
		unsure := strings.Count(want, "?")
		if f.String() != want || f.Total != len(f.Items) || f.Unsure != unsure || f.OnDevice != 9 || !strings.Contains(f.Note, "source_ip") || !strings.HasSuffix(f.Note, "9 objects and groups in all.") ||
			!strings.Contains(f.Note, "list_nat_rules") || strings.Contains(f.Note, "shows no value") || strings.Contains(f.Note, "A text that the relay hides") != strings.Contains(f.Note, "each group found") ||
			strings.Contains(f.Note, "A text that the relay hides") == strings.Contains(want, "all") ||
			strings.Contains(f.Note, "Then search list_firewall_rules for each of these names. ") != strings.Contains(f.Note, "each group found") ||
			strings.Contains(f.Note, "excluded_members leaves it out") != strings.Contains(f.Note, "each group found") ||
			strings.Contains(f.Note, "Rules for all, or for a network that it is in, count for it too") != strings.Contains(f.Note, "each group found") ||
			strings.Contains(f.Note, "not at the kind") != strings.Contains(f.Note, "each group found") ||
			strings.Contains(f.Note, "nobody can tell") != (unsure > 0) || strings.HasPrefix(f.Note, "No object") != (want == "") {
			t.Errorf("%q: %q, want %q: %+v", search, f, want, f)
		}
	}
	if f, err := objects(t, conn, "192.168.10.77", `,"offset":1,"limit":2`); err != nil || f.String() != "all Büro" || f.Total != 7 || !f.More {
		t.Errorf("a page: %+v, %v", f, err)
	}
}

// A range of one address is this address too.
func TestSearchForARangeOfOne(t *testing.T) {
	t.Parallel()
	conn, _ := searchLab(t, `{"name":"Net","type":"ipmask","subnet":"10.9.9.0 255.255.255.0"}`, `{"name":"One","type":"iprange","start-ip":"10.9.9.9","end-ip":"10.9.9.9"}`)
	if f, err := objects(t, conn, "10.9.9.9", ""); err != nil || f.String() != "One Net all Shop?" {
		t.Errorf("%q, %v", f, err)
	}
}

// Of some objects the relay shows no value. An answer to a text says so, also when it has other hits.
func TestSearchForAValueNotShown(t *testing.T) {
	t.Parallel()
	conn, _ := searchLab(t, `{"name":"Laptop","type":"mac","macaddr":[{"macaddr":"00:11:22:33:44:55"}]}`, `{"name":"Own net","type":"interface-subnet","subnet":"10.20.30.1 255.255.255.0"}`)
	for search, want := range map[string]string{"00:11:22": "", "10.20.30": "", "marco": "PC-0077", "laptop": "Laptop", "10.20.30.5": "all Own net? Laptop? Shop?"} {
		f, err := objects(t, conn, search, "")
		if err != nil || len(strings.Fields(f.String())) != len(strings.Fields(want)) || strings.Contains(f.Note, "Of 2 objects the relay shows no value") == (search == "10.20.30.5") {
			t.Errorf("%q: %q, want %q: %s, %v", search, f, want, f.Note, err)
		}
	}
}

// Without the right for the firewall the FortiGate sends empty lists. That is not "no hit".
func TestSearchWithoutTheRight(t *testing.T) {
	t.Parallel()
	conn, m := searchLab(t)
	for _, groups := range [][]json.RawMessage{raw(), raw(`{"name":"Sales","member":[],"comment":""}`)} {
		if err := errors.Join(m.SetResults(fortigate.PathAddresses, raw()), m.SetResults(fortigate.PathAddrGroups, groups)); err != nil {
			t.Fatal(err)
		}
		for _, search := range []string{"marco", "10.0.0.1"} {
			if f, err := objects(t, conn, search, ""); err == nil || !strings.Contains(err.Error(), "may read Firewall") {
				t.Errorf("%q with %d groups: %+v, %v", search, len(groups), f, err)
			}
		}
	}
}

// An object of which something is missing stays.
func TestSearchWithoutAField(t *testing.T) {
	t.Parallel()
	conn, m := searchLab(t, `{"type":"ipmask","subnet":"10.0.0.1 255.255.255.255"}`, `{"name":"Half","type":"ipmask"}`)
	for search, want := range map[string]string{"marco": "PC-0077 ? Half?", "half": "Half ?", "10.0.0.1": " all Half? Shop?"} {
		if f, err := objects(t, conn, search, ""); err != nil || f.String() != want || strings.Contains(f.Note, "left something out") != (search != "10.0.0.1") {
			t.Errorf("%q: %q, want %q: %s, %v", search, f, want, f.Note, err)
		}
	}
	// Without the text that the search is made for. Two objects from above stay in any case.
	for _, x := range []struct {
		path, field string
		unsure      int
	}{{fortigate.PathAddresses, "comment", 8}, {fortigate.PathAddresses, "associated-interface", 8}, {fortigate.PathAddrGroups, "comment", 5}} {
		m.LeaveOut = map[string][]string{x.path: {x.field}}
		if f, err := objects(t, conn, "nobody", ""); err != nil || f.Unsure != x.unsure || f.Total != x.unsure {
			t.Errorf("%s without %s: %q, want %d: %v", x.path, x.field, f, x.unsure, err)
		}
	}
}

func TestSearchForRules(t *testing.T) {
	t.Parallel()
	conn, m := office(t)
	if err := m.SetResults(fortigate.PathPolicies, whole([]string{"comments"},
		`{"policyid":1,"name":"Printing","srcintf":[{"name":"lan"}],"dstintf":[{"name":"dmz"}],"srcaddr":[{"name":"Outer"}],"dstaddr":[{"name":"Web"}],"service":[{"name":"Print-Raw"}],"schedule":"always","status":"enable","action":"accept"}`,
		`{"policyid":2,"name":"x","srcintf":[{"name":"lan2"}],"dstintf":[{"name":"wan"}],"srcaddr":[{"name":"PC"}],"dstaddr":[{"name":"all"}],"service":[{"name":"HTTPS"}],"schedule":"Weekdays","status":"enable","action":"accept","comments":"old scanner","ssl-ssh-profile":"my-inspection","av-profile":"strict-av","utm-status":"enable","groups":[{"name":"Interns"}]}`,
		`{"policyid":3,"name":"`+hiddenComment+`","srcintf":[{"name":"lan"}],"dstintf":[{"name":"wan"}],"srcaddr6":[{"name":"PC6"}],"dstaddr6":[{"name":"all"}],"service":[{"name":"HTTPS"}],"schedule":"always","status":"enable","action":"accept"}`)); err != nil {
		t.Fatal(err)
	}
	says := []string{"not at its action, status, logging, inspection_mode or expires", "not into groups", "not at the addresses in its objects",
		"list_address_objects finds the groups that it is in", "doesn't say which traffic is allowed", "use source_ip and destination_ip"}
	for args, want := range map[string]string{
		`"search":"print"`:                        "1",
		`"search":"RAW"`:                          "1",
		`"search":"scanner"`:                      "2",
		`"search":"weekdays"`:                     "2",
		`"search":"interns"`:                      "2",
		`"search":"my-insp"`:                      "2",
		`"search":"strict"`:                       "2",
		`"search":"pc6"`:                          "3",
		`"search":"lan"`:                          "1 2 3",
		`"search":"https","from_interface":"lan"`: "3",
		`"search":"Winter-2026"`:                  "",
		`"search":"accept"`:                       "",
	} {
		f, err := rules(t, conn, "{"+args+"}")
		if err != nil || f.String() != want || f.OnDevice != 3 || slices.ContainsFunc(says, func(s string) bool { return !strings.Contains(f.Note, s) }) || !strings.Contains(f.Note, "A text that the relay hides") || strings.Contains(f.Note, "are not for what you asked") != strings.Contains(args, "from_") || !strings.Contains(f.Note, "do not have this text") || strings.Contains(f.Note, "blocks the traffic") {
			t.Errorf("%s: %q, want %q: %s, %v", args, f, want, f.Note, err)
		}
	}
	for field, want := range map[string]string{"service": "1?search 2?search 3?search", "srcaddr": "1?search 2?search 3?search", "name": "1?search 2?search 3?search", "comments": "1?search 2?search 3?search",
		"utm-status": "1?search 2?search 3?search", "status": "", "srcaddr-negate": "", "inspection-mode": "", "policy-expiry": ""} {
		m.LeaveOut = map[string][]string{fortigate.PathPolicies: {field}}
		if f, err := rules(t, conn, `{"search":"nobody"}`); err != nil || f.String() != want || strings.Contains(f.Note, "left something out") != (want != "") {
			t.Errorf("without %s: %q, want %q: %v", field, f, want, err)
		}
	}
}

// A rule is found by each text that it has.
func TestSearchInEveryFieldOfARule(t *testing.T) {
	t.Parallel()
	conn, m := office(t)
	rule := func(id int, x string) string {
		n := func(s string) string { return `[{"name":"` + x + s + `"}]` }
		return fmt.Sprintf(`{"policyid":%d,"status":"enable","action":"accept","name":"%[2]sname","comments":"%[2]scomment","srcintf":%s,"dstintf":%s,"srcaddr":%s,"dstaddr":%s,"srcaddr6":%s,"dstaddr6":%s,"service":%s,"schedule":"%[2]sschedule",`+
			`"users":%[10]s,"groups":%s,"fsso-groups":%s,"internet-service":"enable","internet-service-name":%s,"internet-service-src":"enable","internet-service-src-name":%s,"src-vendor-mac":%s,"utm-status":"enable","ssl-ssh-profile":"%[2]stls"`,
			id, x, n("from"), n("to"), n("source"), n("target"), n("six"), n("sixto"), n("service"), n("user"), n("team"), n("fsso"), n("cloud"), n("origin"), n("vendor"))
	}
	if err := m.SetResults(fortigate.PathPolicies, raw(rule(1, "a-")+`,"av-profile":"a-virus"}`, rule(2, "b-")+`,"profile-type":"group","profile-group":"b-bundle"}`)); err != nil {
		t.Fatal(err)
	}
	for _, text := range strings.Fields("name comment from to source target six sixto service schedule user team fsso cloud origin vendor tls virus") {
		if f, err := rules(t, conn, `{"search":"a-`+text+`"}`); err != nil || f.String() != "1" {
			t.Errorf("%s: %q, %v", text, f, err)
		}
	}
	if f, err := rules(t, conn, `{"search":"b-bundle"}`); err != nil || f.String() != "2" {
		t.Errorf("the group of profiles: %q, %v", f, err)
	}
}

func TestWrongSearch(t *testing.T) {
	t.Parallel()
	conn, m := office(t)
	clear(m.Requests)
	for _, x := range []struct{ tool, args, want string }{
		{"list_address_objects", `{"search":"x"}`, "2 to 200"},
		{"list_address_objects", `{"search":"  x "}`, "2 to 200"},
		{"list_address_objects", `{"search":"ü"}`, "2 to 200"},
		{"list_address_objects", `{"search":"` + strings.Repeat("x", 201) + `"}`, "2 to 200"},
		{"list_address_objects", `{"search":"2001:db8::1"}`, "only IPv4 objects"},
		{"list_firewall_rules", `{"search":"x"}`, "2 to 200"},
		{"list_firewall_rules", `{"search":"10.0.0.5"}`, "source_ip or destination_ip"},
		{"list_firewall_rules", `{"search":"10.0.0.5/32"}`, "source_ip or destination_ip"},
		{"list_firewall_rules", `{"search":"2001:db8::5"}`, "source_ip or destination_ip"},
		{"list_firewall_rules", `{"search":"web","rule_id":1}`, "leave out the filters"},
	} {
		_, err := toolByName(t, conn, x.tool).Call(t.Context(), json.RawMessage(x.args))
		var wrong *sdk.ArgError
		if !errors.As(err, &wrong) || !strings.Contains(err.Error(), x.want) {
			t.Errorf("%s %.60s: %v", x.tool, x.args, err)
		}
	}
	if len(m.Requests) > 0 {
		t.Errorf("asked the FortiGate %v", m.Requests)
	}
}

// Many objects take no long time.
func TestSearchInManyObjects(t *testing.T) {
	many := make([]string, 20_000)
	for i := range many {
		many[i] = fmt.Sprintf(`{"name":"PC-%05d","type":"ipmask","subnet":"10.%d.%d.%d 255.255.255.255","comment":"Room %d"}`, i, i/65536, i/256%256, i%256, i)
	}
	conn, _ := searchLab(t, many...)
	began := time.Now()
	for search, want := range map[string]string{"room 19999": "PC-19999", "10.0.1.1": "PC-00257 all Shop?"} {
		if f, err := objects(t, conn, search, ""); err != nil || f.String() != want {
			t.Errorf("%q: %q, want %q: %v", search, f, want, err)
		}
	}
	if took := time.Since(began); took > time.Minute {
		t.Errorf("took %s", took)
	} else {
		t.Log(took)
	}
}

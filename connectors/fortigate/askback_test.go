// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate_test

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/internal/mcpserver"
	"github.com/besfort-ai/besfort/pkg/link"
)

// What an answer shows of a user, an address or a name can stand in the next question.
func TestAskWithAStandIn(t *testing.T) {
	t.Parallel()
	hidden, _ := peopledTools(t, true)
	open, _ := peopledTools(t, false)
	raw := func(tools *mcpserver.Tools, tool string, args map[string]any) (string, bool) {
		t.Helper()
		in, err := json.Marshal(args)
		if err != nil {
			t.Fatal(err)
		}
		res := tools.RunLink(t.Context(), link.Call{Tool: tool, Args: in})
		return res.Texts[0], res.Failed
	}
	type answer struct {
		Items []map[string]any `json:"items"`
		Note  string           `json:"search_note"`
		Rules string           `json:"filter_note"`
	}
	ask := func(tools *mcpserver.Tools, tool string, args map[string]any) answer {
		t.Helper()
		text, failed := raw(tools, tool, args)
		var out answer
		if err := json.Unmarshal([]byte(text), &out); failed || err != nil {
			t.Fatalf("%s %v: %v, %s", tool, args, err, text)
		}
		return out
	}
	// The same question to a relay that hides nothing, with the real value, finds the same.
	same := func(tool, field, shown, real string, least int) {
		t.Helper()
		var a, b []string
		for _, x := range ask(hidden, tool, map[string]any{field: shown}).Items {
			a = append(a, fmt.Sprint(x["id"], x["unsure"], strings.Split(fmt.Sprint(x["name"]), "_")[0]))
		}
		for _, x := range ask(open, tool, map[string]any{field: real}).Items {
			b = append(b, fmt.Sprint(x["id"], x["unsure"], strings.Split(fmt.Sprint(x["name"]), "_")[0]))
		}
		if !slices.Equal(a, b) || len(a) < least {
			t.Errorf("%s, %s: %s gives %q, and %s gives %q", tool, field, shown, a, real, b)
		}
	}
	find := func(of answer, name, field string) string {
		t.Helper()
		for _, x := range of.Items {
			if strings.HasPrefix(fmt.Sprint(x["name"]), name) {
				if text, ok := x[field].(string); ok {
					return text
				}
				return fmt.Sprint(x[field].([]any)[0])
			}
		}
		t.Fatalf("no %s", name)
		return ""
	}

	objects, realObjects := ask(hidden, "list_address_objects", nil), ask(open, "list_address_objects", nil)
	rules, realRules := ask(hidden, "list_firewall_rules", nil), ask(open, "list_firewall_rules", nil)
	address := strings.TrimSuffix(find(objects, "Tor-Exit-1", "address"), "/32")
	real := strings.TrimSuffix(find(realObjects, "Tor-Exit-1", "address"), "/32")
	if !strings.HasPrefix(address, "public-") {
		t.Fatalf("the address %s", address)
	}
	same("list_firewall_rules", "source_ip", address, real, 3)
	same("list_firewall_rules", "destination_ip", address, real, 3)
	same("list_address_objects", "search", address, real, 2)
	same("list_address_objects", "search", " "+address+" ", real, 2)
	for _, field := range []string{"from_interface", "to_interface"} {
		of := map[string]string{"from_interface": "from", "to_interface": "to"}[field]
		same("list_firewall_rules", field, find(rules, "Guest Internet", of), find(realRules, "Guest Internet", of), 1)
	}
	name, realName := find(objects, "LAN-Subnet", "name"), find(realObjects, "LAN-Subnet", "name")
	same("find_object_uses", "name", name, realName, 2)
	same("find_object_uses", "name", " "+name+" ", realName, 2)
	same("find_object_uses", "name", realName, realName, 2)
	same("list_firewall_rules", "search", name, realName, 2)
	same("list_firewall_rules", "search", realName, realName, 2)
	same("list_address_objects", "search", name, realName, 1)

	// The rule that decides is the same, with the names of the interfaces as an answer shows them and with the real ones.
	decided := func(tools *mcpserver.Tools, from, to string) string {
		t.Helper()
		text, failed := raw(tools, "find_deciding_rule", map[string]any{"source_ip": "192.168.10.41", "destination_ip": "172.16.10.20", "port": 443,
			"from_interface": from, "to_interface": to})
		var d struct {
			Result string `json:"result"`
			Place  int    `json:"place"`
			Note   string `json:"decision_note"`
		}
		if err := json.Unmarshal([]byte(text), &d); failed || err != nil {
			t.Fatalf("%v, %s", err, text)
		}
		return fmt.Sprint(d.Result, d.Place, strings.Contains(d.Note, "Both sides are the same interface or zone"))
	}
	port, realPort := find(rules, "LAN to DMZ", "from"), find(realRules, "LAN to DMZ", "from")
	if a, b := decided(hidden, port, find(rules, "LAN to DMZ", "to")), decided(open, realPort, find(realRules, "LAN to DMZ", "to")); a != b || !strings.HasPrefix(a, "accept") || !strings.HasSuffix(a, "false") {
		t.Errorf("with hidden names %q, without %q", a, b)
	}
	zone, realZone := find(ask(hidden, "list_interfaces", nil), port, "zones"), find(ask(open, "list_interfaces", nil), realPort, "zones")
	if a, b := decided(hidden, zone, port), decided(open, realZone, realPort); a != b || !strings.HasSuffix(a, "true") {
		t.Errorf("a zone and its part, with hidden names %q, without %q", a, b)
	}

	// Two names that look the same: the one that somebody writes out goes first.
	for name, rule := range map[string]float64{"x@planted.example": 5, "X@planted.example": 6} {
		if got := ask(hidden, "find_object_uses", map[string]any{"name": name}).Items; len(got) != 1 || got[0]["id"] != rule {
			t.Errorf("%s: %v", name, got)
		}
	}

	// Somebody who asks with what an answer shows can mean both.
	both := regexp.MustCompile(`[\[ ](mail-[a-z2-7]{3}-[0-9]+)[\] ]`).FindStringSubmatch(fmt.Sprint(rules.Items))[1]
	if text, failed := raw(hidden, "find_object_uses", map[string]any{"name": both}); both == "" || !failed || !strings.Contains(text, "several names on this device look the same") {
		t.Errorf("%q: failed %v, %s", both, failed, text)
	}

	// A user is found by the text that stands for the name, and not by the name.
	count := func(tool, search string) int { return len(ask(hidden, tool, map[string]any{"search": search}).Items) }
	user := find(rules, "Branch VPN in", "users")
	if n := count("list_firewall_rules", user); n != 1 {
		t.Errorf("%s is in %d rules", user, n)
	}
	// Nothing says yes to a guess, and a number is not found in a longer one.
	for _, guess := range []string{"Anna", "planted", "Ben", "198.51", "2001:db8", strings.TrimSuffix(user, "1") + "99"} {
		if a, b := count("list_firewall_rules", guess), count("list_address_objects", guess); a+b != 0 {
			t.Errorf("%s is found in %d rules and %d objects", guess, a, b)
		}
	}
	if shown := fmt.Sprint(rules.Items); !strings.HasSuffix(user, "-1") || !strings.Contains(shown, user+"0") {
		t.Errorf("there is no %s0 in another rule: %s", user, shown)
	}
	// An object whose name has an IPv6 address is found by its whole name, not by this address.
	if text, failed := raw(hidden, "list_address_objects", map[string]any{"search": regexp.MustCompile(`public-[a-z2-7]{3}-[0-9]+`).FindAllString(name, 2)[1]}); !failed || !strings.Contains(text, "shows only IPv4 objects") {
		t.Errorf("failed %v, %s", failed, text)
	}
	for _, x := range []answer{ask(hidden, "list_address_objects", map[string]any{"search": "xyz"}), ask(open, "list_address_objects", map[string]any{"search": "xyz"})} {
		if hides := x.Note != "" && strings.Contains(x.Note, "never looks into a comment"); hides != strings.Contains(x.Note, "This device hides") || hides == strings.Contains(x.Note, "members and comments") {
			t.Errorf("%s", x.Note)
		}
	}

	// A text from before a restart.
	const old, says = "public-zzz-1", "didn't give since it started"
	for _, x := range []struct {
		tool, field string
		fails       bool
	}{{"list_firewall_rules", "source_ip", true}, {"list_firewall_rules", "destination_ip", true}, {"list_firewall_rules", "from_interface", true}, {"list_firewall_rules", "search", false}, {"list_address_objects", "search", false}, {"find_object_uses", "name", true}} {
		text, failed := raw(hidden, x.tool, map[string]any{x.field: old})
		if failed != x.fails || !strings.Contains(text, says) {
			t.Errorf("%s, %s: failed %v, %s", x.tool, x.field, failed, text)
		}
		if text, _ := raw(open, x.tool, map[string]any{x.field: old}); strings.Contains(text, says) {
			t.Errorf("%s, %s, nothing hidden: %s", x.tool, x.field, text)
		}
	}
	// A name can look like such a text.
	if text, failed := raw(hidden, "find_object_uses", map[string]any{"name": "public-web-1"}); failed || strings.Contains(text, says) {
		t.Errorf("failed %v, %s", failed, text)
	}
	// An example of the relay itself doesn't look like an address of this device.
	if text, failed := raw(hidden, "list_firewall_rules", map[string]any{"source_ip": "LAN"}); !failed || !strings.Contains(text, "must be one IP address") || strings.Contains(text, "public-") {
		t.Errorf("failed %v, %s", failed, text)
	}
	// The other relay doesn't know the text, and must not say whose it is.
	if text, failed := raw(open, "list_firewall_rules", map[string]any{"source_ip": address}); !failed || !strings.Contains(text, "must be one IP address") {
		t.Errorf("failed %v, %s", failed, text)
	}
}

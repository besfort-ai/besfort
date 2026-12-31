// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense

import (
	"maps"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/internal/change"
)

func alias(action, name string, values ...change.Value) change.Step {
	s := change.Step{Action: action, Object: aliasObject, ID: name, Values: values}
	if action == change.Add {
		s.ID, s.Name = "", name
	}
	return s
}

// withAliases has a few aliases more: one in another one, and rules that use them.
func withAliases(t *testing.T) *world {
	w := three(t)
	for i, a := range [][3]string{{"Printers", hosts, "192.0.2.51\n192.0.2.52"}, {"Branch", networks, "10.20.0.0/16"}, {"Inside_all", group, "Printers\nBranch"}, {"App_ports", ports, "8081\n9000:9010"}, {"Nobody", hosts, "192.0.2.77"}, {"Remote", hosts, "203.0.113.70"}} {
		one := maps.Clone(w.fw.Alias("Web_servers"))
		one["uuid"], one["name"], one["type"], one["%type"], one["content"], one["description"] = strings.Replace(rule(700+i), "8000", "9000", 1), a[0], a[1], a[1], a[2], "Made up"
		w.fw.Answers["firewall/alias/search_item"] = append(slices.Clone(w.fw.Answers["firewall/alias/search_item"].([]any)), any(one))
	}
	w.fw.Edit(rule(911), map[string]any{"source_net": "Inside_all"})
	w.fw.Edit(rule(912), map[string]any{"destination_port": "App_ports"})
	w.fw.Edit(rule(950), map[string]any{"source_net": "Remote", "destination_port": ""})
	return w
}

// Each action there and back on the simulated firewall, also with a rule in the same change.
func TestAliasesThereAndBack(t *testing.T) {
	for name, c := range map[string]struct {
		steps []change.Step
		sent  int
		has   map[string]string // what is loaded afterwards
	}{
		"add hosts":     {[]change.Step{alias(change.Add, "New_hosts", one("type", hosts), one("content", "192.0.2.61", "192.0.2.70-192.0.2.79", "files.example.com", "Printers"))}, 2, map[string]string{"New_hosts": "192.0.2.61\n192.0.2.70-192.0.2.79\nfiles.example.com\nPrinters"}},
		"add networks":  {[]change.Step{alias(change.Add, "New_nets", one("type", networks), one("content", "10.30.0.0/24", "2001:db8:1::/48"), one("comment", "For the lab"))}, 2, map[string]string{"New_nets": "10.30.0.0/24\n2001:db8:1::/48"}},
		"add ports":     {[]change.Step{alias(change.Add, "New_ports", one("type", ports), one("content", "443", "8000-8100", "App_ports"))}, 2, map[string]string{"New_ports": "443\n8000:8100\nApp_ports"}},
		"edit hosts":    {[]change.Step{alias(change.Edit, "Printers", one("content", "192.0.2.51", "192.0.2.53"))}, 2, map[string]string{"Printers": "192.0.2.51\n192.0.2.53"}},
		"edit ports":    {[]change.Step{alias(change.Edit, "App_ports", one("content", "8081", "9000-9020"))}, 2, map[string]string{"App_ports": "8081\n9000:9020"}},
		"edit the note": {[]change.Step{alias(change.Edit, "Remote", one("comment", "Old office"))}, 2, map[string]string{"Remote": "203.0.113.70"}},
		"delete":        {[]change.Step{alias(change.Delete, "Nobody")}, 2, map[string]string{"Nobody": ""}},
		"a rule with a new alias": {[]change.Step{alias(change.Add, "New_hosts", one("type", hosts), one("content", "192.0.2.61")),
			made("For the new ones", rule(912), one("port", "New_ports"))}, 0, nil},
		"a rule with two new aliases": {[]change.Step{alias(change.Add, "New_hosts", one("type", hosts), one("content", "192.0.2.61")), alias(change.Add, "New_ports", one("type", ports), one("content", "8443", "8500-8510")),
			{Action: change.Add, Object: change.RuleObject, Name: "For the new ones", Next: rule(912), Values: []change.Value{one("action", "pass"), one("interface", "lan"), one("protocol", "TCP"), one("source", "New_hosts"), one("destination", "198.51.100.7"), one("port", "New_ports")}}},
			5, map[string]string{"New_hosts": "192.0.2.61", "New_ports": "8443\n8500:8510"}},
		"a rule and its alias go": {[]change.Step{{Action: change.Delete, Object: change.RuleObject, ID: rule(950)}, alias(change.Delete, "Remote")}, 3, map[string]string{"Remote": ""}},
	} {
		t.Run(name, func(t *testing.T) {
			w := withAliases(t).knowsWays()
			if name == "a rule with a new alias" { // it names one that nobody makes
				for i := range c.steps[1].Values[:len(c.steps[1].Values)-1] {
					if c.steps[1].Values[i].Field == "port" {
						c.steps[1].Values = slices.Delete(c.steps[1].Values, i, i+1)
						break
					}
				}
				if _, err := w.steps(c.steps...); err == nil || !strings.Contains(err.Error(), "found no") {
					t.Error(err)
				}
				return
			}
			w.fw.Edit(rule(950), map[string]any{"destination_port": "8099"})
			saved := func() []any {
				all := slices.Clone(w.fw.Answers["firewall/alias/search_item"].([]any))
				for i := range all {
					all[i] = maps.Clone(all[i].(map[string]any))
				}
				slices.SortFunc(all, func(a, b any) int {
					return strings.Compare(a.(map[string]any)["name"].(string), b.(map[string]any)["name"].(string))
				})
				return all
			}
			was, order := saved(), w.order()
			s := w.does(c.steps...)
			if s.Where != change.Done || len(w.fw.Sent()) != c.sent {
				t.Fatalf("%s %s %q", s.Where, s.Why, w.fw.Sent())
			}
			for name, content := range c.has {
				if w.fw.Tables[name] != content {
					t.Errorf("%s has %q loaded, want %q", name, w.fw.Tables[name], content)
				}
			}
			p, err := w.relay.TakeBack(t.Context(), s.ID, ann)
			if err != nil {
				t.Fatal(err)
			}
			if s = w.approves(p); s.Where != change.Done || w.order() != order {
				t.Fatalf("back: %s %s %q", s.Where, s.Why, w.fw.Sent())
			}
			now := saved()
			if len(now) != len(was) {
				t.Fatalf("%d aliases, before %d", len(now), len(was))
			}
			for i := range now {
				a, b := now[i].(map[string]any), was[i].(map[string]any)
				for k, v := range b {
					if !slices.Contains(strings.Fields(aliasNow), k) && !reflect.DeepEqual(a[k], v) {
						t.Errorf("%s of %s was %v and is %v", k, b["name"], v, a[k])
					}
				}
			}
		})
	}
}

func TestAliasesRefused(t *testing.T) {
	const stays, known = "Change this one on the device", "its Besfort server, or the relay can't tell"
	for name, c := range map[string]struct {
		step change.Step
		want string
	}{
		"one with a sign-in":              {alias(change.Edit, "Bad_hosts", one("content", "192.0.2.1")), "did not say what the content"},
		"its note":                        {alias(change.Edit, "Bad_hosts", one("comment", "x")), stays},
		"it goes":                         {alias(change.Delete, "Bad_hosts"), stays},
		"one that is not there":           {alias(change.Edit, "Nowhere", one("content", "192.0.2.1")), "no alias with this name"},
		"a kind that fetches a list":      {alias(change.Add, "New", one("type", "urltable"), one("content", "https://lists.example.com/a")), "doesn't know this value"},
		"another kind":                    {alias(change.Edit, "Printers", one("type", networks)), "stays. Make a new one"},
		"without content":                 {alias(change.Add, "New", one("type", hosts)), "needs the field content"},
		"a name that is there":            {alias(change.Add, "PRINTERS", one("type", hosts), one("content", "192.0.2.1")), "taken already"},
		"a name with a space":             {alias(change.Add, "New hosts", one("type", hosts), one("content", "192.0.2.1")), "begins with a letter"},
		"a mistyped alias":                {alias(change.Add, "New", one("type", hosts), one("content", "Printerz")), "one of the new entries"},
		"a network in hosts":              {alias(change.Add, "New", one("type", hosts), one("content", "192.0.2.0/24")), "one of the new entries"},
		"a network with the wrong start":  {alias(change.Add, "New", one("type", networks), one("content", "192.0.2.7/24")), "one of the new entries"},
		"an address in ports":             {alias(change.Add, "New", one("type", ports), one("content", "192.0.2.7")), "one of the new entries"},
		"an address in a group":           {alias(change.Add, "New", one("type", group), one("content", "192.0.2.7")), "one of the new entries"},
		"ports in hosts":                  {alias(change.Add, "New", one("type", hosts), one("content", "App_ports")), "an alias for ports only takes"},
		"hosts in ports":                  {alias(change.Add, "New", one("type", ports), one("content", "Printers")), "an alias for ports only takes"},
		"itself":                          {alias(change.Edit, "Printers", one("content", "Printers")), "part of itself"},
		"itself through another":          {alias(change.Edit, "Branch", one("content", "Inside_all")), "part of itself"},
		"a rule uses it":                  {alias(change.Delete, "App_ports"), "still in use: rule " + rule(912)},
		"another alias uses it":           {alias(change.Delete, "Printers"), "still in use: another alias"},
		"a line break":                    {alias(change.Edit, "Printers", one("content", "192.0.2.1\n192.0.2.2")), ""},
		"the relay is in it now":          {alias(change.Edit, "Printers", one("content", "192.0.2.51", relayHere)), known},
		"a range with the relay in it":    {alias(change.Edit, "Printers", one("content", "192.0.2.10-192.0.2.60")), known},
		"the network of the server":       {alias(change.Edit, "Branch", one("content", "10.20.0.0/16", "198.18.0.0/15")), known},
		"everything":                      {alias(change.Edit, "Branch", one("content", "0.0.0.0/0")), known},
		"a name that nobody can tell":     {alias(change.Edit, "Printers", one("content", "192.0.2.51", "192.0.2.52", "files.example.com")), known},
		"the port of the relay":           {alias(change.Edit, "App_ports", one("content", "8081", "9000-9010", "443")), known},
		"a range over it":                 {alias(change.Edit, "App_ports", one("content", "400-9010")), known},
		"names":                           {alias(change.Edit, "App_ports", one("content", "8081", "9000-9010", "53")), known},
		"outside, in a rule for any port": {alias(change.Edit, "Remote", one("content", "203.0.113.71")), known},
	} {
		w := withAliases(t).knowsWays()
		if _, err := w.steps(c.step); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
		if len(w.fw.Sent()) != 0 {
			t.Errorf("%s: %q", name, w.fw.Sent())
		}
	}
}

// When nobody knows the ways, an alias only changes when all rules with it are for sure about other ports.
func TestAliasesWithoutWays(t *testing.T) {
	w := withAliases(t)
	if _, err := w.steps(alias(change.Edit, "Printers", one("content", "192.0.2.51"))); err != nil { // its rule is for port 8081
		t.Error(err)
	}
	w.fw.Edit(rule(911), map[string]any{"destination_port": ""})
	if _, err := w.steps(alias(change.Edit, "Printers", one("content", "192.0.2.51"))); err == nil || !strings.Contains(err.Error(), errAlias.Error()) {
		t.Error(err)
	}
	w.fw.Edit(rule(911), map[string]any{"enabled": "0"})
	w.fw.Apply()
	if _, err := w.steps(alias(change.Edit, "Printers", one("content", "192.0.2.51"))); err != nil {
		t.Error(err)
	}
}

func TestAliasNotes(t *testing.T) {
	w := withAliases(t).knowsWays()
	for name, want := range map[string]string{"Printers": "one rule uses this alias: " + rule(911), "Nobody": "no rule uses this alias now"} {
		p, err := w.steps(alias(change.Edit, name, one("content", "192.0.2.90")))
		if err != nil || !strings.Contains(p.Text(), want) || !strings.Contains(p.Text(), "address translation") {
			t.Errorf("%s: %v\n%s", name, err, p.Text())
		}
	}
}

// OPNsense knows more places that use an alias than the relay. It refuses, and then nothing was done.
func TestAliasInUseElsewhere(t *testing.T) {
	w := withAliases(t).knowsWays()
	w.fw.Translates = []string{"Nobody"}
	if s := w.does(alias(change.Delete, "Nobody")); s.Where != change.NotDone || w.fw.Alias("Nobody") == nil || !strings.Contains(s.Reason(), "OPNsense refused to delete the alias Nobody, because something still uses it") {
		t.Errorf("%s %s", s.Where, s.Reason())
	}
	w.fw.Translates, w.fw.Invalid = nil, "content"
	if s := w.does(alias(change.Edit, "Nobody", one("content", "192.0.2.78"))); s.Where != change.NotDone || !strings.Contains(s.Why, "content") {
		t.Errorf("%s %s", s.Where, s.Why)
	}
}

// What signs in somewhere never gets into a preview, a backup or the files of the relay.
func TestAliasSecretsStayThere(t *testing.T) {
	w := withAliases(t).knowsWays()
	all, err := w.dev.List(t.Context(), aliasObject)
	if err != nil {
		t.Fatal(err)
	}
	b, err := w.dev.Backup(t.Context(), []change.Step{alias(change.Delete, "Nobody")})
	if err != nil || !strings.Contains(string(b), "Nobody") {
		t.Fatal(err, string(b))
	}
	text := string(b)
	for _, a := range all {
		for _, v := range a.Fields {
			if s, ok := v.(string); ok {
				text += s + "\n"
			}
		}
	}
	if strings.Contains(text, "not-asked-for") {
		t.Error("a sign-in got out")
	}
}

func TestOnlyWholeAliases(t *testing.T) {
	for body, want := range map[string]bool{
		`{"alias":{"content":"192.0.2.1"}}`: true, `{"alias":{"name":"A","type":"host","content":"192.0.2.1"}}`: true,
		`{"alias":{"name":"A"}}`: false, `{"alias":{"type":"host"}}`: false, `{"alias":{"name":"A","type":"urltable"}}`: false, `{"alias":{"password":"x"}}`: false,
		`{"alias":{}}`: false, `{"alias":{"content":null}}`: false, `{"alias":{"content":"a"},"x":{}}`: false, `{}`: false,
	} {
		if isAlias(t.Context(), []byte(body)) != want {
			t.Error(body)
		}
	}
	w := start(t)
	for _, path := range []string{"/api/firewall/alias/import", "/api/firewall/alias/toggle_item/" + rule(1) + "/0", "/api/firewall/alias/del_item/" + rule(1) + "," + rule(2), "/api/firewall/alias/set"} {
		if _, err := w.dev.ask(t.Context(), http.MethodPost, path, ""); err == nil {
			t.Error(path)
		}
	}
	if len(w.fw.Sent()) != 0 {
		t.Error(w.fw.Sent())
	}
}

func TestSpan(t *testing.T) {
	for one, want := range map[string]string{"192.0.2.7": "192.0.2.7 192.0.2.7", "10.20.0.0/14": "10.20.0.0 10.23.255.255", "0.0.0.0/0": "0.0.0.0 255.255.255.255", "!192.0.2.128/25": "192.0.2.128 192.0.2.255",
		"192.0.2.1-192.0.2.9": "192.0.2.1 192.0.2.9", "2001:db8::/33": "2001:db8:: 2001:db8:7fff:ffff:ffff:ffff:ffff:ffff", "192.0.2.9-192.0.2.1": "", "files.example.com": "", "192.0.2.1-2001:db8::1": "", "fe80::1%em0": ""} {
		from, to, ok := span(one)
		if got := from.String() + " " + to.String(); ok != (want != "") || ok && got != want {
			t.Errorf("%s: %s %v", one, got, ok)
		}
	}
}

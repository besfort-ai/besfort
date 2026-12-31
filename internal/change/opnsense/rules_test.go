// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense

import (
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/internal/change"
	mock "github.com/besfort-ai/besfort/mock/opnsense"
)

func (w *world) order() string {
	w.t.Helper()
	all, err := w.dev.List(w.t.Context(), change.RuleObject)
	if err != nil {
		w.t.Fatal(err)
	}
	var names []string
	for _, r := range all {
		if r.Fields["prio_group"] == "400000" { // behind it come only those whose interface is gone
			names = append(names, strings.ReplaceAll(r.Name, " ", "_"))
		}
	}
	return strings.Join(names, " ")
}

func (w *world) steps(steps ...change.Step) (change.Preview, error) {
	return w.relay.Prepare(w.t.Context(), change.Wish{Device: "edge", Steps: steps, For: ann})
}

func (w *world) does(steps ...change.Step) change.State {
	w.t.Helper()
	p, err := w.steps(steps...)
	if err != nil {
		w.t.Fatal(err)
	}
	return w.approves(p)
}

func (w *world) approves(p change.Preview) change.State {
	w.t.Helper()
	s, err := w.relay.Approve(w.t.Context(), p.ID, p.Hash(), "root")
	if err != nil {
		w.t.Fatal(err)
	}
	return s
}

func one(field string, after ...string) change.Value { return change.Value{Field: field, After: after} }

func made(name, next string, more ...change.Value) change.Step {
	return change.Step{Action: change.Add, Object: change.RuleObject, Name: name, Next: next, Values: append([]change.Value{
		one("action", "pass"), one("interface", "lan"), one("protocol", "TCP"), one("source", "192.0.2.0/24"), one("destination", "198.51.100.7"), one("port", "8443")}, more...)}
}

func rule(n int) string { return fmt.Sprintf("00000000-0000-4000-8000-%012d", n) }

// three has three rules more for one interface, with numbers that leave no room between the first two.
func three(t *testing.T) *world {
	w := start(t)
	rows := w.fw.Answers["firewall/filter/search_rule"].([]any)
	for _, r := range []struct {
		n    int
		name string
	}{{911, "First"}, {912, "Second"}, {950, "Third"}} {
		rows = append(rows, mock.Rule(r.n, "400000", map[string]any{"protocol": "TCP", "%protocol": "TCP", "destination_port": "8081", "description": r.name}))
	}
	w.fw.Answers["firewall/filter/search_rule"] = rows
	w.fw.Apply()
	return w
}

// Each action there and back on the simulated firewall: what is saved, what is loaded, and the order.
func TestRulesThereAndBack(t *testing.T) {
	for name, c := range map[string]struct {
		step func() change.Step
		has  string // the new order, from the first of the three on
		sent int    // requests, with apply
	}{
		"edit": {func() change.Step {
			return change.Step{Action: change.Edit, Object: change.RuleObject, ID: rule(912), Values: []change.Value{one("source", "192.0.2.9"), one("port", "8000-8100"), one("direction", "any")}}
		}, "First Second Third", 2},
		"add in between": {func() change.Step { return made("New one", rule(912)) }, "First New_one Second Third", 3},
		"ping": {func() change.Step {
			return change.Step{Action: change.Edit, Object: change.RuleObject, ID: rule(912), Values: []change.Value{one("protocol", "ICMP"), one("port", "")}}
		}, "First Second Third", 2},
		"add at the end": {func() change.Step { return made("New one", "") }, "First Second Third New_one", 2},
		"delete": {func() change.Step {
			return change.Step{Action: change.Delete, Object: change.RuleObject, ID: rule(912)}
		}, "First Third", 2},
		"move up": {func() change.Step {
			return change.Step{Action: change.Move, Object: change.RuleObject, ID: rule(950), Next: rule(911)}
		}, "Third First Second", 2},
		"move to the end": {func() change.Step { return change.Step{Action: change.Move, Object: change.RuleObject, ID: rule(911)} }, "Second Third First", 3},
	} {
		t.Run(name, func(t *testing.T) {
			w := three(t)
			was, second := w.order(), w.fw.Rule(rule(912))
			s := w.does(c.step())
			if s.Where != change.Done || !strings.HasSuffix(w.order(), c.has) || len(w.fw.Sent()) != c.sent {
				t.Fatalf("%s %s\n%s\n%q", s.Where, s.Why, w.order(), w.fw.Sent())
			}
			p, err := w.relay.TakeBack(t.Context(), s.ID, ann)
			if err != nil {
				t.Fatal(err)
			}
			if s = w.approves(p); s.Where != change.Done || w.order() != was {
				t.Fatalf("back: %s %s\n%s\n%q", s.Where, s.Why, w.order(), w.fw.Sent())
			}
			// Everything that a person set is as before, also the ID.
			now := w.fw.Rule(rule(912))
			for k, v := range second {
				if !slices.Contains([]string{"sequence", "sort_order", "audit"}, k) && !slices.Contains(counters, k) && !strings.HasPrefix(k, "%") && !reflect.DeepEqual(now[k], v) {
					t.Errorf("%s was %v and is %v", k, v, now[k])
				}
			}
			if now["pf_rules"] == nil {
				t.Error("the rule is not in use")
			}
		})
	}
}

// The rule for a new one stands word for word on the firewall, and nothing in it comes from OPNsense's own rule for a start.
func TestANewRule(t *testing.T) {
	w := three(t)
	s := w.does(made("New one", "", one("logging", "all"), one("source_inverted", "yes"), one("direction", "out"), one("status", "disable")))
	r := w.fw.Rule(s.Got[0].ID)
	for k, v := range map[string]string{"action": "pass", "interface": "lan", "protocol": "TCP", "source_net": "192.0.2.0/24", "source_not": "1", "destination_net": "198.51.100.7", "destination_not": "0", "destination_port": "8443",
		"log": "1", "direction": "out", "enabled": "0", "description": "New one", "quick": "1", "statetype": "keep", "gateway": ""} {
		if r[k] != v {
			t.Errorf("%s is %v, want %v", k, r[k], v)
		}
	}
	if s.Where != change.Done || r["pf_rules"] != nil {
		t.Errorf("%s %s, in use: %v", s.Where, s.Why, r["pf_rules"])
	}
}

func TestRulesRefused(t *testing.T) {
	edit := func(v ...change.Value) change.Step {
		return change.Step{Action: change.Edit, Object: change.RuleObject, ID: rule(912), Values: v}
	}
	without := made("New one", "")
	without.Values = without.Values[1:]
	for name, c := range map[string]struct {
		step change.Step
		want string
	}{
		"the relay's way in":            {edit(one("port", "443")), errWay.Error()},
		"a range with the way in":       {edit(one("port", "400-500")), errWay.Error()},
		"no port, so all of them":       {edit(one("port", "")), errWay.Error()},
		"any protocol":                  {edit(one("protocol", "any"), one("port", "")), errWay.Error()},
		"a new one for the way in":      {made("New one", "", change.Value{}), "no such change"},
		"two addresses":                 {edit(one("source", "192.0.2.9", "192.0.2.10")), "is one address or network, or one or more aliases"},
		"an address for both":           {edit(one("source", "192.0.2.9"), one("ip_version", "both")), "needs the ip_version IPv4"},
		"an IPv6 address":               {edit(one("destination", "2001:db8::1")), "needs the ip_version IPv6"},
		"an alias that isn't there":     {edit(one("source", "Nobody")), "found no address or network or alias"},
		"a network with a wrong mask":   {edit(one("source", "192.0.2.1/24")), "found no address"},
		"two in one text":               {edit(one("source", "192.0.2.1,192.0.2.2")), "found no address"},
		"a port and no such protocol":   {edit(one("protocol", "ICMP")), "a port needs the protocol"},
		"another interface":             {edit(one("interface", "wan")), "Make a new one instead"},
		"an interface that isn't there": {func() change.Step { s := made("x", ""); s.Values[1] = one("interface", "opt9"); return s }(), "found no interface"},
		"without an action":             {without, "needs the field action"},
		"out of its group":              {change.Step{Action: change.Move, Object: change.RuleObject, ID: rule(912), Next: w200(t)}, errGroup.Error()},
	} {
		w := three(t)
		if p, err := w.steps(c.step); err == nil || !strings.Contains(err.Error(), c.want) || len(w.fw.Sent()) != 0 {
			t.Errorf("%s: %v\n%s", name, err, p.Text())
		}
	}
}

// w200 is the ID of a rule for several interfaces, which stands in another group.
func w200(t *testing.T) string {
	w := start(t)
	for _, r := range w.fw.Answers["firewall/filter/search_rule"].([]any) {
		if r := r.(map[string]any); r["prio_group"] == "200000" && r["legacy"] != true {
			return r["uuid"].(string)
		}
	}
	t.Fatal("there is none")
	return ""
}

// The first rule for a group of interfaces: the relay can't know beforehand where it goes. Then it takes it out again before
// anything is loaded.
func TestAnUnknownGroup(t *testing.T) {
	w := three(t)
	w.fw.Groups = map[string]string{"lan": "300001"}
	s := w.does(made("New one", ""))
	if s.Where != change.NotDone || strings.Contains(w.order(), "New_one") || slices.Contains(w.fw.Sent(), "firewall/filter/apply") {
		t.Errorf("%s %s\n%s\n%q", s.Where, s.Why, w.order(), w.fw.Sent())
	}
}

// OPNsense doesn't take a value, or the answer gets lost. Afterwards the firewall is as before, and loaded.
func TestRulesThatFail(t *testing.T) {
	for name, step := range map[string]change.Step{"add": made("New one", rule(912)), "delete": {Action: change.Delete, Object: change.RuleObject, ID: rule(912)}, "edit": {Action: change.Edit, Object: change.RuleObject, ID: rule(912), Values: []change.Value{one("source", "192.0.2.9"), one("name", "Other")}},
		"move": {Action: change.Move, Object: change.RuleObject, ID: rule(950), Next: rule(911)}} {
		w := three(t)
		was := w.order()
		if name == "add" || name == "edit" {
			w.fw.Invalid = "source_net"
			if s := w.does(step); s.Where != change.NotDone || !strings.HasSuffix(s.Why, "It does not take this: source.") || w.order() != was || slices.Contains(w.fw.Sent(), "firewall/filter/apply") {
				t.Errorf("%s refused: %s %s %q", name, s.Where, s.Why, w.fw.Sent())
			}
			w.fw.Invalid = ""
		}
		w = three(t)
		lost := false
		w.fw.After = func(string) bool { was := lost; lost = true; return was }
		s := w.does(step)
		if s.Where == change.Done || w.order() != was || !strings.HasSuffix(strings.Join(w.fw.Sent(), " "), "apply") {
			t.Errorf("%s lost: %s %s\n%s\n%q", name, s.Where, s.Why, w.order(), w.fw.Sent())
		}
	}
}

// Somebody deletes the rule after the relay read it. OPNsense would make a new one out of an edit.
func TestAnEditNeverMakesARule(t *testing.T) {
	w := three(t)
	if _, went, err := w.dev.Do(t.Context(), change.Step{Action: change.Edit, Object: change.RuleObject, ID: rule(99), Values: []change.Value{one("source", "any")}}); !errors.Is(err, change.ErrRefused) || len(went)+len(w.fw.Sent()) != 0 {
		t.Errorf("%v %v", err, went)
	}
	for _, body := range []string{`{}`, `{"rule":{}}`, `{"rule":{"action":"pass"}}`, `{"rule":{"uuid":"x"}}`, `[]`} {
		if _, err := w.dev.send(t.Context(), http.MethodPost, setPath+rule(99), "", body); !errors.Is(err, errOther) {
			t.Errorf("%s: %v", body, err)
		}
	}
}

// Only what really does something is said to change traffic.
func TestAnOffRuleChangesNoTraffic(t *testing.T) {
	w := three(t)
	w.does(change.Step{Action: change.Edit, Object: change.RuleObject, ID: rule(950), Values: []change.Value{one("status", "disable")}})
	for name, c := range map[string]struct {
		step    change.Step
		traffic bool
	}{
		"a new one":         {made("New one", ""), true},
		"a new one, off":    {made("New one", "", one("status", "disable")), false},
		"edit an off one":   {change.Step{Action: change.Edit, Object: change.RuleObject, ID: rule(950), Values: []change.Value{one("source", "192.0.2.9")}}, false},
		"move an off one":   {change.Step{Action: change.Move, Object: change.RuleObject, ID: rule(950), Next: rule(911)}, false},
		"delete an off one": {change.Step{Action: change.Delete, Object: change.RuleObject, ID: rule(950)}, false},
		"switch it on":      {change.Step{Action: change.Edit, Object: change.RuleObject, ID: rule(950), Values: []change.Value{one("status", "enable")}}, true},
		"delete one":        {change.Step{Action: change.Delete, Object: change.RuleObject, ID: rule(911)}, true},
	} {
		p, err := w.steps(c.step)
		if text := p.Text(); err != nil || strings.Contains(text, "THIS CHANGES TRAFFIC") != c.traffic || strings.Contains(text, "stays off") == c.traffic {
			t.Errorf("%s: %v\n%s", name, err, text)
		}
	}
}

// OPNsense sends the beginning of an alias with each rule that uses it. That can be the sign-in of a web page, so nothing keeps
// it, also not to bring a deleted rule back.
func TestNothingKeepsAnAlias(t *testing.T) {
	w := three(t)
	secret := "https://list:not-asked-for-2@lists.example.com/bad.txt"
	w.fw.Summaries = map[string]string{"Bad_hosts": secret}
	w.fw.Edit(rule(912), map[string]any{"source_net": "Bad_hosts", "alias_meta_source_net": []any{map[string]any{"value": "Bad_hosts", "summary": secret}}})
	was := w.order()
	s := w.does(change.Step{Action: change.Delete, Object: change.RuleObject, ID: rule(912)})
	if s.Where != change.Done {
		t.Fatal(s.Where, s.Why)
	}
	p, err := w.relay.TakeBack(t.Context(), s.ID, ann)
	if err != nil {
		t.Fatal(err)
	}
	if s = w.approves(p); s.Where != change.Done || w.order() != was || w.fw.Rule(rule(912))["source_net"] != "Bad_hosts" {
		t.Errorf("%s %s %s", s.Where, s.Why, w.order())
	}
	files := 0
	err = filepath.WalkDir(filepath.Dir(w.relay.Dir), func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(path)
		if files++; strings.Contains(string(b), "not-asked-for") {
			t.Errorf("%s holds the sign-in", filepath.Base(path))
		}
		return err
	})
	if err != nil || files < 3 || strings.Contains(w.record(), "not-asked-for") {
		t.Errorf("%v, %d files", err, files)
	}
}

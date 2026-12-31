// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense

import (
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/besfort-ai/besfort/internal/change"
	mock "github.com/besfort-ai/besfort/mock/opnsense"
)

const (
	sourceAt = "firewall/source_nat/search_rule"
	exportAt = "firewall/source_nat/download_rules"
	natRight = `"Firewall: NAT: Source NAT"`
	natRule  = "Source NAT rule 00000000-0000-4000-a000-000000000001"
)

// freePorts has an alias for ports that only another alias uses, and one that nothing uses.
func freePorts(t *testing.T) *world {
	w := withAliases(t).knowsWays()
	w.fw.Edit(rule(912), map[string]any{"destination_port": "8081"})
	w.fw.Apply()
	return w
}

// An alias that a Source NAT rule names stays, in whichever field and in whichever mode. The answer names the rule.
func TestAliasInSourceNATStays(t *testing.T) {
	for _, mode := range []string{"", "hybrid", "advanced", "disabled"} {
		for field, name := range map[string]string{"source_net": "Nobody", "source_port": "App_ports", "destination_net": "Nobody", "destination_port": "App_ports", "target": "Nobody", "target_port": "App_ports", "a_new_field": "Nobody"} {
			if field == "a_new_field" && mode != "hybrid" && mode != "advanced" {
				continue // the simulated export doesn't have it
			}
			w := freePorts(t)
			w.fw.SourceMode, w.fw.SourceRules = mode, []map[string]any{mock.SourceRule(1, map[string]any{field: name}), mock.SourceRule(2, nil)}
			_, err := w.steps(alias(change.Delete, name))
			if err == nil || !strings.Contains(err.Error(), "still in use: "+natRule) || strings.Contains(err.Error(), "000000000002") || len(w.fw.Sent()) != 0 {
				t.Errorf("%s in the mode %q: %v %q", field, mode, err, w.fw.Sent())
			}
			if hidden := mode == "" || mode == "disabled"; err != nil && strings.Contains(err.Error(), "doesn't show") != hidden {
				t.Errorf("%s in the mode %q: %v", field, mode, err)
			}
		}
	}
}

// The alias is in another one, and a Source NAT rule names that one. Without the other one, it can go.
func TestAliasInSourceNATThroughAnother(t *testing.T) {
	w := freePorts(t)
	w.fw.SourceMode, w.fw.SourceRules = "hybrid", []map[string]any{mock.SourceRule(1, map[string]any{"source_net": "Inside_all"})}
	used, err := w.dev.translations(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	all, err := w.dev.aliasList(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string][]string{"Printers": {natRule}, "Inside_all": {natRule}, "Nobody": nil} {
		if by := (lists{aliases: all}).translatedBy(used, name); !slices.Equal(by, want) {
			t.Errorf("%s: %q", name, by)
		}
	}
	if _, err := w.steps(alias(change.Delete, "Printers")); err == nil || !strings.Contains(err.Error(), "still in use") || len(w.fw.Sent()) != 0 {
		t.Error(err)
	}
}

// When the relay can't read all Source NAT rules, the alias stays, and the answer names the right.
func TestSourceNATThatNobodyCanRead(t *testing.T) {
	const columns = "@uuid;source_net;source_port;destination_net;destination_port;target;target_port\n"
	one := mock.SourceRule(1, nil)
	without := mock.SourceRule(1, nil)
	delete(without, "target_port")
	for name, do := range map[string]func(*world){
		"without the right":                func(w *world) { w.fw.Refused[sourceAt] = http.StatusForbidden },
		"without the right for the export": func(w *world) { w.fw.Refused[exportAt] = http.StatusForbidden },
		"cut":                              func(w *world) { w.fw.Answers[sourceAt] = map[string]any{"total": 2, "rows": []any{one}} },
		"no list":                          func(w *world) { w.fw.Answers[sourceAt] = map[string]any{"status": "ok"} },
		"a rule without a field":           func(w *world) { w.fw.Answers[sourceAt] = []any{without} },
		"a rule without its ID":            func(w *world) { w.fw.Answers[sourceAt] = []any{mock.SourceRule(1, map[string]any{"uuid": "x"})} },
		"an export of something else":      func(w *world) { w.fw.Answers[exportAt] = `{"status":"ok"}` },
		"an export without a field":        func(w *world) { w.fw.Answers[exportAt] = "@uuid;source_net\n" + rule(1) + ";any\n" },
		"an export that is cut":            func(w *world) { w.fw.Answers[exportAt] = columns + rule(1) + ";any;;an" },
		"an export with an open text":      func(w *world) { w.fw.Answers[exportAt] = columns + rule(1) + `;any;;any;;"` },
	} {
		w := freePorts(t)
		do(w)
		_, err := w.steps(alias(change.Delete, "Nobody"))
		if err == nil || !strings.Contains(err.Error(), natRight) || !strings.Contains(err.Error(), "docs/opnsense-setup.md") || len(w.fw.Sent()) != 0 {
			t.Errorf("%s: %v %q", name, err, w.fw.Sent())
		}
		// Everything else goes on without this right.
		if s := w.does(alias(change.Edit, "Nobody", change.Value{Field: "content", After: []string{"192.0.2.78"}})); s.Where != change.Done {
			t.Errorf("%s: %s %s", name, s.Where, s.Why)
		}
	}
}

// An alias that nothing uses goes, in every mode, and the text says what the relay looked at.
func TestAliasThatNobodyUsesGoes(t *testing.T) {
	for _, mode := range []string{"", "hybrid", "advanced", "disabled"} {
		w := freePorts(t)
		w.fw.SourceMode, w.fw.SourceRules = mode, []map[string]any{mock.SourceRule(1, map[string]any{"source_net": "Branch", "target_port": "Web_ports", "description": "Nobody; \"App_ports\"\nand more"})}
		p, err := w.steps(alias(change.Delete, "Nobody"))
		if err != nil || !strings.Contains(p.Text(), "No rule, no other alias and no Source NAT rule uses it, so no traffic changes") || !strings.Contains(p.Text(), "address translation") {
			t.Fatalf("%q: %v\n%s", mode, err, p.Text())
		}
		if s := w.approves(p); s.Where != change.Done || w.fw.Alias("Nobody") != nil {
			t.Errorf("%q: %s %s", mode, s.Where, s.Why)
		}
	}
}

// Somebody uses the alias after the preview, or right before the relay would send. Nothing is sent, and the reason names the rule.
func TestAliasUsedSinceThePreview(t *testing.T) {
	for _, reads := range []int{1, 2} {
		w := freePorts(t)
		w.fw.SourceMode = "hybrid"
		p, err := w.steps(alias(change.Delete, "Nobody"))
		if err != nil {
			t.Fatal(err)
		}
		w.fw.Before = func(r *http.Request) bool {
			if strings.HasSuffix(r.URL.Path, sourceAt) {
				if reads--; reads == 0 {
					w.fw.SourceRules = []map[string]any{mock.SourceRule(1, map[string]any{"target_port": "Nobody"})}
				}
			}
			return true
		}
		if s := w.approves(p); s.Where != change.NotDone || !strings.Contains(s.Reason(), natRule) || strings.Contains(s.Reason(), "refused") || len(w.fw.Sent()) != 0 {
			t.Errorf("%s %s %q", s.Where, s.Reason(), w.fw.Sent())
		}
	}
}

var ruleWithPorts = []change.Step{alias(change.Add, "New_ports", one("type", ports), one("content", "8443")),
	{Action: change.Add, Object: change.RuleObject, Name: "For the new ones", Next: rule(912), Values: []change.Value{one("action", "pass"), one("interface", "lan"), one("protocol", "TCP"), one("source", "192.0.2.0/24"), one("destination", "198.51.100.7"), one("port", "New_ports")}}}

// Somebody uses the new alias before a person takes the change back. The alias stays, and the rest goes.
func TestNewAliasUsedBeforeItIsTakenBack(t *testing.T) {
	w := freePorts(t)
	s := w.does(ruleWithPorts...)
	if s.Where != change.Done {
		t.Fatal(s.Where, s.Why)
	}
	w.fw.SourceRules = []map[string]any{mock.SourceRule(1, map[string]any{"target_port": "New_ports"})}
	p, err := w.relay.TakeBack(t.Context(), s.ID, ann)
	if err != nil || !strings.Contains(p.Text(), natRule) {
		t.Fatal(err, p.Text())
	}
	if s = w.approves(p); s.Where != change.Done || w.fw.Alias("New_ports") == nil || strings.Contains(w.order(), "For_the_new") {
		t.Errorf("%s %s %s", s.Where, s.Why, w.order())
	}
}

// The relay takes a change back by itself. A new alias that something uses by now stays, or one of which nobody can tell. The rule
// goes all the same, and the firewall loads that. The relay asks to delete the alias only when it found nothing that uses it.
func TestNewAliasStaysWhenTheRelayTakesBack(t *testing.T) {
	for name, c := range map[string]struct {
		do    func(*world)
		want  string
		asked bool
	}{
		"a Source NAT rule": {func(w *world) {
			w.fw.SourceRules = []map[string]any{mock.SourceRule(1, map[string]any{"target_port": "New_ports"})}
		}, natRule, false},
		"another rule":            {func(w *world) { w.fw.Edit(rule(911), map[string]any{"destination_port": "New_ports"}) }, "still in use: rule " + rule(911), false},
		"another alias":           {func(w *world) { w.fw.EditAlias("App_ports", map[string]any{"content": "New_ports"}) }, "still in use: another alias", false},
		"what only OPNsense sees": {func(w *world) { w.fw.Translates = []string{"New_ports"} }, "OPNsense refused to delete the alias New_ports, because something still uses it", true},
		"without the right":       {func(w *world) { w.fw.Refused[sourceAt] = http.StatusForbidden }, natRight, false},
	} {
		w := freePorts(t)
		loads := 0
		var lost atomic.Bool
		w.fw.After = func(path string) bool { // the answer to the first loading gets lost
			if strings.HasSuffix(path, "/reconfigure") {
				if loads++; loads == 1 {
					lost.Store(true)
					return false
				}
			}
			return true
		}
		w.fw.Before = func(*http.Request) bool {
			if lost.CompareAndSwap(true, false) {
				c.do(w)
			}
			return true
		}
		s := w.does(ruleWithPorts...)
		if s.Where != change.Different || !strings.Contains(s.Reason(), c.want) || w.fw.Alias("New_ports") == nil || strings.Contains(w.order(), "For_the_new") || loads != 2 {
			t.Errorf("%s: %s %s\n%q", name, s.Where, s.Reason(), w.fw.Sent())
		}
		if asked := slices.ContainsFunc(w.fw.Sent(), func(path string) bool { return strings.Contains(path, "alias/del_item") }); asked != c.asked {
			t.Errorf("%s: %q", name, w.fw.Sent())
		}
	}
}

// The relay takes a change back by itself, and right before it would delete the new alias, the rules can't be read. The alias stays.
func TestNewAliasStaysWithoutTheRules(t *testing.T) {
	const rulesAt = "firewall/filter/search_rule"
	w := freePorts(t)
	var lost, gone, refused atomic.Bool
	w.fw.After = func(path string) bool {
		gone.CompareAndSwap(false, strings.Contains(path, "/del_rule/"))
		return !strings.HasSuffix(path, "/reconfigure") || !lost.CompareAndSwap(false, true) // the answer to the first loading gets lost
	}
	w.fw.Before = func(r *http.Request) bool {
		delete(w.fw.Refused, rulesAt)
		if gone.Load() && strings.HasSuffix(r.URL.Path, rulesAt) && refused.CompareAndSwap(false, true) {
			w.fw.Refused[rulesAt] = http.StatusForbidden
		}
		return true
	}
	s := w.does(ruleWithPorts...)
	sent := w.fw.Sent()
	if s.Where != change.Different || !strings.Contains(s.Reason(), `"Firewall: Rules"`) || w.fw.Alias("New_ports") == nil || strings.Contains(w.order(), "For_the_new") ||
		!strings.HasSuffix(sent[len(sent)-1], "/reconfigure") || slices.ContainsFunc(sent, func(path string) bool { return strings.Contains(path, "alias/del_item") }) {
		t.Errorf("%s %s\n%q", s.Where, s.Reason(), sent)
	}
}

// A rule can put addresses with too many connections into an alias. It has the ID of the alias there. The alias stays.
func TestAliasForTooManyConnectionsStays(t *testing.T) {
	for name, fields := range map[string]func(id string) map[string]any{
		"with the ID":   func(id string) map[string]any { return map[string]any{"overload": id, "%overload": "Nobody"} },
		"only the ID":   func(id string) map[string]any { return map[string]any{"overload": id} },
		"with the name": func(string) map[string]any { return map[string]any{"overload": "Nobody"} },
	} {
		w := freePorts(t)
		id := w.fw.Alias("Nobody")["uuid"].(string)
		p, err := w.steps(alias(change.Delete, "Nobody"))
		if err != nil {
			t.Fatal(err)
		}
		w.fw.Edit(rule(911), fields(id))
		if s := w.approves(p); s.Where != change.NotDone || len(w.fw.Sent()) != 0 {
			t.Errorf("%s: %s %s %q", name, s.Where, s.Reason(), w.fw.Sent())
		}
		if _, err := w.steps(alias(change.Delete, "Nobody")); err == nil || !strings.Contains(err.Error(), "still in use: rule "+rule(911)) || len(w.fw.Sent()) != 0 {
			t.Errorf("%s: %v %q", name, err, w.fw.Sent())
		}
		// Another alias goes all the same.
		w.fw.EditAlias("Inside_all", map[string]any{"content": "Printers"})
		if s := w.does(alias(change.Delete, "Branch")); s.Where != change.Done {
			t.Errorf("%s: %s %s", name, s.Where, s.Reason())
		}
	}
}

// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense

import (
	"context"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/internal/change"
)

// Between the preview and the approval, somebody changes what the change relies on. Then nothing is sent, and the reason names it.
func TestReliesOnTheSame(t *testing.T) {
	edit := func(name string, more map[string]any) func(*world) {
		return func(w *world) {
			all := w.fw.Answers["firewall/alias/search_item"].([]any)
			for i, a := range all {
				if one := a.(map[string]any); one["name"] == name {
					one = maps.Clone(one)
					maps.Copy(one, more)
					all[i] = one
				}
			}
		}
	}
	rule911 := func(field, value string) []change.Step {
		return []change.Step{{Action: change.Edit, Object: change.RuleObject, ID: rule(911), Values: []change.Value{{Field: field, After: []string{value}}}}}
	}
	for name, c := range map[string]struct {
		steps []change.Step
		do    func(*world)
		why   string // nothing when it is done
	}{
		"an alias in the alias of the rule": {rule911("port", "8443"), edit("Printers", map[string]any{"content": "192.0.2.51\n0.0.0.0/1"}), `The alias "Inside_all" changed since the preview.`},
		"the alias itself":                  {rule911("port", "8443"), edit("Inside_all", map[string]any{"content": "Printers"}), `The alias "Inside_all" changed since the preview.`},
		"the ports":                         {rule911("port", "App_ports"), edit("App_ports", map[string]any{"content": "8082"}), `The alias "App_ports" changed since the preview.`},
		"the new source":                    {rule911("source", "Branch"), edit("Branch", map[string]any{"content": "0.0.0.0/1"}), `The alias "Branch" changed since the preview.`},
		"an alias in the source of a new rule": {[]change.Step{{Action: change.Add, Object: change.RuleObject, Name: "New", Next: rule(912), Values: []change.Value{
			one("action", "pass"), one("interface", "lan"), one("protocol", "TCP"), one("source", "Inside_all"), one("destination", "198.51.100.7"), one("port", "443")}}},
			edit("Branch", map[string]any{"content": "0.0.0.0/1"}), `The alias "Inside_all" changed since the preview.`},
		"another alias":            {rule911("port", "8443"), edit("Nobody", map[string]any{"content": "192.0.2.78"}), ""},
		"what the firewall counts": {rule911("port", "8443"), edit("Inside_all", map[string]any{"current_items": "99", "last_updated": "now"}), ""},
		"only the logging":         {rule911(change.Logging, "all"), edit("Printers", map[string]any{"content": "192.0.2.51"}), ""},
		"the interface":            {rule911("port", "8443"), func(w *world) { w.dev.interfaces = interfaces("another") }, `The interface "`},
		"the rule that uses the alias": {[]change.Step{alias(change.Edit, "Printers", change.Value{Field: "content", After: []string{"192.0.2.51"}})},
			func(w *world) { w.fw.Edit(rule(911), map[string]any{"destination_port": "9999"}) }, `The rule "` + rule(911) + `" changed since the preview.`},
		"the same in a field since 27.1": {[]change.Step{alias(change.Edit, "Printers", change.Value{Field: "content", After: []string{"192.0.2.51"}})},
			func(w *world) { w.fw.Edit(rule(911), map[string]any{"scrub_max_mss": "1200"}) }, `The rule "` + rule(911) + `" changed since the preview.`},
	} {
		t.Run(name, func(t *testing.T) {
			w := withAliases(t).knowsWays()
			w.dev.interfaces = interfaces("as before")
			p, err := w.relay.Prepare(t.Context(), change.Wish{Device: "edge", Steps: c.steps, For: ann})
			if err != nil {
				t.Fatal(err)
			}
			c.do(w)
			w.at = w.at.Add(23 * time.Hour)
			sent := len(w.fw.Sent())
			s, err := w.relay.Approve(t.Context(), p.ID, p.Hash(), "local:root")
			if err != nil {
				t.Fatal(err)
			}
			if c.why == "" && s.Where != change.Done || c.why != "" && (s.Where != change.NotDone || !strings.HasPrefix(s.Why, c.why) || len(w.fw.Sent()) != sent) {
				t.Errorf("%s %q, %d sent", s.Where, s.Why, len(w.fw.Sent())-sent)
			}
		})
	}
}

func interfaces(hash string) func(context.Context, string) (map[string]string, error) {
	return func(context.Context, string) (map[string]string, error) {
		return map[string]string{"lan": hash, "wan": hash, "opt1": hash}, nil
	}
}

// Whatever else a rule names is compared, or the person reads that the relay can't look into it.
func TestNamesAllThatARuleUses(t *testing.T) {
	w := withAliases(t).knowsWays()
	w.dev.interfaces = interfaces("as before")
	w.fw.Edit(rule(911), map[string]any{"enabled": "0", "gateway": "WAN2", "replyto": "WAN3", "sched": "nights", "shaper1": "77", "%shaper1": "slow", "overload": "Nobody", "received-on": "opt1"})
	got, err := w.dev.Uses(t.Context(), []change.Step{{Action: change.Edit, Object: change.RuleObject, ID: rule(911), Values: []change.Value{{Field: change.Status, After: []string{"enable"}}}}})
	if err != nil {
		t.Fatal(err)
	}
	inside := map[string]bool{}
	for _, u := range got {
		inside[u.String()] = u.Inside != ""
	}
	for name, known := range map[string]bool{`gateway "WAN2"`: false, `gateway "WAN3"`: false, `schedule "nights"`: false, `traffic shaper "slow"`: false, `alias "Nobody"`: true, `interface "opt1"`: true, `alias "Inside_all"`: true} {
		if is, there := inside[name]; !there || is != known {
			t.Errorf("%s: there %v, compared %v, all: %v", name, there, is, inside)
		}
	}
}

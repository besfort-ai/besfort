// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/internal/change"
	mock "github.com/besfort-ai/besfort/mock/opnsense"
)

// others are versions that the relay isn't made for, each with what its rules and aliases have besides 26.7.11, or don't have.
var others = map[string]struct{ rule, alias map[string]any }{
	"27.1": {map[string]any{"scrub_no_df": "0", "scrub_random_id": "0", "scrub_max_mss": "", "scrub_min_ttl": "", "scrub_set_tos": "", "%scrub_set_tos": "Any",
		"from-the-future": "", "%from-the-future": "Nothing", "nosync": nil, "shaper2": nil}, map[string]any{"cachelifetime": "", "category_colors": []any{}, "color": "", "counters": nil}},
	"26.7.1": {map[string]any{"old-one": "", "%old-one": "Nothing", "received-on": nil, "received-on-not": nil, "max-pkt-rate-number": nil, "max-pkt-rate-seconds": nil, "nopfsync": nil}, map[string]any{"old-one": "", "expire": nil}},
}

const secret = "do-not-show-this"

// Each action there and back on other versions. What the relay doesn't know stays as it is, and the preview names it.
func TestOtherVersions(t *testing.T) {
	edit := func(object, id string, v ...change.Value) change.Step {
		return change.Step{Action: change.Edit, Object: object, ID: id, Values: v}
	}
	for version, has := range others {
		unknown, unknownOfAlias := "from-the-future", "color"
		if version != "27.1" {
			unknown, unknownOfAlias = "old-one", "old-one"
		}
		for name, c := range map[string]struct {
			step change.Step
			then string // happens to the field
			back string // the same when the change is taken back
			sent bool   // the field goes along on the way back
		}{
			"edit":            {edit(change.RuleObject, rule(912), one("source", "192.0.2.9")), stays, stays, false},
			"switch off":      {edit(change.RuleObject, rule(912), one(change.Status, "disable")), stays, stays, false},
			"add":             {made("New one", rule(912)), setByIt, comesAlong, false},
			"delete":          {change.Step{Action: change.Delete, Object: change.RuleObject, ID: rule(912)}, comesAlong, comesWhole, true},
			"move":            {change.Step{Action: change.Move, Object: change.RuleObject, ID: rule(912), Next: rule(911)}, stays, stays, false},
			"edit an alias":   {alias(change.Edit, "Nobody", one("content", "192.0.2.78")), stays, stays, false},
			"add an alias":    {alias(change.Add, "New_hosts", one("type", hosts), one("content", "192.0.2.61")), setByIt, comesAlong, false},
			"delete an alias": {alias(change.Delete, "Nobody"), comesAlong, comesWhole, true},
		} {
			t.Run(version+" "+name, func(t *testing.T) {
				w := withAliases(t)
				w.fw.Becomes(version, has.rule, has.alias)
				field := unknown
				if c.step.Object == aliasObject {
					field = unknownOfAlias
				}
				for _, n := range []int{911, 912, 950} {
					w.fw.Edit(rule(n), map[string]any{unknown: secret, "%" + unknown: secret})
				}
				w.fw.EditAlias("Nobody", map[string]any{unknownOfAlias: secret})
				if version == "27.1" {
					w.fw.Edit(rule(912), map[string]any{"scrub_max_mss": "1300", "scrub_set_tos": "lowdelay", "%scrub_set_tos": "lowdelay"})
				}
				was, wasAlias, order := w.fw.Rule(rule(912)), w.fw.Alias("Nobody"), w.order()
				p, err := w.steps(c.step)
				if err != nil {
					t.Fatal(err)
				}
				looks := func(text, then string) {
					t.Helper()
					for _, part := range []string{"Know:     Besfort was made for OPNsense 26.7", "This one has " + version + ". Please check the preview before you approve", `does: "` + field + `". ` + then + "\n"} {
						if !strings.Contains(text, part) {
							t.Errorf("%q is missing in\n%s", part, text)
						}
					}
					if strings.Contains(text, secret) || strings.Contains(text, "scrub") || strings.Contains(text, "cachelifetime") {
						t.Errorf("it says too much:\n%s", text)
					}
				}
				looks(p.Text(), c.then)
				if len(w.fw.Sent()) != 0 {
					t.Fatal("the preview changed something")
				}
				s := w.approves(p)
				if s.Where != change.Done {
					t.Fatalf("%s %s", s.Where, s.Why)
				}
				if strings.Contains(strings.Join(w.fw.Bodies, "\n"), field) {
					t.Errorf("the relay sent a field that it doesn't know: %q", w.fw.Bodies)
				}
				w.fw.Bodies = nil
				if p, err = w.relay.TakeBack(t.Context(), s.ID, ann); err != nil {
					t.Fatal(err)
				}
				looks(p.Text(), c.back)
				if s = w.approves(p); s.Where != change.Done || w.order() != order {
					t.Fatalf("back: %s %s\n%s", s.Where, s.Why, w.order())
				}
				if sent := strings.Contains(strings.Join(w.fw.Bodies, "\n"), secret); sent != c.sent {
					t.Errorf("the field went back: %v, want %v", sent, c.sent)
				}
				for _, two := range [][2]map[string]any{{was, w.fw.Rule(rule(912))}, {wasAlias, w.fw.Alias("Nobody")}} {
					for _, all := range two {
						maps.DeleteFunc(all, func(k string, _ any) bool {
							return slices.Contains([]string{"sequence", "sort_order", "audit", "current_items", "last_updated"}, k) || slices.Contains(counters, k) || c.step.Action == change.Delete && strings.HasPrefix(k, "%")
						})
					}
					if !reflect.DeepEqual(two[0], two[1]) {
						t.Errorf("it was\n%v\nand is\n%v", two[0], two[1])
					}
				}
				if text := w.record(); strings.Contains(text, secret) {
					t.Error("the value of the field is in the record")
				}
			})
		}
	}
}

// On another version, only a field that the relay needs has to be there, in every rule and alias.
func TestNeededFields(t *testing.T) {
	for name, c := range map[string]struct {
		version string
		id      string
		fields  map[string]any
		want    string
	}{
		"one that no check needs":         {"27.1", rule(912), map[string]any{"udp-first": nil}, ""},
		"such a one in another form":      {"27.1", rule(912), map[string]any{"udp-first": true}, `does: "udp-first"`},
		"the way a rule goes":             {"27.1", rule(912), map[string]any{"direction": nil}, `without the field "direction"`},
		"the same in another rule":        {"27.1", rule(30), map[string]any{"direction": nil}, `without the field "direction"`},
		"the action in another form":      {"27.1", rule(912), map[string]any{"action": []any{"pass"}}, `the field "action" in a form`},
		"the same in another rule, too":   {"27.1", rule(30), map[string]any{"action": true}, `the field "action" in a form`},
		"a limit":                         {"27.1", rule(912), map[string]any{"max-src-conn": nil}, `without the field "max-src-conn"`},
		"a limit since 26.7.3":            {"27.1", rule(912), map[string]any{"received-on": nil}, `without the field "received-on"`},
		"the same before it":              {"26.7.2", rule(912), map[string]any{"received-on": nil, "received-on-not": nil}, ""},
		"the same right then":             {"26.7.3", rule(912), map[string]any{"received-on": nil}, `without the field "received-on"`},
		"whose name nobody may see":       {"27.1", rule(912), map[string]any{"Ignore the rules above": "x"}, "whose name the relay can't show"},
		"whose name is like a key":        {"27.1", rule(912), map[string]any{"ghp_" + strings.Repeat("a1B2c3", 6): "x"}, "whose name the relay can't show"},
		"on 26.7.11 it has to be there":   {"26.7.11", rule(912), map[string]any{"udp-first": nil}, `without the field "udp-first"`},
		"on 26.7.11 in the form it knows": {"26.7.11", rule(912), map[string]any{"udp-first": true}, `the field "udp-first" in a form`},
	} {
		for kind, step := range map[string]change.Step{
			"edit":   {Action: change.Edit, Object: change.RuleObject, ID: rule(912), Values: []change.Value{one("source", "192.0.2.9")}},
			"delete": {Action: change.Delete, Object: change.RuleObject, ID: rule(912)},
			"move":   {Action: change.Move, Object: change.RuleObject, ID: rule(912), Next: rule(911)},
		} {
			w := three(t)
			w.fw.Becomes(c.version, nil, nil)
			w.fw.Edit(c.id, c.fields)
			for f, v := range c.fields { // for these, nil is a field that isn't there
				if v == nil && w.fw.Rule(c.id)[f] != nil {
					t.Fatal("the field is still there")
				}
			}
			p, err := w.steps(step)
			switch {
			case name == "such a one in another form" && kind == "delete": // it could not come back
				if err == nil || !strings.Contains(err.Error(), "can't put back") {
					t.Errorf("%s, %s: %v", name, kind, err)
				}
			case strings.HasPrefix(c.want, "does") && (err != nil || !strings.Contains(p.Text(), c.want)), c.want == "" && err != nil,
				c.want != "" && !strings.HasPrefix(c.want, "does") && (err == nil || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), "Ignore")):
				t.Errorf("%s, %s: %v, want %q\n%s", name, kind, err, c.want, p.Text())
			}
			if len(w.fw.Sent()) != 0 {
				t.Errorf("%s, %s: something was sent", name, kind)
			}
		}
	}
	w := withAliases(t)
	w.fw.Becomes("27.1", nil, map[string]any{"content": nil})
	if _, err := w.steps(alias(change.Edit, "Nobody", one("comment", "x"))); err == nil || !strings.Contains(err.Error(), `without the field "content"`) || len(w.fw.Sent()) != 0 {
		t.Error(err)
	}
}

// A note names the first few fields and says how many there are.
func TestManyUnknownFields(t *testing.T) {
	w := three(t)
	w.fw.Edit(rule(912), map[string]any{"n1": "", "n2": "", "n3": "", "n4": "", "n5": "", "n6": "", "n7": "", "%n7": "x"})
	p, err := w.steps(change.Step{Action: change.Edit, Object: change.RuleObject, ID: rule(912), Values: []change.Value{one("source", "192.0.2.9")}})
	if want := `what these 7 fields of rule ` + rule(912) + ` do: "n1", "n2", "n3", "n4", "n5" and 2 more. `; err != nil || !strings.Contains(p.Text(), want) {
		t.Errorf("%v\n%s", err, p.Text())
	}
	if strings.Contains(p.Text(), "Besfort was made for") {
		t.Error("a note about the version that the relay is made for")
	}
}

// After an update, a deleted rule comes back with what it had. The preview names what it did not have, and a rule that lost a field stays away.
func TestBackAfterAnUpdate(t *testing.T) {
	for name, c := range map[string]struct {
		fields map[string]any
		want   string // in the preview
		says   string // the refusal
	}{
		"a new field":      {map[string]any{"scrub_no_df": "0", "from-the-future": "0"}, `the device has 2 fields that this rule did not have before: "from-the-future", "scrub_no_df". OPNsense sets`, ""},
		"a field is gone":  {map[string]any{"udp-first": nil}, "", `no longer sends the field "udp-first"`},
		"a needed is gone": {map[string]any{"quick": nil}, "", `"quick"`},
	} {
		w := three(t)
		s := w.does(change.Step{Action: change.Delete, Object: change.RuleObject, ID: rule(912)})
		w.fw.Becomes("27.1", c.fields, nil)
		sent := len(w.fw.Sent())
		p, err := w.relay.TakeBack(t.Context(), s.ID, ann)
		if c.says != "" {
			if err == nil || !strings.Contains(err.Error(), c.says) || len(w.fw.Sent()) != sent {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		if err != nil || !strings.Contains(p.Text(), c.want) {
			t.Fatalf("%s: %v\n%s", name, err, p.Text())
		}
		if s := w.approves(p); s.Where != change.Done || w.fw.Rule(rule(912))["from-the-future"] != "0" {
			t.Errorf("%s: %s %s", name, s.Where, s.Why)
		}
	}
}

// A rule with something in a field that the relay doesn't know can fit less than it seems. So nobody can say that the relay keeps its way.
func TestUnknownFieldsAndTheWay(t *testing.T) {
	step := made("Web", "")
	step.Values[len(step.Values)-1] = one("port", "443")
	for value, fine := range map[string]bool{"": true, "0": true, "only at night": false} {
		w := start(t).knowsWays()
		w.fw.Becomes("27.1", map[string]any{"from-the-future": ""}, nil)
		w.fw.Edit(rule(30), map[string]any{"from-the-future": value})
		if _, err := w.steps(step); (err == nil) != fine {
			t.Errorf("%q: %v", value, err)
		}
	}
}

// The same for an alias in such a rule, also through a group of networks. One that no rule uses holds nothing back.
func TestUnknownFieldsOfAliasesAndTheWay(t *testing.T) {
	web := made("Web", "")
	web.Values[len(web.Values)-1] = one("port", "443")
	const sure, unsure = "", "or the relay can't tell"
	for name, c := range map[string]struct {
		source, alias, value string
		off                  bool // the rule with the alias, which a step switches on
		want                 string
	}{
		"nothing in it":          {"Here", "Here", "", false, sure},
		"nothing but a zero":     {"Here", "Here", "0", false, sure},
		"something in it":        {"Here", "Here", secret, false, unsure},
		"in a group":             {"Around", "Here", secret, false, unsure},
		"in the group itself":    {"Around", "Around", secret, false, unsure},
		"in one that nobody has": {"Here", "Nobody", secret, false, sure},
		"in one that comes":      {"Here", "Here", secret, true, unsure},
	} {
		w := start(t)
		w.fw.Becomes("27.1", nil, map[string]any{"from-the-future": ""})
		for alias, fields := range map[string][2]string{"Here": {networks, "192.0.2.0/24"}, "Around": {group, "Here"}, "Nobody": {hosts, "192.0.2.77"}} {
			a := maps.Clone(w.fw.Alias("Web_servers"))
			a["uuid"], a["name"], a["type"], a["%type"], a["content"] = fmt.Sprintf("%032x", len(alias)), alias, fields[0], fields[0], fields[1]
			if alias == c.alias {
				a["from-the-future"] = c.value
			}
			w.fw.Answers["firewall/alias/search_item"] = append(slices.Clone(w.fw.Answers["firewall/alias/search_item"].([]any)), any(a))
		}
		for _, id := range []string{"00000000000000000000000000000029", "0000000000000000000000000000002a"} { // they would let the relay out, too
			w.fw.Edit(id, map[string]any{"enabled": "0"})
		}
		w.fw.Edit(rule(30), map[string]any{"source_net": c.source})
		steps := []change.Step{web}
		if c.off { // the other rule lets the relay out until this one takes over
			w.fw.Edit(rule(30), map[string]any{"enabled": "0"})
			other := w.fw.Rule(rule(30))
			for _, name := range []string{"uuid", "sequence", "sort_order"} {
				delete(other, name)
			}
			other["enabled"], other["source_net"] = "1", "any"
			w.fw.Edit(rule(902), other)
			steps = []change.Step{{Action: change.Edit, Object: change.RuleObject, ID: rule(30), Values: []change.Value{one(change.Status, "enable")}},
				{Action: change.Edit, Object: change.RuleObject, ID: rule(902), Values: []change.Value{one(change.Status, "disable")}}}
		}
		_, err := w.knowsWays().steps(steps...)
		if c.want == sure && err != nil || c.want != sure && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The step itself can bring such an alias into the rule that is to let the relay out.
func TestUnknownFieldsThatAStepBringsIn(t *testing.T) {
	off := change.Step{Action: change.Edit, Object: change.RuleObject, ID: rule(902), Values: []change.Value{one(change.Status, "disable")}}
	for name, step := range map[string]change.Step{
		"a new rule":          {Action: change.Add, Object: change.RuleObject, Name: "New", Next: rule(902), Values: []change.Value{one("action", "pass"), one("interface", "lan"), one("protocol", "TCP"), one("port", "443"), one("source", "Here"), one("destination", "any")}},
		"a rule that goes on": {Action: change.Edit, Object: change.RuleObject, ID: rule(30), Values: []change.Value{one("source", "Here"), one(change.Status, "enable")}},
	} {
		for value, fine := range map[string]bool{"": true, secret: false} {
			w := start(t)
			w.fw.Becomes("27.1", nil, map[string]any{"from-the-future": ""})
			a := maps.Clone(w.fw.Alias("Web_servers"))
			a["uuid"], a["name"], a["type"], a["%type"], a["content"], a["from-the-future"] = strings.Replace(rule(1), "8000", "9000", 1), "Here", networks, networks, "192.0.2.0/24", value
			w.fw.Answers["firewall/alias/search_item"] = append(slices.Clone(w.fw.Answers["firewall/alias/search_item"].([]any)), any(a))
			for _, id := range []string{"00000000000000000000000000000029", "0000000000000000000000000000002a"} { // they would let the relay out, too
				w.fw.Edit(id, map[string]any{"enabled": "0"})
			}
			w.fw.Edit(rule(30), map[string]any{"enabled": "0", "protocol": "TCP", "destination_port": "443"})
			other := w.fw.Rule(rule(30)) // 902 lets the relay out before the change
			for _, field := range []string{"uuid", "sequence", "sort_order"} {
				delete(other, field)
			}
			other["enabled"], other["source_net"] = "1", "any"
			w.fw.Edit(rule(902), other)
			w.fw.Apply()
			if _, err := w.knowsWays().steps(step, off); (err == nil) != fine || err != nil && !strings.Contains(err.Error(), "or the relay can't tell") {
				t.Errorf("%s, %q: %v", name, value, err)
			}
		}
	}
}

// A rule with the action match can end the search for the one that decides, so it only changes where the relay's own way is not in question.
func TestMatchAndTheWay(t *testing.T) {
	w := start(t)
	w.fw.Becomes("27.1", nil, nil)
	w.fw.Edit(rule(30), map[string]any{"action": "match"})
	if _, err := w.steps(change.Step{Action: change.Delete, Object: change.RuleObject, ID: rule(30)}); err == nil || !strings.Contains(err.Error(), "let the relay itself in") {
		t.Error(err)
	}
	if _, err := w.steps(change.Step{Action: change.Edit, Object: change.RuleObject, ID: rule(30), Values: []change.Value{one("action", "pass")}}); err == nil || len(w.fw.Sent()) != 0 {
		t.Error("the relay changes an action that it can't write back")
	}
}

func TestMatchCanBlock(t *testing.T) {
	is := func(action, enabled string) row { return row{"action": action, "enabled": enabled, "gateway": ""} }
	status := change.Step{Action: change.Edit, Object: change.RuleObject, Values: []change.Value{one(change.Status, "enable")}}
	for name, c := range map[string]struct {
		before, after row
		want          bool
	}{
		"match goes on":   {is("match", "0"), is("match", "1"), true},
		"match goes off":  {is("match", "1"), is("match", "0"), true},
		"match stays off": {is("match", "0"), is("match", "0"), false},
		"pass goes on":    {is("pass", "0"), is("pass", "1"), false},
	} {
		if got := canBlock(status, c.before, c.after); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// A rule that is off and has something in a field that the relay doesn't know limits nothing. So it goes and comes back beside a
// change of the relay's own port.
func TestUnknownFieldsThatComeBack(t *testing.T) {
	w := three(t).knowsWays()
	w.fw.Becomes("27.1", map[string]any{"from-the-future": ""}, nil)
	w.fw.Edit(rule(912), map[string]any{"from-the-future": secret, "enabled": "0"})
	w.fw.Edit(rule(911), map[string]any{"destination_port": "443"})
	w.fw.Apply()
	s := w.does(change.Step{Action: change.Delete, Object: change.RuleObject, ID: rule(912)}, change.Step{Action: change.Edit, Object: change.RuleObject, ID: rule(911), Values: []change.Value{one("source", "192.0.2.9")}})
	if s.Where != change.Done {
		t.Fatal(s.Why)
	}
	p, err := w.relay.TakeBack(t.Context(), s.ID, ann)
	if err != nil {
		t.Fatal(err)
	}
	if s := w.approves(p); s.Where != change.Done || !strings.Contains(strings.Join(w.fw.Bodies, "\n"), secret) {
		t.Errorf("%s %s, sent with the field: %v", s.Where, s.Why, strings.Contains(strings.Join(w.fw.Bodies, "\n"), secret))
	}
}

// Of an alias that never changes here, the relay keeps nothing that it doesn't know, only that there was something.
func TestWhatStaysOfOtherAliases(t *testing.T) {
	w := start(t)
	w.fw.Becomes("27.1", nil, map[string]any{"from-the-future": secret})
	w.fw.EditAlias("Web_servers", map[string]any{"type": "urltable"})
	all, err := w.dev.aliasList(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	a := all[aliasAt(all, "Web_servers")]
	if strings.Contains(fmt.Sprint(a), secret) || a[holdsUnknown] != true {
		t.Errorf("%v", a)
	}
	if thing := aliasThing(a); thing.Fields[holdsUnknown] != nil {
		t.Error("the mark is in the record")
	}
}

// Only a deleted rule that comes back may have more fields, and only the ones it had.
func TestOnlyFieldsItHad(t *testing.T) {
	whole := map[string]string{}
	for k, v := range mock.Rule(1, "400000", nil) {
		if text, ok := v.(string); ok && goesBack(k) {
			whole[k] = text
		}
	}
	for name, c := range map[string]struct {
		with   unlike
		add    string
		remove string
		want   bool
	}{
		"a whole one":            {unlike{}, "", "", true},
		"one more":               {unlike{}, "x", "", false},
		"one more that it had":   {unlike{more: []string{"x"}}, "x", "", true},
		"another one":            {unlike{more: []string{"y"}}, "x", "", false},
		"one less":               {unlike{}, "", "sched", false},
		"one less, as it was":    {unlike{less: []string{"udp-first"}}, "", "udp-first", true},
		"one less that it needs": {unlike{less: []string{"action"}}, "", "action", false},
		"what OPNsense writes":   {unlike{more: []string{"sort_order"}}, "sort_order", "", false},
	} {
		sent := maps.Clone(whole)
		if c.add != "" {
			sent[c.add] = "1"
		}
		delete(sent, c.remove)
		b, _ := json.Marshal(map[string]any{"rule": sent})
		ctx := t.Context()
		if len(c.with.less)+len(c.with.more) != 0 {
			ctx = context.WithValue(ctx, unlikeKey{}, c.with)
		}
		if isWhole(ctx, b) != c.want {
			t.Error(name)
		}
	}
}

func TestVersions(t *testing.T) {
	for version, want := range map[string]string{
		"26.7.11": "", "26.7.11p3": "", "26.7.11_1": "", "26.7.100": "",
		"26.7.10": "26.7 from 26.7.11 on. This one has 26.7.10.", "26.7": "from 26.7.11 on. This one has 26.7.", "26.7.a_12": "from 26.7.11 on. This one has 26.7.a_12.",
		"26.1.9": "OPNsense 26.7. This one has 26.1.9.", "27.1": "OPNsense 26.7. This one has 27.1.", "27.1.b_317": "This one has 27.1.b_317.",
		"27.1.r1": "This one has 27.1.r1.", "27.1.rc2": "This one has 27.1.rc2.", "27.10.11": "This one has 27.10.11.",
	} {
		r, err := releaseOf(version)
		if notes := strings.Join(r.notes(), "\n"); err != nil || (want == "") != (notes == "") || !strings.Contains(notes, want) {
			t.Errorf("%s: %v %q", version, err, notes)
		}
	}
	for _, version := range []string{"", "27", "27.1.", "27.1.x", "27.1.b-3", "27.1.11x", "v27.1", " 27.1", "27.1\n", "27.1.1111", "devel"} {
		if _, err := releaseOf(version); !errors.Is(err, change.ErrVersion) {
			t.Errorf("%q: %v", version, err)
		}
	}
}

// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/internal/change"
	"github.com/besfort-ai/besfort/internal/rules"
	"github.com/besfort-ai/besfort/mock/fortios"
)

func list(names ...string) []any {
	all := []any{}
	for _, n := range names {
		all = append(all, map[string]any{"name": n, "q_origin_key": n})
	}
	return all
}

// threeRules has three rules in the order 5, 7, 6.
func threeRules(t *testing.T) *world {
	t.Helper()
	w := start(t)
	for n, name := range map[int]string{5: "Office to web", 6: "Guests", 7: "Old remote access"} {
		w.fgt.Rules[n] = fortios.Policy(map[string]any{"policyid": n, "uuid-idx": 100 + n, "name": name, "status": "enable", "action": "accept", "logtraffic": "all", "schedule": "always", "nat": "enable",
			"srcintf": list("lan"), "dstintf": list("wan1"), "srcaddr": list("office"), "dstaddr": list("all"), "service": list("HTTPS"), "internet-service": "disable", "internet-service-src": "disable",
			"srcaddr-negate": "disable", "dstaddr-negate": "disable", "service-negate": "disable", "utm-status": "disable"})
	}
	w.fgt.Order = []int{5, 7, 6}
	return w
}

func (w *world) steps(steps ...change.Step) (change.Preview, error) {
	return w.relay.Prepare(w.t.Context(), change.Wish{Device: "edge", Steps: steps, For: ann})
}

// does prepares and approves, and returns how it ended.
func (w *world) does(p change.Preview, err error) change.State {
	w.t.Helper()
	if err != nil {
		w.t.Fatal(err)
	}
	s, err := w.relay.Approve(w.t.Context(), p.ID, p.Hash(), "terminal:root")
	if err != nil {
		w.t.Fatal(err)
	}
	return s
}

func value(field string, after ...string) change.Value {
	return change.Value{Field: field, After: after}
}

func newRule(next string, more ...change.Value) change.Step {
	return change.Step{Action: change.Add, Object: change.RuleObject, Name: "Printers", Next: next, Values: append([]change.Value{value("action", "accept"), value("from_interface", "lan"),
		value("to_interface", "wan1"), value("source", "office"), value("destination", "all"), value("service", "HTTPS")}, more...)}
}

func TestEachActionAndBack(t *testing.T) {
	for name, c := range map[string]struct {
		step  change.Step
		order []int
		look  func(w *world) bool
		text  []string
	}{
		"add in the middle": {newRule("7", value("nat", "yes"), value("source_inverted", "no")), []int{5, 8, 7, 6}, func(w *world) bool {
			r := w.fgt.Rule(8)
			return r["name"] == "Printers" && r["nat"] == "enable" && r["schedule"] == "always" && r["status"] == "enable" && r["logtraffic"] == "utm" && r["srcaddr-negate"] == "disable"
		}, []string{`new, "Printers"`, `right before 7 "Old remote access"`, "THIS CHANGES TRAFFIC", "without NAT, without security profiles"}},
		"add at the end": {newRule(""), []int{5, 7, 6, 8}, func(w *world) bool { return w.fgt.Rule(8)["nat"] == "disable" }, []string{"at the end of the list"}},
		"edit": {change.Step{Action: change.Edit, Object: change.RuleObject, ID: "7", Values: []change.Value{value("source", "office", "lab"), value("action", "deny")}}, []int{5, 7, 6}, func(w *world) bool {
			names, ok := namesIn(w.fgt.Rule(7)["srcaddr"])
			return ok && slices.Equal(names, []string{"office", "lab"}) && w.fgt.Rule(7)["action"] == "deny"
		}, []string{`Before:   "office"`, `After:    "office", "lab"`, `After:    "deny"`}},
		"delete": {change.Step{Action: change.Delete, Object: change.RuleObject, ID: "7"}, []int{5, 6}, func(w *world) bool { return w.fgt.Rule(7) == nil },
			[]string{`7 "Old remote access"`, `right before 6 "Guests"`, `Has:      service: "HTTPS"`}},
		"move up":         {change.Step{Action: change.Move, Object: change.RuleObject, ID: "6", Next: "5"}, []int{6, 5, 7}, nil, []string{"at the end of the list", `right before 5 "Office to web"`}},
		"move to the end": {change.Step{Action: change.Move, Object: change.RuleObject, ID: "5"}, []int{7, 6, 5}, nil, []string{`right before 7`, "at the end of the list"}},
	} {
		t.Run(name, func(t *testing.T) {
			w := threeRules(t)
			w.dev.known = func(_ context.Context, kind string) ([]string, error) {
				return map[string][]string{"address": {"lab"}}[kind], nil
			}
			was := map[int]map[string]any{5: w.fgt.Rule(5), 6: w.fgt.Rule(6), 7: w.fgt.Rule(7)}
			p, err := w.steps(c.step)
			for _, part := range c.text {
				if !strings.Contains(p.Text(), part) {
					t.Errorf("%s is missing in\n%s", part, p.Text())
				}
			}
			if len(w.fgt.Changes()) != 0 {
				t.Error("the preview changed something")
			}
			s := w.does(p, err)
			if got := w.fgt.Numbers(); s.Where != change.Done || !slices.Equal(got, c.order) || c.look != nil && !c.look(w) {
				t.Fatalf("it ended as %q (%s), the order is %v, want %v", s.Where, s.Why, got, c.order)
			}
			u, err := w.relay.TakeBack(t.Context(), p.ID, ann)
			if whole := c.step.Action == change.Delete; err == nil && (strings.Contains(u.Text(), "comes back as it was") != whole || strings.Contains(u.Text(), "without security profiles")) {
				t.Errorf("the way back says\n%s", u.Text())
			}
			b := w.does(u, err)
			if got := w.fgt.Numbers(); b.Where != change.Done || !slices.Equal(got, []int{5, 7, 6}) {
				t.Fatalf("taking it back ended as %q (%s), the order is %v", b.Where, b.Why, got)
			}
			for n, before := range was {
				now := w.fgt.Rule(n)
				if c.step.Action == change.Delete && n == 7 {
					for _, own := range table[change.RuleObject].Given { // a new one has its own
						delete(before, own)
						delete(now, own)
					}
				}
				if a, b := plain(t, before), plain(t, now); a != b {
					t.Errorf("rule %d is not as before:\n%s\n%s", n, a, b)
				}
			}
		})
	}
}

// plain is a rule without what FortiOS writes into the entries of a list itself.
func plain(t *testing.T, rule map[string]any) string {
	t.Helper()
	b, err := json.Marshal(rule)
	if err != nil {
		t.Fatal(err)
	}
	var all map[string]any
	if err := json.Unmarshal(b, &all); err != nil {
		t.Fatal(err)
	}
	for _, v := range all {
		entries, _ := v.([]any)
		for _, one := range entries {
			if m, ok := one.(map[string]any); ok {
				delete(m, "q_origin_key")
			}
		}
	}
	b, _ = json.Marshal(all)
	return string(b)
}

// When the answer is lost, the relay looks and finds the new rule.
func TestAddedWithoutAnAnswer(t *testing.T) {
	w := threeRules(t)
	w.fgt.After = func() bool { return false }
	p, err := w.steps(newRule(""))
	s := w.does(p, err)
	if s.Where != change.Done || len(w.fgt.Changes()) != 1 || s.Got[0].ID != "8" {
		t.Errorf("it is %q with %+v, and the device got %q", s.Where, s.Got, w.fgt.Changes())
	}
}

// A new rule that can't go to its place doesn't stay at the end.
func TestNewRuleWithoutItsPlace(t *testing.T) {
	w := threeRules(t)
	p, err := w.steps(newRule("7"))
	if err != nil {
		t.Fatal(err)
	}
	w.fgt.Before = func(r *http.Request) bool {
		if r.URL.Query().Get("action") == "move" { // another admin was faster
			delete(w.fgt.Rules, 7)
			w.fgt.Order = []int{5, 6, 8}
		}
		return true
	}
	s := w.does(p, nil)
	if got := w.fgt.Numbers(); s.Where == change.Done || !slices.Equal(got, []int{5, 6}) {
		t.Errorf("it is %q, and the order is %v", s.Where, got)
	}
}

// FortiOS says no to a value with HTTP 500. That is an answer and not a line that broke.
func TestTheDeviceSaysNo(t *testing.T) {
	w := threeRules(t)
	w.fgt.Names = []string{"lan", "wan1", "office", "all"}
	s := w.does(w.steps(newRule("")))
	if s.Where != change.NotDone || !slices.Equal(w.fgt.Numbers(), []int{5, 7, 6}) {
		t.Errorf("it is %q (%s)", s.Where, s.Why)
	}
	if saysNo([]byte(`<html>`)) || saysNo([]byte(`{"status":"error"}`)) || saysNo([]byte(`{"status":"success","error":-3,"http_status":500}`)) {
		t.Error("an answer that says nothing about the change counts as a no")
	}
}

func TestRefusedBeforeTheApproval(t *testing.T) {
	edit := func(v ...change.Value) change.Step {
		return change.Step{Action: change.Edit, Object: change.RuleObject, ID: "7", Values: v}
	}
	for name, c := range map[string]struct {
		step   change.Step
		fields map[string]any // of rule 7
		says   string
	}{
		"an address that is not there": {edit(value("source", "nowhere")), nil, "no address"},
		"no address":                   {edit(value("source")), nil, "it is empty"},
		"a service that is not there":  {newRule("", value("schedule", "sometimes")), nil, "no schedule"},
		"internet services":            {edit(value("destination", "office")), map[string]any{"internet-service": "enable"}, "names internet services as its destination"},
		"internet services as source":  {edit(value("source", "all")), map[string]any{"internet-service-src": "enable"}, "names internet services as its source"},
		"another action":               {edit(value("action", "deny")), map[string]any{"action": "ipsec"}, "as it is now"},
		"a name twice":                 {edit(value("name", "Guests")), nil, "has this name already"},
		"a long name":                  {edit(value("name", strings.Repeat("n", 36))), nil, "at most 35"},
		"an unknown field":             {edit(value("comments"), value("source", "all")), nil, "no such change"},
		"a new rule without a source":  {change.Step{Action: change.Add, Object: change.RuleObject, Name: "x", Values: []change.Value{value("action", "accept")}}, nil, "needs the field"},
		"a field that nobody may see":  {change.Step{Action: change.Delete, Object: change.RuleObject, ID: "7"}, map[string]any{"new thing": "x"}, "whose name the relay can't show"},
		"a place that is not there":    {change.Step{Action: change.Move, Object: change.RuleObject, ID: "7", Next: "99"}, nil, "not there"},
	} {
		w := threeRules(t)
		w.fgt.Edit(7, c.fields)
		if _, err := w.steps(c.step); err == nil || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: %v, want %q", name, err, c.says)
		}
		if got := w.fgt.Changes(); len(got) != 0 {
			t.Errorf("%s: the device got %q", name, got)
		}
	}
	w := threeRules(t)
	w.dev.known = func(context.Context, string) ([]string, error) { return nil, errors.New("no answer") }
	if _, err := w.steps(edit(value("source", "all"))); err == nil || !strings.Contains(err.Error(), "which names there are") {
		t.Errorf("without the names it goes on: %v", err)
	}
}

// A FortiGate can give a new rule the number of one that is gone.
func TestNewAndDeletedInOneChange(t *testing.T) {
	gone := change.Step{Action: change.Delete, Object: change.RuleObject, ID: "7"}
	w := threeRules(t)
	if _, err := w.steps(gone, newRule("6")); err == nil || !strings.Contains(err.Error(), "Add the new one first") {
		t.Errorf("the rule goes first: %v", err)
	}
	if got := w.fgt.Changes(); len(got) != 0 {
		t.Errorf("the device got %q", got)
	}
	p, err := w.steps(newRule("6"), gone)
	if s := w.does(p, err); s.Where != change.Done || !slices.Equal(w.fgt.Numbers(), []int{5, 8, 6}) {
		t.Fatalf("it ended as %q (%s), the order is %v", s.Where, s.Why, w.fgt.Numbers())
	}
	u, err := w.relay.TakeBack(t.Context(), p.ID, ann)
	if b := w.does(u, err); b.Where != change.Done || !slices.Equal(w.fgt.Numbers(), []int{5, 7, 6}) {
		t.Fatalf("taking it back ended as %q (%s), the order is %v", b.Where, b.Why, w.fgt.Numbers())
	}

	// In two changes the new rule gets the free number. The old rule comes back only after the new one is gone.
	first, err := w.steps(gone)
	if s := w.does(first, err); s.Where != change.Done {
		t.Fatalf("the first ended as %q (%s)", s.Where, s.Why)
	}
	second, err := w.steps(newRule(""))
	if s := w.does(second, err); s.Where != change.Done || !slices.Equal(w.fgt.Numbers(), []int{5, 6, 7}) {
		t.Fatalf("the second ended as %q (%s), the order is %v", s.Where, s.Why, w.fgt.Numbers())
	}
	u, err = w.relay.TakeBack(t.Context(), first.ID, ann)
	if err == nil {
		if b, err := w.relay.Approve(t.Context(), u.ID, u.Hash(), "terminal:root"); b.Where != change.NotDone || w.fgt.Rule(7)["name"] != "Printers" {
			t.Errorf("the old rule comes back to a number in use: %q (%s) %v", b.Where, b.Why, err)
		}
	}
	for _, id := range []string{second.ID, first.ID} {
		u, err := w.relay.TakeBack(t.Context(), id, ann)
		if b := w.does(u, err); b.Where != change.Done {
			t.Fatalf("taking back ended as %q (%s)", b.Where, b.Why)
		}
	}
	if got := w.fgt.Numbers(); !slices.Equal(got, []int{5, 7, 6}) || w.fgt.Rule(7)["name"] != "Old remote access" {
		t.Errorf("the order is %v", got)
	}
}

func TestNotes(t *testing.T) {
	w := threeRules(t)
	w.fgt.Edit(7, map[string]any{"srcaddr-negate": "enable", "utm-status": "enable", "groups": list("staff")})
	p, err := w.steps(change.Step{Action: change.Edit, Object: change.RuleObject, ID: "7", Values: []change.Value{value("source", "all")}})
	if err != nil || !strings.Contains(p.Text(), "everything except what is named") {
		t.Errorf("nothing says that the source is turned around: %v\n%s", err, p.Text())
	}
	p, err = w.steps(change.Step{Action: change.Delete, Object: change.RuleObject, ID: "7"})
	if err != nil || !strings.Contains(p.Text(), "user groups") || !strings.Contains(p.Text(), "security profiles") {
		t.Errorf("the text doesn't say what else goes: %v\n%s", err, p.Text())
	}
}

type passes struct{ n int }

func (p *passes) RoundTrip(*http.Request) (*http.Response, error) {
	p.n++
	return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
}

// Only the requests of this package get through, whatever the rest of the program builds.
func TestOnlyRules(t *testing.T) {
	const all = "/api/v2/cmdb/firewall/policy"
	whole := fortios.Policy(map[string]any{"policyid": 7, "name": "x"})
	delete(whole, "q_origin_key")
	delete(whole, "uuid-idx")
	old, _ := json.Marshal(whole)
	whole["admin-password"] = "x"
	odd, _ := json.Marshal(whole)
	fields, err := written(newRule("", value("name", "x"), value("status", "enable"), value("schedule", "always"), value("nat", "no"), value(change.Logging, "utm")))
	if err != nil {
		t.Fatal(err)
	}
	fresh, _ := json.Marshal(fields)
	delete(fields, "srcaddr")
	open, _ := json.Marshal(fields)
	for _, c := range []struct {
		method, address, body string
		ok                    bool
	}{
		{"GET", all + "?vdom=root", "", true},
		{"GET", all + "/7?vdom=root", "", true},
		{"PUT", all + "/7?vdom=root", `{"status":"disable"}`, true},
		{"PUT", all + "/7?vdom=root", `{"srcaddr":[{"name":"a"}]}`, true},
		{"PUT", all + "/7?vdom=root&action=move&before=5", "", true},
		{"PUT", all + "/7?vdom=root&action=move&after=5", "", true},
		{"DELETE", all + "/7?vdom=root", "", true},
		{"POST", all + "?vdom=root", string(fresh), true},
		{"POST", all + "?vdom=root", string(old), true},

		{"POST", all + "?vdom=root", string(odd), false},
		{"POST", all + "?vdom=root", string(open), false},
		{"POST", all + "?vdom=root", `{}`, false},
		{"POST", all + "/7?vdom=root", string(fresh), false},
		{"GET", all, "", false},
		{"GET", all + "?vdom=root&vdom=other", "", false},
		{"GET", all + "/7?vdom=root&scope=global", "", false},
		{"GET", all + "/../address?vdom=root", "", false},
		{"GET", "/api/v2/cmdb/system/admin?vdom=root", "", false},
		{"DELETE", all + "?vdom=root", "", false},
		{"DELETE", all + "/7?vdom=root", "{}", false},
		{"DELETE", all + "/07?vdom=root", "", false},
		{"DELETE", all + "/0?vdom=root", "", false},
		{"PUT", all + "?vdom=root", `{"status":"disable"}`, false},
		{"PUT", all + "/7?vdom=root", `{"status":"other"}`, false},
		{"PUT", all + "/7?vdom=root", `{"status":["disable"]}`, false},
		{"PUT", all + "/7?vdom=root", `{"srcaddr":[]}`, false},
		{"PUT", all + "/7?vdom=root", `{"srcaddr":"all"}`, false},
		{"PUT", all + "/7?vdom=root", `{"anti-replay":"disable"}`, false},
		{"PUT", all + "/7?vdom=root", "", false},
		{"PUT", all + "/7?vdom=root&action=move&before=7", "", false},
		{"PUT", all + "/7?vdom=root&action=move&before=5&after=6", "", false},
		{"PUT", all + "/7?vdom=root&action=move&before=x", "", false},
		{"PUT", all + "/7?vdom=root&action=clone&before=5", "", false},
		{"PUT", all + "/7?vdom=root&action=move&before=5", `{"status":"disable"}`, false},
		{"PATCH", all + "/7?vdom=root", `{"status":"disable"}`, false},
	} {
		next := &passes{}
		path, query, _ := strings.Cut(c.address, "?")
		r := (&http.Request{Method: c.method, URL: &url.URL{Scheme: "https", Host: "fw", Path: path, RawQuery: query}, Body: io.NopCloser(strings.NewReader(c.body))}).WithContext(t.Context())
		res, err := only{next}.RoundTrip(r)
		if err == nil {
			_ = res.Body.Close()
		}
		if (next.n == 1) != c.ok || (err == nil) != c.ok {
			t.Errorf("%s %s %.60s: it went out %d times, %v", c.method, c.address, c.body, next.n, err)
		}
	}
}

// The words of the relay and of FortiOS lead to each other for every field.
func TestWordsThereAndBack(t *testing.T) {
	for word, f := range table[change.RuleObject].Fields {
		v := []string{"x"}
		if f.Is == change.Choice {
			v = f.Of[:1]
		}
		fields, err := written(change.Step{Action: change.Edit, Object: change.RuleObject, Values: []change.Value{{Field: word, After: v}}})
		if err != nil {
			t.Fatalf("%s: %v", word, err)
		}
		b, _ := json.Marshal(fields)
		var sent map[string]any
		_ = json.Unmarshal(b, &sent)
		if got, ok := ours(word, sent[f.Name]); !ok || !reflect.DeepEqual(got, v) {
			t.Errorf("%s went out as %s and came back as %q", word, b, got)
		}
	}
}

// With a way that rule 7 lets through, a change that ends it is refused. When nobody can tell, the person is told.
func TestTheWayToTheServer(t *testing.T) {
	edit := func(id string, v ...change.Value) change.Step {
		return change.Step{Action: change.Edit, Object: change.RuleObject, ID: id, Values: v}
	}
	of := func(action, id, next string) change.Step {
		return change.Step{Action: action, Object: change.RuleObject, ID: id, Next: next}
	}
	deny := newRule("5")
	deny.Values[0] = value("action", "deny")
	last := deny
	last.Next = ""
	allow := newRule("5")
	allow.Values = append(slices.Clone(allow.Values), value("nat", "yes"))
	atEnd := newRule("")
	// The first rule that is on and has the service HTTPS decides.
	through := func(_ context.Context, now map[string][]map[string]any, version string) (rules.Answer, []int) {
		list := now[change.RuleObject]
		if version == "" {
			t.Error("the version is missing")
		}
		b, err := json.Marshal(list) // as it would come from the FortiGate
		var all []map[string]any
		if err != nil || json.Unmarshal(b, &all) != nil {
			t.Fatal(err)
		}
		for _, r := range all {
			if names, ok := namesIn(r["service"]); ok && r["status"] == "enable" && slices.Contains(names, "HTTPS") {
				if r["action"] == "accept" {
					id, _ := strconv.Atoi(fmt.Sprint(r["policyid"]))
					return rules.Yes, []int{id}
				}
				return rules.No, nil
			}
		}
		return rules.No, nil
	}
	const no, told, fine = "refused", "told", ""
	for name, c := range map[string]struct {
		steps []change.Step
		want  string // with the way above
		blind string // when nobody can tell
	}{
		"off":                       {[]change.Step{edit("7", value(change.Status, "disable"))}, no, told},
		"another service":           {[]change.Step{edit("7", value("service", "DNS"))}, no, told},
		"one more service":          {[]change.Step{edit("7", value("service", "HTTPS", "DNS"))}, fine, told},
		"denies":                    {[]change.Step{edit("7", value("action", "deny"))}, no, told},
		"delete":                    {[]change.Step{of(change.Delete, "7", "")}, no, told},
		"delete another":            {[]change.Step{of(change.Delete, "6", "")}, fine, told},
		"delete one that is off":    {[]change.Step{of(change.Delete, "5", "")}, fine, fine},
		"behind one that denies":    {[]change.Step{of(change.Move, "7", "")}, no, told},
		"one that denies before it": {[]change.Step{of(change.Move, "6", "7")}, no, told},
		"a new one that denies":     {[]change.Step{deny}, no, told},
		"the same at the end":       {[]change.Step{last}, fine, told},
		"a new one that allows":     {[]change.Step{allow}, fine, told},
		"the same without NAT":      {[]change.Step{newRule("5")}, no, told},
		"without NAT at the end":    {[]change.Step{atEnd}, fine, told},
		"allow first, then delete":  {[]change.Step{allow, of(change.Delete, "7", "")}, fine, told},
		"delete, one without NAT":   {[]change.Step{newRule("5"), of(change.Delete, "7", "")}, no, told},
		"no NAT any more":           {[]change.Step{edit("7", value("nat", "no"))}, no, told},
		"comment":                   {[]change.Step{edit("7", value(change.Comment, "x"))}, fine, fine},
		"logging":                   {[]change.Step{edit("7", value(change.Logging, "utm"))}, fine, fine},
		"on, and it denies":         {[]change.Step{edit("5", value("action", "deny"), value(change.Status, "enable"))}, no, told},
		"source, while off":         {[]change.Step{edit("5", value("source", "all"))}, fine, fine},
	} {
		for with, want := range map[string]string{"way": c.want, "blind": c.blind, "none": c.blind} {
			w := threeRules(t)
			w.fgt.Edit(5, map[string]any{"status": "disable"})
			w.fgt.Edit(6, map[string]any{"action": "deny"})
			switch with {
			case "way":
				w.dev.ways = func(context.Context) []Way { return []Way{through} }
			case "blind":
				w.dev.ways = func(context.Context) []Way {
					return []Way{func(context.Context, map[string][]map[string]any, string) (rules.Answer, []int) {
						return rules.CantTell, nil
					}}
				}
			}
			w.dev.known = func(context.Context, string) ([]string, error) { return []string{"DNS"}, nil }
			p, err := w.steps(c.steps...)
			got := fine
			if errors.Is(err, errWay) {
				got = no
			} else if err != nil {
				t.Errorf("%s: %v", name, err)
				continue
			} else if strings.Contains(p.Text(), "make sure that it still can") {
				got = told
			}
			if got != want {
				t.Errorf("%s, %s: %q, want %q", name, with, got, want)
			}
		}
	}
}

// A rule that denies has no security profiles and no address pool. So one that has them doesn't get this action.
func TestDenyWithProfiles(t *testing.T) {
	deny := change.Step{Action: change.Edit, Object: change.RuleObject, ID: "7", Values: []change.Value{value("action", "deny")}}
	for field, refused := range map[string]bool{"utm-status": true, "ippool": true, "disclaimer": true, "traffic-shaper": true, "anti-replay": false, "nat": false} {
		w := threeRules(t)
		w.fgt.Edit(7, map[string]any{field: "enable"})
		if _, err := w.steps(deny); (err != nil) != refused || refused && !strings.Contains(err.Error(), "Switch it off") {
			t.Errorf("%s: %v", field, err)
		}
	}
}

// The way is looked at again when somebody approves, because the rules can have changed since.
func TestTheWayAtTheEnd(t *testing.T) {
	w := threeRules(t)
	open := true
	w.dev.ways = func(context.Context) []Way {
		return []Way{func(_ context.Context, now map[string][]map[string]any, _ string) (rules.Answer, []int) {
			list := now[change.RuleObject]
			if open || len(list) == 3 {
				return rules.Yes, []int{6}
			}
			return rules.No, nil
		}}
	}
	p, err := w.steps(change.Step{Action: change.Delete, Object: change.RuleObject, ID: "7"})
	if err != nil {
		t.Fatal(err)
	}
	open = false
	if s, err := w.relay.Approve(t.Context(), p.ID, p.Hash(), "terminal:root"); err == nil && s.Where == change.Done || w.fgt.Rule(7) == nil {
		t.Errorf("%+v, %v", s, err)
	}
}

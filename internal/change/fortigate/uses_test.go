// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"slices"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/internal/change"
	"github.com/besfort-ai/besfort/mock/fortios"
)

// Whatever else a rule names is compared, or the person reads that the relay can't look into it.
func TestNamesAllThatARuleUses(t *testing.T) {
	list := func(name string) []any { return []any{map[string]any{"name": name}} }
	rule := map[string]any{
		"status": "disable", "srcaddr6": list("Six in"), "dstaddr6": list("Six out"), "users": list("carl"), "groups": list("Sales"),
		"internet-service-custom": list("Our service"), "ztna-ems-tag": list("Managed"), "src-vendor-mac": []any{map[string]any{"id": 77}},
		"traffic-shaper": "slow", "utm-status": "enable", "av-profile": "strict", "dnsfilter-profile": "names", "ssl-ssh-profile": "deep-inspection",
	}
	all := []string{`IPv6 address "Six in"`, `IPv6 address "Six out"`, `user "carl"`, `user group "Sales"`, `internet-service-custom "Our service"`, `ztna-ems-tag "Managed"`,
		`src-vendor-mac "77"`, `traffic shaper "slow"`, `antivirus profile "strict"`, `dnsfilter-profile "names"`, `SSL inspection profile "deep-inspection"`}
	w := start(t)
	w.fgt.Edit(5, rule)
	uses := func(field, value string) []string {
		t.Helper()
		got, err := w.dev.Uses(t.Context(), []change.Step{{Action: change.Edit, Object: change.RuleObject, ID: "5", Values: []change.Value{{Field: field, After: []string{value}}}}})
		if err != nil {
			t.Fatal(err)
		}
		var list []string
		for _, u := range got {
			if u.Inside == "" {
				list = append(list, u.String())
			}
		}
		return list
	}
	got := uses(change.Status, "enable")
	for _, one := range all {
		if !slices.Contains(got, one) {
			t.Errorf("%s is missing in %v", one, got)
		}
	}
	if got := uses(change.Comment, "x"); len(got) != 0 {
		t.Errorf("only a comment: %v", got)
	}
	w.fgt.Edit(5, map[string]any{"utm-status": "disable"})
	if got := strings.Join(uses(change.Status, "enable"), " "); strings.Contains(got, "profile") || !strings.Contains(got, `user "carl"`) {
		t.Errorf("without security profiles: %s", got)
	}
	p, err := w.relay.Prepare(t.Context(), change.Wish{Device: "edge", Steps: []change.Step{{Action: change.Edit, Object: change.RuleObject, ID: "5", Values: []change.Value{{Field: change.Status, After: []string{"enable"}}}}}, For: ann})
	if err != nil || !strings.Contains(p.Text(), `the relay can't look into these, so it only knows their names: `) || !strings.Contains(p.Text(), `IPv6 address "Six in"`) {
		t.Errorf("%v %s", err, p.Text())
	}
}

// Each name that a change writes itself is compared too: in a new rule or group, and in one that is there.
func TestNamesAllThatAChangeWrites(t *testing.T) {
	w := start(t)
	w.fgt.SetObject(fortios.AddressGroups, "Sales", map[string]any{"type": "default", "exclude": "disable"})
	w.fgt.SetObject(fortios.ServiceGroups, "Web", map[string]any{})
	tried := 0
	for object, id := range map[string]string{change.RuleObject: "5", addressGroup: "Sales", serviceGroup: "Web"} {
		for field, f := range table[object].Fields {
			if len(f.Of) != 1 {
				continue
			}
			tried++
			for _, s := range []change.Step{{Action: change.Edit, ID: id}, {Action: change.Add, Name: "new"}} {
				s.Object, s.Values = object, []change.Value{{Field: field, After: []string{"made up"}}}
				got, err := w.dev.Uses(t.Context(), []change.Step{s})
				if err != nil || !slices.ContainsFunc(got, func(u change.Use) bool { return u.Name == "made up" && u.Kind == f.Of[0] }) {
					t.Errorf("%s, the %s of a %s: %v %v", s.Action, field, object, got, err)
				}
			}
		}
	}
	if tried < 8 {
		t.Errorf("only %d fields name something", tried)
	}
}

// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"context"
	"maps"
	"reflect"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/internal/change"
)

// A profile goes on and off again, and taking it back brings the rule to exactly what it was.
func TestProfiles(t *testing.T) {
	edit := func(v ...change.Value) change.Step {
		return change.Step{Action: change.Edit, Object: change.RuleObject, ID: "7", Values: v}
	}
	const yes, no = "security_profiles yes", "Change it on the device"
	guarded := map[string]any{"utm-status": "enable", "av-profile": "office-av", "ips-sensor": "default", "ssl-ssh-profile": "certificate-inspection"}
	for name, c := range map[string]struct {
		has  map[string]any
		step change.Step
		says string // in the text for the person
		no   string // in the error
		sent map[string]any
	}{
		"two profiles": {nil, edit(value("security_profiles", "yes"), value("antivirus", "default"), value("ssl_inspection", "certificate-inspection")), "THIS CAN BLOCK TRAFFIC", "",
			map[string]any{"utm-status": "enable", "av-profile": "default", "ssl-ssh-profile": "certificate-inspection", "ips-sensor": ""}},
		"another one":     {guarded, edit(value("antivirus", "default")), "\"office-av\"", "", map[string]any{"utm-status": "enable", "av-profile": "default", "ips-sensor": "default"}},
		"one goes":        {guarded, edit(value("ips", "none")), "THIS PROTECTS LESS", "", map[string]any{"ips-sensor": "", "av-profile": "office-av"}},
		"all go":          {guarded, edit(value("security_profiles", "no"), value("antivirus", "none"), value("ips", "none")), "THIS PROTECTS LESS", "", map[string]any{"utm-status": "disable", "av-profile": "", "ips-sensor": ""}},
		"opens TLS":       {guarded, edit(value("ssl_inspection", "deep-inspection")), "don't trust the certificate", "", map[string]any{"ssl-ssh-profile": "deep-inspection"}},
		"not switched on": {nil, edit(value("antivirus", "default")), "", yes, nil},
		"one is left":     {guarded, edit(value("security_profiles", "no"), value("antivirus", "none")), "", "can't keep one", nil},
		"of another kind": {map[string]any{"utm-status": "enable", "dnsfilter-profile": "x"}, edit(value("security_profiles", "no")), "", no, nil},
		"a group":         {map[string]any{"utm-status": "enable", "profile-type": "group", "profile-group": "x"}, edit(value("antivirus", "default")), "", no, nil},
		"nobody knows it": {guarded, edit(value("antivirus", "office")), "", "no rule on this device has the antivirus profile", nil},
		"denies":          {map[string]any{"action": "deny"}, edit(value("security_profiles", "yes")), "", "a rule that denies has no security profiles", nil},
		"off, one is in": {map[string]any{"utm-status": "disable", "av-profile": "office-av"}, edit(value("security_profiles", "yes")), "THIS CAN BLOCK TRAFFIC", "",
			map[string]any{"utm-status": "enable", "av-profile": "office-av"}},
		"a new one": {nil, newRule("5", value("security_profiles", "yes"), value("ips", "high_security")), "high_security", "",
			map[string]any{"utm-status": "enable", "ips-sensor": "high_security"}},
	} {
		w := threeRules(t)
		w.fgt.Edit(7, c.has)
		w.dev.known = func(_ context.Context, kind string) ([]string, error) {
			if builtIn[kind] != nil {
				t.Errorf("%s: the relay asked for each %s", name, kind)
			}
			return nil, nil
		}
		before := maps.Clone(w.fgt.Rule(7))
		p, err := w.steps(c.step)
		if c.no != "" {
			if err == nil || !strings.Contains(err.Error(), c.no) {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		if err != nil || !strings.Contains(p.Text(), c.says) {
			t.Errorf("%s: %v\n%s", name, err, p.Text())
			continue
		}
		s := w.does(p, nil)
		id := 7
		if c.step.Action == change.Add {
			id = 8
		}
		for field, want := range c.sent {
			if got := w.fgt.Rule(id)[field]; s.Where != change.Done || got != want {
				t.Errorf("%s: %s, %s is %v, want %v", name, s.Where, field, got, want)
			}
		}
		if s = w.does(w.relay.TakeBack(t.Context(), p.ID, ann)); s.Where != change.Done || !reflect.DeepEqual(before, w.fgt.Rule(7)) || len(w.fgt.Order) != 3 {
			t.Errorf("%s, taken back: %s, %v", name, s.Where, w.fgt.Order)
		}
	}
}

// The text says what is worse, also when one profile takes the place of another.
func TestWhatAProfileDoes(t *testing.T) {
	const blocks, less, orLess = "THIS CAN BLOCK TRAFFIC", "THIS PROTECTS LESS", "protect less than the one before"
	for _, c := range []struct {
		field, before, after string
		says                 []string
		not                  string
	}{
		{"antivirus", "none", "default", []string{blocks}, orLess},
		{"web_filter", "default", "monitor-all", []string{blocks, orLess}, less},
		{"ips", "default", "none", []string{less}, blocks},
		{"security_profiles", "no", "yes", []string{blocks}, orLess},
		{"security_profiles", "yes", "no", []string{less}, blocks},
		{"ssl_inspection", "no-inspection", "certificate-inspection", []string{blocks}, "LESS"},
		{"ssl_inspection", "deep-inspection", "certificate-inspection", []string{"THIS CAN PROTECT LESS", "also block"}, blocks},
		{"ssl_inspection", "certificate-inspection", "no-inspection", []string{less}, blocks},
		{"ssl_inspection", "no-inspection", "deep-inspection", []string{blocks, "don't trust the certificate"}, orLess},
		{"ssl_inspection", "deep-inspection", "office-tls", []string{blocks, orLess}, less},
	} {
		got := table[change.RuleObject].Fields[c.field].Effect([]string{c.before}, []string{c.after})
		for _, want := range c.says {
			if !strings.Contains(got, want) {
				t.Errorf("%s from %s to %s says %q, without %q", c.field, c.before, c.after, got, want)
			}
		}
		if strings.Contains(got, c.not) {
			t.Errorf("%s from %s to %s says %q, with %q", c.field, c.before, c.after, got, c.not)
		}
	}
}

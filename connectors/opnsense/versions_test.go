// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense_test

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/connectors/opnsense"
	"github.com/besfort-ai/besfort/internal/checks"
	mock "github.com/besfort-ai/besfort/mock/opnsense"
)

// The version is read as OPNsense writes it, also before its release. One of another form is empty, and
// one that is too old is refused.
func TestVersionTexts(t *testing.T) {
	for text, want := range map[string]string{
		"OPNsense 26.7-amd64": "26.7", "OPNsense 26.7.11p3-amd64": "26.7.11p3", "OPNsense 26.7.11_1-amd64": "26.7.11_1", "OPNsense 26.7.a_12-amd64": "26.7.a_12",
		"OPNsense 27.1.b_317-amd64": "27.1.b_317", "OPNsense 27.1.r1-amd64": "27.1.r1", "OPNsense 27.1.rc2-amd64": "27.1.rc2", "OPNsense 27.1.b-amd64": "27.1.b", "OPNsense 27.1.3-aarch64": "27.1.3",
		"OPNsense 27.1.x_317-amd64": "", "OPNsense 27.1.b_-amd64": "", "OPNsense 27.1.beta-amd64": "", "OPNsense 27.1.rcx-amd64": "", "OPNsense 27.1.-amd64": "", "OPNsense 27-amd64": "", "OPNsense 27.1.r1": "",
		"OPNsense v27.1-amd64": "", " OPNsense 27.1-amd64": "", "OPNsense 27.1.b_317 (x)-amd64": "", "FreeBSD 15.1-amd64": "", "": "",
		"OPNsense 26.1.9-amd64": "too old", "OPNsense 26.1.r1-amd64": "too old", "OPNsense 26.1.x-amd64": "too old",
	} {
		sim, c, _, _ := start(t, 0, nil)
		sim.Answers["diagnostics/system/system_information"].(fields)["versions"] = []any{text}
		got, err := c.Version(t.Context(), "")
		if want == "too old" != errors.Is(err, opnsense.ErrTooOld) || err == nil && got != want {
			t.Errorf("%q: %q, %v, want %q", text, got, err, want)
		}
	}
}

// A rule with the action match opens nothing and blocks nothing, and the review names it.
func TestReviewWithMatch(t *testing.T) {
	look := func(more fields) (*opnsense.Report, string) {
		sim, c, _, _ := start(t, 0, nil)
		one := fields{"description": "Marks", "interface": "wan", "%interface": "WAN", "protocol": "TCP", "destination_port": "3389", "action": "match", "quick": "0"}
		for k, v := range more {
			one[k] = v
		}
		sim.Answers[rulesAt] = []any{mock.Own(1, "000001", true, fields{"action": "block", "quick": false, "source_net": "", "destination_net": "", "description": "rest"}), mock.Rule(2, "400000", one)}
		r, err := c.Review(t.Context(), "")
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(r)
		return r, string(b)
	}
	const note, below, unknown = "neither lets through nor blocks, so no check counts it as either: rule 2 (Marks).", "OPNsense looks at no rule below", "doesn't know what this action does"
	if r, text := look(nil); len(r.Findings) != 0 || !strings.Contains(text, note) || strings.Contains(text, below) || strings.Contains(text, unknown) {
		t.Error(text)
	}
	if r, text := look(fields{"quick": "1"}); len(r.Findings) != 0 || !strings.Contains(text, note) || !strings.Contains(text, below) || strings.Contains(text, unknown) {
		t.Error(text)
	}
	if r, text := look(fields{"action": "perhaps"}); len(r.Findings) != 0 || strings.Contains(text, note) || !strings.Contains(text, unknown) {
		t.Error(text)
	}
	if r, _ := look(fields{"action": "pass"}); !slices.ContainsFunc(r.Findings, func(f checks.Finding) bool { return strings.Contains(f.Title, "Marks") }) {
		t.Error("the same rule with pass is no finding")
	}
}

// The fields of 27.1 that say what a rule changes in the packets have their names, and what is in them.
func TestFieldsOfScrub(t *testing.T) {
	sim, c, _, _ := start(t, 0, nil)
	sim.Answers[rulesAt] = []any{mock.Rule(1, "400000", fields{"scrub_no_df": "1", "scrub_random_id": "0", "scrub_max_mss": "1300", "scrub_min_ttl": "64", "scrub_set_tos": "lowdelay", "from-the-future": "x"})}
	got, err := call(t, c, "read_settings", `{"kind":"firewall/filter/rule"}`)
	for _, part := range []string{"scrub_no_df", "scrub_random_id", "scrub_max_mss", "1300", "scrub_min_ttl", "scrub_set_tos", "lowdelay"} {
		if err != nil || !strings.Contains(got, part) {
			t.Fatalf("%s: %v\n%s", part, err, got)
		}
	}
}

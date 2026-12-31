// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense_test

import (
	"encoding/json"
	"maps"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/connectors/opnsense"
	mock "github.com/besfort-ai/besfort/mock/opnsense"
)

// Somebody can ask for one kind of finding.
func TestReviewOneCheck(t *testing.T) {
	t.Parallel()
	_, conn, _, _ := start(t, 0, nil)
	ask := func(args string) (r opnsense.Report) {
		t.Helper()
		text, err := call(t, conn, "review_firewall", args)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal([]byte(text), &r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	whole, total, gaps := ask(`{}`), 0, 0
	for _, c := range opnsense.Checks.Checks {
		one := ask(`{"check":"` + c.ID + `"}`)
		total, gaps = total+one.Total, gaps+len(one.NotChecked)
		if one.Total != whole.CountsByID[c.ID] || one.Total != len(one.Findings) || !maps.Equal(one.Counts, whole.Counts) || len(one.Checks) != 1 || one.Checks[0].ID != c.ID {
			t.Errorf("%s: %+v", c.ID, one)
		}
		for _, f := range one.Findings {
			if f.ID != c.ID {
				t.Errorf("%s: a finding of %s", c.ID, f.ID)
			}
		}
		for _, g := range one.NotChecked {
			if g.ID != c.ID {
				t.Errorf("%s: a gap of %s", c.ID, g.ID)
			}
		}
	}
	if total != whole.Total || total == 0 || gaps != len(whole.NotChecked) {
		t.Errorf("%d findings and %d gaps one by one, and %d and %d together", total, gaps, whole.Total, len(whole.NotChecked))
	}
	if _, err := call(t, conn, "review_firewall", `{"check":"FGT-001"}`); err == nil || !strings.Contains(err.Error(), "no check with this ID. It has OPN-001, ") || strings.Contains(err.Error(), "FGT") {
		t.Errorf("a check of something else: %v", err)
	}
}

// A rule that OPN-004 names is no finding of the three checks before it, and the answer about one of them says so.
func TestOneCheckNamesTheOneThatComesFirst(t *testing.T) {
	sim, conn, _, _ := start(t, 0, nil)
	same := object{"interface": "lan", "%interface": "LAN", "protocol": "TCP", "source_net": "lan", "destination_net": "any", "destination_port": "443"}
	sim.Answers[rulesAt] = []any{mock.Rule(1, "400000", same), mock.Rule(2, "400000", same), ownRule}
	for _, c := range opnsense.Checks.Checks {
		r, _ := review(t, conn, `{"check":"`+c.ID+`"}`)
		says := strings.HasSuffix(r.Notes[0], "Ask for OPN-004 too.")
		if want := c.ID == "OPN-001" || c.ID == "OPN-002" || c.ID == "OPN-003"; says != want {
			t.Errorf("%s: %s", c.ID, r.Notes[0])
		}
	}
}

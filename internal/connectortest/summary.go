// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package connectortest

import (
	"encoding/json"
	"strings"
	"testing"

	review "github.com/besfort-ai/besfort/internal/checks"
	"github.com/besfort-ai/besfort/internal/guard"
)

// Summary fails when the report of a review, as an AI client gets it, doesn't begin with a short summary, or when
// not_checked names something and the summary doesn't say so first. warns is whether the summary begins with that warning.
func Summary(t testing.TB, report any) (warns bool) {
	t.Helper()
	res, err := guard.CheckContext(t.Context(), report, 0)
	if err != nil {
		t.Fatal(err)
	}
	var r struct {
		Summary    string            `json:"summary"`
		NotChecked []json.RawMessage `json:"not_checked"`
	}
	if err := json.Unmarshal(res.JSON, &r); err != nil {
		t.Fatal(err)
	}
	if r.Summary == "" || len(r.Summary) > review.MaxSummary || !strings.HasPrefix(string(res.JSON), `{"summary":"`) {
		t.Errorf("the report doesn't begin with a short summary: %.500s", res.JSON)
	}
	warns = strings.HasPrefix(r.Summary, "Not everything could be checked")
	if len(r.NotChecked) > 0 && !warns {
		t.Errorf("%d gaps, and the summary doesn't begin with them: %q", len(r.NotChecked), r.Summary)
	}
	return warns
}

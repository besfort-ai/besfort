// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package guard

import (
	"context"
	"testing"
)

func TestAReviewBeginsWithItsResult(t *testing.T) {
	review := map[string]any{"checks": []any{"c"}, "counts": 1, "device": "d", "findings": []any{}, "not_checked": []any{},
		"notes": []any{"n"}, "summary": "s", "version_note": "v"}
	want := `{"summary":"s","version_note":"v","findings":[],"not_checked":[],"counts":1,"device":"d","checks":["c"],"notes":["n"]}`
	res, err := CheckContext(context.Background(), review, 0)
	if err != nil || string(res.JSON) != want {
		t.Errorf("got %s, %v, want %s", res.JSON, err, want)
	}
	review["more"], review["total"], review["offset"] = true, 2, 0
	want = `{"summary":"s","more":true,"total":2,"offset":0,"version_note":"v","findings":[],"not_checked":[],"counts":1,"device":"d","checks":["c"],"notes":["n"]}`
	if res, err = CheckContext(context.Background(), review, 0); err != nil || string(res.JSON) != want {
		t.Errorf("got %s, %v, want %s", res.JSON, err, want)
	}
}

// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package checks_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/internal/checks"
	"github.com/besfort-ai/besfort/internal/guard"
)

// The longest name is shown as it is. A longer one is left out, and only that one.
func TestLongestName(t *testing.T) {
	for n, shown := range map[int]bool{1000: true, 1001: false} {
		name := strings.Repeat("n", n)
		res, err := guard.Check(map[string]string{"title": checks.Sentence(t.Context(), checks.Name("LAN")+" and "+checks.Bracketed(name)+" are open")}, 0)
		if err != nil {
			t.Fatal(err)
		}
		want := "LAN and (" + name + ") are open"
		if !shown {
			want = "LAN and (name not shown) are open"
		}
		if text := string(res.JSON); !strings.Contains(text, want) || (len(res.Warnings) == 0) != shown {
			t.Errorf("%d bytes: %s, %v", n, text, res.Warnings)
		}
	}
}

// A call that is over ends the work on a long review at once.
func TestSentencesAfterTheEnd(t *testing.T) {
	ctx, stop := context.WithCancel(t.Context())
	stop()
	findings, gaps, notes := []checks.Finding{{Object: checks.Name("a")}}, []checks.Gap{{Reason: checks.Name("a")}}, []string{checks.Name("a")}
	for _, err := range []error{checks.Sentences(ctx, findings, nil, nil), checks.Sentences(ctx, nil, gaps, nil), checks.Sentences(ctx, nil, nil, notes)} {
		if !errors.Is(err, context.Canceled) {
			t.Errorf("%v", err)
		}
	}
	if findings[0].Object != checks.Name("a") || gaps[0].Reason != checks.Name("a") || notes[0] != checks.Name("a") {
		t.Errorf("it went on: %q %q %q", findings[0].Object, gaps, notes)
	}
}

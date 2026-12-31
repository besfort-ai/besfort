// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: Apache-2.0

package sdk_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/besfort-ai/besfort/pkg/sdk"
)

type args struct {
	Device string `json:"device,omitempty"`
	Limit  int    `json:"limit,omitempty"`
}

func TestNewTool(t *testing.T) {
	tool, err := sdk.NewTool("demo_tool", "Demo", "demo", sdk.Read, func(_ context.Context, a args) (any, error) {
		return a.Limit, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if out, err := tool.Call(context.Background(), json.RawMessage(`{"limit":7}`)); err != nil || out != 7 {
		t.Fatalf("call = %v, %v", out, err)
	}
	if _, err := tool.Call(context.Background(), nil); err != nil {
		t.Fatalf("empty args: %v", err)
	}
	for _, bad := range []string{`{"limit":"x"}`, `{"other":1}`, `[1]`, `{`} {
		_, err := tool.Call(context.Background(), json.RawMessage(bad))
		var ae *sdk.ArgError
		if !errors.As(err, &ae) {
			t.Errorf("%s: err = %v, want ArgError", bad, err)
		}
	}
}

func TestToolChecks(t *testing.T) {
	run := func(context.Context, args) (any, error) { return nil, nil }
	if _, err := sdk.NewTool("Bad-Name", "", "", sdk.Read, run); err == nil {
		t.Error("bad name accepted")
	}
	if _, err := sdk.NewTool("no_access", "", "", 0, run); err == nil {
		t.Error("missing access accepted")
	}
	if _, err := sdk.NewTool("scalar", "", "", sdk.Read, func(context.Context, int) (any, error) { return nil, nil }); err == nil {
		t.Error("non-object arguments accepted")
	}
}

func TestFingerprint(t *testing.T) {
	if sdk.Fingerprint(t.Context()) != nil {
		t.Error("nobody asked for a fingerprint")
	}
	one, another := sdk.Fingerprint(sdk.WithFingerprint(t.Context(), []byte("one"))), sdk.Fingerprint(sdk.WithFingerprint(t.Context(), []byte("another")))
	mark := func(f func(any) (string, error), values any) string {
		t.Helper()
		text, err := f(values)
		if err != nil || len(text) != 32 {
			t.Fatalf("%q, %v", text, err)
		}
		return text
	}
	values := map[string]any{"a": []string{"x"}, "b": 1}
	first := mark(one, values)
	if mark(one, map[string]any{"b": 1, "a": []string{"x"}}) != first {
		t.Error("the same values have two fingerprints")
	}
	if mark(another, values) == first {
		t.Error("another secret gives the same fingerprint")
	}
	if mark(one, map[string]any{"a": []string{"y"}, "b": 1}) == first {
		t.Error("other values have the same fingerprint")
	}
	if text, err := one(func() {}); err == nil || text != "" {
		t.Errorf("a value that can't be written: %q, %v", text, err)
	}
}

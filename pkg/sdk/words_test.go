// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: Apache-2.0

package sdk_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	"github.com/besfort-ai/besfort/pkg/sdk"
)

// One text counts as a list of one, and nothing else becomes a text.
func TestWords(t *testing.T) {
	type in struct {
		Fields map[string]sdk.Words `json:"fields,omitempty"`
	}
	tool := sdk.MustTool("takes_words", "Words", "Takes words.", sdk.Read, func(_ context.Context, a in) (any, error) {
		return fmt.Sprintf("%q", a.Fields["x"]), nil
	})
	for given, want := range map[string]string{`"all"`: `["all"]`, `""`: `[""]`, `["a","b"]`: `["a" "b"]`, `[]`: `[]`, `null`: `[]`, `7`: "", `[7]`: "", `{"a":"b"}`: "", `true`: ""} {
		got, err := tool.Call(t.Context(), json.RawMessage(`{"fields":{"x":`+given+`}}`))
		if want == "" {
			if wrong := (*sdk.ArgError)(nil); !errors.As(err, &wrong) {
				t.Errorf("%s: %v %v", given, got, err)
			}
			continue
		}
		if err != nil || got != want {
			t.Errorf("%s: %v %v", given, got, err)
		}
	}
}

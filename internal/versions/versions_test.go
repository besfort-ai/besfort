// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package versions

import (
	"encoding/json"
	"testing"
)

func TestText(t *testing.T) {
	for in, want := range map[string]Text{
		`"27.1"`: "27.1", `["27.1","x"]`: "27.1", `""`: "", `null`: "", `[]`: "", `[null]`: "", `[1]`: "", `27.1`: "", `{"a":"27.1"}`: "", `true`: "",
	} {
		one := struct{ V Text }{"old"}
		if err := json.Unmarshal([]byte(`{"V":`+in+`}`), &one); err != nil || one.V != want && in != "null" {
			t.Errorf("%s: %q, %v", in, one.V, err)
		}
	}
}

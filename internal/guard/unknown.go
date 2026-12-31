// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package guard

import "github.com/besfort-ai/besfort/pkg/secret"

// aKey is the reason for a value that only looks like a key.
const aKey = "key"

// Unknown leaves out each value that looks like a key. It is for the answer of a device that the relay doesn't know, where the name of
// a field can say nothing. v is JSON that was read, and is changed in place.
func Unknown(v any) any { return unknown("", v) }

func unknown(name string, v any) any {
	switch t := v.(type) {
	case map[string]any:
		for k := range t {
			t[k] = unknown(k, t[k])
		}
	case []any:
		for i := range t {
			t[i] = unknown(name, t[i])
		}
	case string:
		if secret.LikeKey(name, t) {
			return LeftOut(aKey)
		}
	}
	return v
}

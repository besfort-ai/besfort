// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package connectortest

import (
	"encoding/json"
	"maps"
	"slices"
	"testing"
)

// EachField calls try once for each field in an answer of a device, with the path of the field, such as
// "[].source.port", and a copy of the answer in which change was applied to it everywhere. An update of a device can do
// that to any field.
func EachField(t *testing.T, answer any, change func(entry map[string]any, field string), try func(path string, changed any)) {
	t.Helper()
	clean := func() (v any) {
		b, err := json.Marshal(answer)
		if err == nil {
			err = json.Unmarshal(b, &v)
		}
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	paths := map[string]bool{}
	eachField(clean(), "", func(_ map[string]any, _, path string) { paths[path] = true })
	for _, path := range slices.Sorted(maps.Keys(paths)) {
		v := clean()
		eachField(v, "", func(entry map[string]any, field, at string) {
			if at == path {
				change(entry, field)
			}
		})
		try(path, v)
	}
}

func eachField(v any, path string, do func(entry map[string]any, field, path string)) {
	switch v := v.(type) {
	case map[string]any:
		for _, field := range slices.Sorted(maps.Keys(v)) {
			eachField(v[field], path+"."+field, do)
			do(v, field, path+"."+field)
		}
	case []any:
		for _, one := range v {
			eachField(one, path+"[]", do)
		}
	}
}

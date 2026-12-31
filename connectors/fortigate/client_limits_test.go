// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/internal/devicejson"
)

func TestTooMany(t *testing.T) {
	t.Parallel()
	results := func(s string) string { return `{"status":"success","results":[` + s + `]}` }
	for name, x := range map[string]struct {
		body string
		want string
	}{
		"as many entries as allowed":  {results("{}" + strings.Repeat(",{}", devicejson.MostEntries-1)), ""},
		"one more":                    {results("{}" + strings.Repeat(",{}", devicejson.MostEntries)), "entries"},
		"one more, with spaces":       {results("{ }" + strings.Repeat(" ,\n{ }", devicejson.MostEntries)), "entries"},
		"one more after a tricky one": {results(`{"a":"]}\\\"]}\\"}` + strings.Repeat(",{}", devicejson.MostEntries)), "entries"},
		// The answer, its second field and the results count as three, the entry and its list as two.
		"as many values as allowed": {results(`{"a":[0` + strings.Repeat(",0", devicejson.MostValues-5) + `]}`), ""},
		"one value more":            {results(`{"a":[0` + strings.Repeat(",0", devicejson.MostValues-4) + `]}`), "values"},
		// The answer and the entry are two objects.
		"as many objects as allowed": {results(`{"a":[{}` + strings.Repeat(",{}", devicejson.MostObjects-3) + `]}`), ""},
		"one object more":            {results(`{"a":[{}` + strings.Repeat(",{}", devicejson.MostObjects-2) + `]}`), "objects"},
		"one object more, nested":    {results(strings.Repeat(`{"a":`, devicejson.MostObjects) + "0" + strings.Repeat("}", devicejson.MostObjects)), "objects"},
		"empty lists":                {results(`{"a":[[]` + strings.Repeat(",[]", devicejson.MostValues/2) + `]}`), "values"},
		"only text":                  {results(`{"a":"` + strings.Repeat(`,{[\"`, devicejson.MostValues) + `"}`), ""},
		"ends in a text":             {`{"a":"\`, ""},
	} {
		err := devicejson.TooMany([]byte(x.body))
		if x.want == "" && err != nil || x.want != "" && (err == nil || !strings.Contains(err.Error(), x.want)) {
			t.Errorf("%s: %v, want %q", name, err, x.want)
		}
	}
}

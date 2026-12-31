// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package switches_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/connectors/switches"
	"github.com/besfort-ai/besfort/internal/snmp"
	mock "github.com/besfort-ai/besfort/mock/snmp"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

// accepted is what a server gets to accept of one check: the names by their fingerprints, and how many findings have none.
func accepted(t *testing.T, v mock.Values, a *mock.Agent, check string) (all map[string]string, none int) {
	t.Helper()
	cfg := snmp.Config{Community: a.Community}
	if a.Community == "" {
		cfg = snmp.Config{User: "besfort", Auth: a.Auth, AuthPassword: "a-long-password", Priv: "aes128", PrivPassword: "a-long-password"}
	}
	c, err := switches.New(open(t, a, v.Handler(), cfg))
	if err != nil {
		t.Fatal(err)
	}
	var r switches.Report
	for _, tool := range c.Tools() {
		if tool.Name != "review_switch" {
			continue
		}
		page, err := tool.Call(sdk.WithFingerprint(t.Context(), []byte("secret of the relay")), json.RawMessage(`{}`))
		if err != nil {
			t.Fatal(err)
		}
		without, _ := json.Marshal(page.(sdk.Marked).WithoutObjects())
		raw, _ := json.Marshal(page)
		if strings.Contains(string(without), `"objects"`) || strings.Count(string(without), `"detail"`) != strings.Count(string(raw), `"detail"`) {
			t.Errorf("without them: %s", without)
		}
		if err := json.Unmarshal(raw, &r); err != nil {
			t.Fatal(err)
		}
	}
	all, names := map[string]string{}, map[string]bool{} // two findings with one name, and a server keeps only the last
	for _, f := range r.Findings {
		if f.ID != check {
			continue
		}
		if len(f.Objects) == 0 {
			none++
		}
		for object, print := range f.Objects {
			way := strings.TrimPrefix(object, f.Object)
			if !slices.Contains([]string{"", " (in)", " (in, from 10 percent)", " (in, from 50 percent)", " (out)", " (out, from 10 percent)", " (out, from 50 percent)"}, way) || (way == "") == (check == "SW-001") || names[object] {
				t.Errorf("%q is about %q, seen before: %v", f.Object, object, names[object])
			}
			names[object] = true
			all[print] = object
		}
	}
	return all, none
}

// The counters of a port change all the time. So an accepted finding stays accepted until it gets more severe, which the
// server sees by itself, or until it is about something else.
func TestWhatOpensAnAcceptedFindingAgain(t *testing.T) {
	const errors, half = "SW-001", "SW-002"
	broken := func(v mock.Values) { v.Set(inErrors+"101", "counter", 6100) }
	share := func(percent int) func(mock.Values) { // 600,000 packets arrive whole
		return func(v mock.Values) { v.Set(inErrors+"101", "counter", 600_000*percent/(100-percent)) }
	}
	out := func(percent int) func(mock.Values) { // of 1,500,000 packets
		return func(v mock.Values) { v.Set(outErrors+"101", "counter", 15_000*percent) }
	}
	slow := func(v mock.Values) { v.Set(duplex+"101", "int", 2) }
	for what, c := range map[string]struct {
		check       string
		first, then func(mock.Values)
		more        int // fingerprints that nobody accepted
	}{
		"nothing changed":                    {errors, broken, func(mock.Values) {}, 0},
		"more errors":                        {errors, broken, func(v mock.Values) { v.Set(inErrors+"101", "counter", 9000) }, 0},
		"more severe, which the server sees": {errors, func(v mock.Values) { v.Set(inErrors+"101", "counter", 3000) }, share(2), 0},
		"more than a tenth is broken":        {errors, broken, share(11), 1},
		"nearly a tenth":                     {errors, broken, share(9), 0},
		"half of all is broken":              {errors, share(20), share(60), 1},
		"a little more, below half":          {errors, share(20), share(45), 0},
		"less than a tenth again":            {errors, share(11), share(9), 0},
		"less than half again":               {errors, share(60), share(20), 0},
		"from nearly nothing to half":        {errors, share(2), share(60), 2},
		"more than a tenth on the way out":   {errors, out(9), out(11), 1},
		"half on the way out":                {errors, out(11), out(60), 1},
		"another description, long up": {errors, broken, func(v mock.Values) {
			v.Set("1.3.6.1.2.1.31.1.1.1.18.101", "text", "printer")
			v.Set(lastChange+"101", "ticks", 5)
		}, 0},
		"now it is down":                  {errors, broken, func(v mock.Values) { v.Set(operState+"101", "int", 2) }, 0},
		"errors on the way out, too":      {errors, broken, func(v mock.Values) { v.Set(outErrors+"101", "counter", 90_000) }, 1},
		"another port":                    {errors, broken, func(v mock.Values) { v.Set(inErrors+"102", "counter", 6100) }, 1},
		"another name of the port":        {errors, broken, func(v mock.Values) { v.Set(names+"101", "text", "2/1/1") }, 1},
		"half duplex, with another speed": {half, slow, func(v mock.Values) { v.Set(speed+"101", "gauge", 10) }, 0},
		"half duplex, another port":       {half, slow, func(v mock.Values) { v.Set(duplex+"102", "int", 2) }, 1},
	} {
		v := mock.Switch()
		c.first(v)
		before, none := accepted(t, v, agent("a-long-password"), c.check)
		if len(before) == 0 || none > 0 {
			t.Errorf("%s: %d to accept, %d not", what, len(before), none)
			continue
		}
		c.then(v)
		now, none := accepted(t, v, agent("a-long-password"), c.check)
		more := 0
		for print := range now {
			if _, same := before[print]; !same {
				more++
			}
		}
		if more != c.more || none > 0 {
			t.Errorf("%s: %d are open, want %d (%v, %d without)", what, more, c.more, now, none)
		}
	}
}

// A port that has no name of its own can be another one tomorrow.
func TestPortsThatNobodyCanAccept(t *testing.T) {
	for what, change := range map[string]func(mock.Values){
		"without a name": func(v mock.Values) {
			without(names+"101", "1.3.6.1.2.1.2.2.1.2.101")(v)
			v.Set(inErrors+"101", "counter", 6100)
		},
		"two with one name": func(v mock.Values) {
			v.Set(names+"102", "text", "1/1/1")
			v.Set(inErrors+"101", "counter", 6100)
		},
		"two whose names look the same": func(v mock.Values) {
			v.Set(names+"101", "text", "uplink\u2028a")
			v.Set(names+"102", "text", "uplink a")
			v.Set(inErrors+"101", "counter", 6100)
		},
	} {
		v := mock.Switch()
		change(v)
		if all, none := accepted(t, v, agent("a-long-password"), "SW-001"); len(all) > 0 || none != 1 {
			t.Errorf("%s: %v, %d without", what, all, none)
		}
	}
}

func TestHalfDuplexThatNobodyCanAccept(t *testing.T) {
	for what, change := range map[string]func(mock.Values){
		"without a name":    without(names+"101", "1.3.6.1.2.1.2.2.1.2.101"),
		"two with one name": func(v mock.Values) { v.Set(names+"102", "text", "1/1/1") },
	} {
		v := mock.Switch()
		change(v)
		v.Set(duplex+"101", "int", 2)
		if all, none := accepted(t, v, agent("a-long-password"), "SW-002"); len(all) > 0 || none != 1 {
			t.Errorf("%s: %v, %d without", what, all, none)
		}
	}
}

func TestObjectsOnlyForAServer(t *testing.T) {
	v := mock.Switch()
	v.Set(inErrors+"101", "counter", 6100)
	if got := ask(t, v.Handler())("review_switch", `{}`); strings.Contains(got, `"objects"`) || strings.Count(got, `"detail"`) != 1 {
		t.Errorf("an AI client gets %s", got)
	}
	if all, none := accepted(t, v, &mock.Agent{Community: "made-up"}, "SW-003"); len(all) != 1 || none > 0 {
		t.Errorf("the access of the relay: %v, %d without", all, none)
	}
	old := agent("a-long-password")
	old.Auth = "sha1"
	if all, none := accepted(t, v, old, "SW-004"); len(all) != 1 || none > 0 {
		t.Errorf("the old sign-in of the relay: %v, %d without", all, none)
	}
	for id, a := range map[string]*mock.Agent{"SW-004": {Community: "made-up"}, "SW-003": old} {
		if all, _ := accepted(t, v, a, id); len(all) > 0 {
			t.Errorf("%s for the other way to ask: %v", id, all)
		}
	}
	if all, _ := accepted(t, v, agent("a-long-password"), "SW-004"); len(all) > 0 {
		t.Errorf("SW-004 with SHA-256: %v", all)
	}
}

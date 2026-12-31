// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package switches_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/internal/connectortest"
	mock "github.com/besfort-ai/besfort/mock/snmp"
)

const (
	looksItself = "1.3.6.1.2.1.26.5.1.1.1."
	canDo       = "1.3.6.1.2.1.26.5.1.1.9."
	offersIt    = "1.3.6.1.2.1.26.5.1.1.10."
	heard       = "1.3.6.1.2.1.26.5.1.1.11."
)

func TestSlowPorts(t *testing.T) {
	const (
		slow    = "SW-005 low port 1/1/1"
		note    = "The switch does not say enough about the two ends of a cable. So this report doesn't say whether a port runs slower than it could."
		unknown = "The switch does not say what both ends of the cable can do at these ports, which run with less than 1000 Mbit/s: 1/1/1."
	)
	at100 := func(changes ...func(mock.Values)) func(mock.Values) {
		return func(v mock.Values) {
			v.Set(speed+"101", "gauge", 100)
			for _, change := range changes {
				change(v)
			}
		}
	}
	set := func(oid, kind string, value any) func(mock.Values) {
		return func(v mock.Values) { v.Set(oid, kind, value) }
	}
	for name, c := range map[string]struct {
		change        func(mock.Values)
		title, detail string // of the finding; none when empty
		gap           string
		note          bool
	}{
		"both can do more": {at100(), "Port 1/1/1 runs with 100 Mbit/s, and both ends can do 1000", "Both ends offer 1000 Mbit/s, and the port runs with 100.", "", false},
		"the port offers less than it can": {at100(set(offersIt+"101.1", "hex", "6c00")), "Port 1/1/1 runs with 100 Mbit/s, and both ends can do 1000",
			"The port can do 1000 Mbit/s and the other end offers it, but the port runs with 100 and doesn't offer more now. Somebody can have limited it, or the switch gave up the higher speed because the cable is bad.", "", false},
		"only what it offers is known": {at100(without(canDo)), "Port 1/1/1 runs with 100 Mbit/s, and both ends can do 1000", "Both ends offer 1000 Mbit/s, and the port runs with 100.", "", false},
		"only what it can do is known": {at100(without(offersIt)), "Port 1/1/1 runs with 100 Mbit/s, and both ends can do 1000", "The port can do 1000 Mbit/s and the other end offers it, but", "", false},
		"a new speed": {func(v mock.Values) {
			set(offersIt+"101.1", "hex", "6c01000020")(v)
			set(heard+"101.1", "hex", "6c01000020")(v)
		}, "Port 1/1/1 runs with 1000 Mbit/s, and both ends can do 2500", "Both ends offer 2500 Mbit/s, and the port runs with 1000.", "", false},
		"the other end can't do more":     {at100(set(heard+"101.1", "hex", "6c00")), "", "", "", false},
		"it can't do more itself":         {at100(set(canDo+"101.1", "hex", "6c00"), set(offersIt+"101.1", "hex", "6c00")), "", "", "", false},
		"both can do more, but not alike": {at100(set(heard+"101.1", "hex", "6c0080")), "", "", "", false}, // 10 Gbit/s
		"the other end says nothing":      {at100(set(heard+"101.1", "hex", "0000")), "", "", "", false},
		"the other end has no bits":       {at100(set(heard+"101.1", "hex", "")), "", "", "", false},
		"somebody set the speed":          {at100(set(looksItself+"101.1", "int", 2)), "", "", "", false},
		"as fast as it can":               {func(mock.Values) {}, "", "", "", false},
		"down":                            {at100(set(stateOf+"101", "int", 2)), "", "", "", false},
		"no speed":                        {at100(without(speed + "101")), "", "", "The switch does not say how fast these ports run: 1/1/1.", false},
		"no speed anywhere":               {without(speed), "", "", "", true},
		"no speed, and down":              {at100(without(speed+"101"), set(stateOf+"101", "int", 2)), "", "", "", false},
		"no column about the other end":   {without(heard), "", "", "", true},
		"no state":                        {at100(without(stateOf + "101")), "Port 1/1/1 runs with 100 Mbit/s, and both ends can do 1000", "Both ends offer", "", false},
		"a state called unknown":          {at100(set(stateOf+"101", "int", 4)), "Port 1/1/1 runs with 100 Mbit/s, and both ends can do 1000", "Both ends offer", "", false},
		"no such column, and one is slow": {at100(without(heard)), "", "", unknown, false},
		"no word about the other end":     {at100(without(heard + "101")), "", "", unknown, false},
		"no word about the port":          {at100(without(canDo+"101", offersIt+"101")), "", "", unknown, false},
		"not whether it looks itself":     {at100(without(looksItself + "101")), "", "", unknown, false},
		"no word, at 1000":                {without(heard + "101"), "", "", "", false},
		"two plugs":                       {at100(set(looksItself+"101.2", "int", 1)), "", "", unknown, false},
		"rows that name no plug":          {at100(set(looksItself+"101", "int", 2), set(looksItself+"101.1.1", "int", 2)), "Port 1/1/1 runs with 100 Mbit/s, and both ends can do 1000", "Both ends offer", "", false},
		"no word at all":                  {at100(without("1.3.6.1.2.1.26.")), "", "", "", true},
		"no word at all, and all down": {func(v mock.Values) {
			without("1.3.6.1.2.1.26.")(v)
			for _, p := range []string{"101", "102", "125"} {
				v.Set(stateOf+p, "int", 2)
			}
		}, "", "", "", false},
	} {
		v := mock.Switch()
		c.change(v)
		r, found := review(t, ask(t, v.Handler())("review_switch", `{}`))
		if c.title == "" && len(found) > 0 || c.title != "" && (!slices.Equal(found, []string{slow}) || r.Findings[0].Title != c.title || !strings.HasPrefix(r.Findings[0].Detail, c.detail)) {
			t.Errorf("%s: %q %+v", name, found, r.Findings)
		}
		if c.gap == "" && len(r.NotChecked) > 0 || c.gap != "" && (len(r.NotChecked) != 1 || r.NotChecked[0].ID != "SW-005" || r.NotChecked[0].Reason != c.gap) {
			t.Errorf("%s: %+v", name, r.NotChecked)
		}
		if slices.Contains(r.Notes, note) != c.note {
			t.Errorf("%s: %q", name, r.Notes)
		}
		// Without an answer for any port only the notes say so, and the summary begins with it all the same.
		if warns := connectortest.Summary(t, r); warns != (c.note || c.gap != "") || strings.Contains(r.Summary, "whether ports run slower than they could") != c.note {
			t.Errorf("%s: %q", name, r.Summary)
		}
	}
}

// An accepted slow port is open again when it gets even slower, or when both ends can do more than before.
func TestAcceptedSlowPort(t *testing.T) {
	prints := func(change func(mock.Values)) string {
		v := mock.Switch()
		v.Set(speed+"101", "gauge", 100)
		change(v)
		all, none := accepted(t, v, agent("a-long-password"), "SW-005")
		if none > 0 {
			return "none"
		}
		for print, object := range all {
			if object != "port 1/1/1" {
				t.Errorf("%q", object)
			}
			return print
		}
		return ""
	}
	first := prints(func(mock.Values) {})
	if first == "" || first == "none" || prints(func(v mock.Values) { v.Set(offersIt+"101.1", "hex", "6c00") }) != first {
		t.Errorf("%q", first)
	}
	if next := prints(func(v mock.Values) { v.Set(speed+"101", "gauge", 10) }); next == first || next == "" || next == "none" {
		t.Errorf("even slower: %q", next)
	}
	if next := prints(func(v mock.Values) { v.Set(offersIt+"101.1", "hex", "6c0180"); v.Set(heard+"101.1", "hex", "6c0180") }); next == first || next == "" || next == "none" {
		t.Errorf("both can do more: %q", next)
	}
	v := mock.Switch()
	v.Set(speed+"101", "gauge", 100)
	without(names+"101", "1.3.6.1.2.1.2.2.1.2.101")(v)
	if all, none := accepted(t, v, agent("a-long-password"), "SW-005"); len(all) > 0 || none != 1 {
		t.Errorf("a port without a name: %v %d", all, none)
	}
	if next := prints(func(v mock.Values) { v.Set(names+"103", "text", "1/1/1") }); next != "none" {
		t.Errorf("two ports with one name: %q", next)
	}
}

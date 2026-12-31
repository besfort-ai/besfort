// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	reader "github.com/besfort-ai/besfort/connectors/opnsense"
	"github.com/besfort-ai/besfort/internal/change"
	"github.com/besfort-ai/besfort/internal/rules"
)

const (
	relayHere   = "192.0.2.20"
	serverThere = "198.18.0.5"
)

// knowsWays is a relay behind the LAN of the firewall that asks the reader about its two ways.
func (w *world) knowsWays() *world { return w.knowsWaysFrom(relayHere) }

func (w *world) knowsWaysFrom(here string) *world {
	w.dev.ways = func(context.Context) (all []Way) {
		for _, to := range []string{"192.0.2.1", serverThere} {
			all = append(all, Way{netip.MustParseAddr(here), netip.MustParseAddr(to), 443, func(ctx context.Context, list, aliases []map[string]any) rules.Answer {
				a, err := w.reads.WouldAllow(ctx, reader.TrafficArgs{SourceIP: here, DestinationIP: to, Port: 443}, list, aliases)
				if err != nil {
					w.t.Error(err)
				}
				return a
			}})
		}
		return all
	}
	return w
}

func TestTheRelayKeepsItsWays(t *testing.T) {
	step := func(action, id, next string, values ...change.Value) change.Step {
		return change.Step{Action: action, Object: change.RuleObject, ID: id, Next: next, Values: values}
	}
	blocks := func(next string, more ...change.Value) change.Step {
		return made("Block", next, append([]change.Value{one("action", "block"), one("source", "any"), one("destination", serverThere), one("port", "443")}, more...)...)
	}
	lan := rule(30) // lets the relay out
	const fine, loses, unsure = "", "might not reach the firewall or its Besfort server", "let the relay itself in"
	for name, c := range map[string]struct {
		steps []change.Step
		want  string // when the ways are known
		blind string // when nobody knows them
	}{
		"a new one that lets web in":        {[]change.Step{made("Web", "", one("port", "443"))}, fine, unsure},
		"a new one for every port":          {[]change.Step{made("All", "", one("protocol", "any"), one("port", ""))}, fine, unsure},
		"one that blocks the server first":  {[]change.Step{blocks(lan)}, loses, unsure},
		"the same behind the rule":          {[]change.Step{blocks("")}, fine, unsure},
		"one that blocks another computer":  {[]change.Step{blocks(lan, one("source", "192.0.2.99"))}, fine, unsure},
		"the rule that lets it out goes":    {[]change.Step{step(change.Delete, lan, "")}, loses, unsure},
		"it is switched off":                {[]change.Step{step(change.Edit, lan, "", one(change.Status, "disable"))}, loses, unsure},
		"it is for others now":              {[]change.Step{step(change.Edit, lan, "", one("source", "192.0.2.99"))}, loses, unsure},
		"it goes after another took over":   {[]change.Step{made("All", lan, one("protocol", "any"), one("port", ""), one("source", "lan"), one("destination", "any")), step(change.Delete, lan, "")}, unsure, unsure},
		"it is only written into the log":   {[]change.Step{step(change.Edit, lan, "", one(change.Logging, "disable"))}, fine, unsure},
		"another port":                      {[]change.Step{step(change.Delete, other, "")}, fine, fine},
		"one that blocks names":             {[]change.Step{blocks(lan, one("source", "192.0.2.99"), one("protocol", "UDP"), one("port", "53"))}, unsure, unsure},
		"one that blocks a tunnel":          {[]change.Step{blocks("", one("protocol", "UDP"), one("port", "51820"))}, unsure, unsure},
		"one that lets names through":       {[]change.Step{made("Names", "", one("protocol", "UDP"), one("port", "53"))}, fine, unsure},
		"one that blocks, but switched off": {[]change.Step{blocks(lan, one(change.Status, "disable"))}, fine, unsure},
	} {
		for with, want := range map[string]string{"known": c.want, "blind": c.blind} {
			w := start(t)
			for _, id := range []string{"00000000000000000000000000000029", "0000000000000000000000000000002a"} { // they would let the relay out, too
				w.fw.Edit(id, map[string]any{"enabled": "0"})
			}
			if with == "known" {
				w.knowsWays()
			}
			steps := slices.Clone(c.steps)
			for i, s := range steps { // the later value of two for one field counts
				steps[i].Values = nil
				for n, v := range s.Values {
					if !slices.ContainsFunc(s.Values[n+1:], func(o change.Value) bool { return o.Field == v.Field }) {
						steps[i].Values = append(steps[i].Values, v)
					}
				}
			}
			p, err := w.steps(steps...)
			if want == fine && err != nil || want != fine && (err == nil || !strings.Contains(err.Error(), want)) {
				t.Errorf("%s, %s: %v, want %q\n%s", name, with, err, want, p.Text())
			}
		}
	}
}

// A relay behind another router is in no network of an interface. The route back to it is only a guess about where it comes in, so
// nobody can tell its ways, and the rules for its own ports stay closed.
func TestTheRelayBehindARouter(t *testing.T) {
	const here = "10.77.0.5"
	w := start(t).knowsWaysFrom(here)
	for _, one := range w.fw.Answers["interfaces/overview/interfaces_info"].([]any) {
		if row := one.(map[string]any); row["identifier"] == "lan" {
			row["routes"] = []any{"192.0.2.0/24", "10.77.0.0/16"}
		}
	}
	w.fw.Edit(rule(30), map[string]any{"source_net": "any"}) // lets the relay out, if it comes in there
	now, err := w.dev.list(t.Context(), rulesPath, allFields)
	if err != nil {
		t.Fatal(err)
	}
	aliases, err := w.dev.aliasList(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for from, want := range map[string]rules.Answer{"": rules.CantTell, "LAN": rules.Yes} {
		if got, err := w.reads.WouldAllow(t.Context(), reader.TrafficArgs{SourceIP: here, DestinationIP: serverThere, Port: 443, From: from, To: "WAN"}, now, aliases); err != nil || got != want {
			t.Errorf("from %q: %v %v, want %v", from, got, err, want)
		}
	}
	for port, want := range map[string]string{"443": "let the relay itself in", "8443": ""} {
		s := made("Web", "")
		s.Values[len(s.Values)-1] = one("port", port)
		if _, err := w.steps(s); want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("port %s: %v, want %q", port, err, want)
		}
	}
}

// The list that the relay works out is the one that the firewall has afterwards.
func TestTheListAfterwards(t *testing.T) {
	step := func(action, id, next string, values ...change.Value) change.Step {
		return change.Step{Action: action, Object: change.RuleObject, ID: id, Next: next, Values: values}
	}
	say := func(all []row) (out []string) {
		for _, r := range all {
			out = append(out, fmt.Sprint(r["description"], " ", r["enabled"], r["action"], r["interface"], r["%interface"], r["protocol"], r["source_net"], r["destination_net"], r["destination_port"]))
		}
		return out
	}
	for name, steps := range map[string][]change.Step{
		"add":            {made("New one", rule(912))},
		"add at the end": {made("New one", "")},
		"edit":           {step(change.Edit, rule(912), "", one("source", "192.0.2.9"), one("port", "8000-8100"))},
		"delete":         {step(change.Delete, rule(912), "")},
		"move":           {step(change.Move, rule(950), rule(911))},
		"move to end":    {step(change.Move, rule(911), "")},
		"three":          {step(change.Move, rule(950), rule(911)), made("New one", rule(912)), step(change.Edit, rule(911), "", one(change.Status, "disable"))},
	} {
		w := three(t)
		before, err := w.dev.list(t.Context(), rulesPath, allFields)
		if err != nil {
			t.Fatal(err)
		}
		p, err := w.steps(steps...)
		if err != nil {
			t.Fatal(name, err)
		}
		want := lists{rules: before}
		for _, s := range p.Steps {
			if want, err = want.after(s); err != nil {
				t.Fatal(name, err)
			}
		}
		if s := w.does(steps...); s.Where != change.Done {
			t.Fatalf("%s: %+v", name, s)
		}
		now, err := w.dev.list(t.Context(), rulesPath, allFields)
		if err != nil {
			t.Fatal(err)
		}
		if a, b := say(want.rules), say(now); !slices.Equal(a, b) {
			t.Errorf("%s: worked out\n%s\nand it is\n%s", name, strings.Join(a, "\n"), strings.Join(b, "\n"))
		}
	}
}

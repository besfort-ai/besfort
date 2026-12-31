// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package unifi_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/internal/connectortest"
)

// onlyLeftOut are the fields without which an answer has less in it, but nothing wrong.
var onlyLeftOut = strings.Fields(`[].features [].firmwareVersion [].ipAddress [].macAddress [].model [].connectedAt [].uplinkDeviceId
	[].default [].broadcastingFrequenciesGHz [].broadcastingDeviceFilter [].hotspotConfiguration`)

// An update of the console takes one field after another away, or gives it another name. Every tool must then say what
// is missing, or give the same answer as before.
func TestEachFieldMissing(t *testing.T) {
	sim, c, _, _ := start(t, nil)
	ask := func() map[string]string {
		all := map[string]string{}
		for _, tool := range c.Tools() {
			text, err := call(t, c, tool.Name, `{}`)
			if err != nil {
				text = "error: " + err.Error()
			}
			all[tool.Name] = text
		}
		return all
	}
	before, tried := ask(), 0
	says := func(tool, text string) bool {
		if strings.HasPrefix(text, "error: ") {
			return true
		}
		for _, word := range []string{"not known", "not_known", "could not read", "doesn't name", "doesn't know this version", `"note"`} {
			if strings.Count(text, word) > strings.Count(before[tool], word) {
				return true
			}
		}
		return false
	}
	for path, answer := range sim.Answers {
		connectortest.EachField(t, answer, func(entry map[string]any, field string) { delete(entry, field) }, func(field string, changed any) {
			sim.Answers[path] = changed
			for tool, text := range ask() {
				if tool == "review_wifi" { // its time is another one each time. See below.
					continue
				}
				if text != before[tool] && !says(tool, text) && !slices.Contains(onlyLeftOut, field) {
					t.Errorf("%s without %s of %s: %s", tool, field, path, text)
				}
			}
			tried++
		})
		sim.Answers[path] = answer
	}
	if tried < 80 {
		t.Errorf("only %d fields were tried", tried)
	}
}

// A finding never goes only because a field has another name or another kind of value.
func TestReviewAfterAnUpdate(t *testing.T) {
	sim, c, _, _ := start(t, nil)
	before, found := reviewed(t, c, `{}`)
	for name, change := range map[string]func(entry map[string]any, field string){
		"missing": func(e map[string]any, f string) { delete(e, f) },
		"null":    func(e map[string]any, f string) { e[f] = nil },
		"a word":  func(e map[string]any, f string) { e[f] = "A_NEW_WORD" },
		"a list":  func(e map[string]any, f string) { e[f] = []any{e[f]} },
		"nested":  func(e map[string]any, f string) { e[f] = map[string]any{"value": e[f]} },
	} {
		for path, answer := range sim.Answers {
			connectortest.EachField(t, answer, change, func(field string, changed any) {
				if field == "[].name" && name == "a word" || field == "[].hotspotConfiguration" { // another name, and no page for guests
					return
				}
				sim.Answers[path] = changed
				if _, err := call(t, c, "review_wifi", `{}`); err != nil {
					return
				}
				r, now := reviewed(t, c, `{}`)
				if slices.Equal(r.Notes, before.Notes) && slices.Equal(gaps(r), gaps(before)) && !slices.Equal(now, found) {
					t.Errorf("%s of %s, %s: found %q", field, path, name, now)
				}
			})
			sim.Answers[path] = answer
		}
	}
}

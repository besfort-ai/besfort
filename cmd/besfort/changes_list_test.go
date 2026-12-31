//go:build !windows

// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"strings"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/internal/change"
)

// A change of which nobody knows for sure how it ended keeps its text in the list, so that a person sees what to look for on
// the device. A finished one is short, with the whole reason and advice.
func TestWhatTheListKeepsOfAChange(t *testing.T) {
	at := time.Date(2026, 12, 30, 9, 0, 0, 0, time.UTC)
	why, advice := "The device refused it.", strings.Repeat("Give the key the right to write. ", 12)+"Then prepare the change again."
	for where, whole := range map[string]bool{change.Prepared: true, change.Started: true, change.Different: true, change.Done: false, change.NotDone: false, change.TakenBack: false} {
		s := change.State{Where: where, Why: why, Advice: advice, Ended: at}
		s.ID, s.Device, s.Made, s.Until = "abc", "edge", at, at
		s.Steps = []change.Step{{Action: change.Edit, Object: change.RuleObject, ID: "5"}}
		one := listedOf(s)
		if one.Change != "abc" || one.Device != "edge" || one.State != where || one.Why != why+" "+advice {
			t.Errorf("%s: %+v", where, one)
		}
		if whole && (one.Text != s.Text() || one.Made == "" || one.What != "") {
			t.Errorf("%s is not there in full: %+v", where, one)
		}
		if !whole && (one.Text != "" || one.Made != "" || one.What != `edit rule "5"`) {
			t.Errorf("%s is not short: %+v", where, one)
		}
		if ended := where != change.Prepared && where != change.Started; (one.Ended != "") != ended || (one.Until != "") != (where == change.Prepared) {
			t.Errorf("the times of %s: %+v", where, one)
		}
	}
}

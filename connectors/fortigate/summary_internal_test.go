// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/internal/connectortest"
)

// What could not be read and stands only in the notes comes first in the summary, too.
func TestSummaryBeginsWithWhatOnlyTheNotesName(t *testing.T) {
	t.Parallel()
	for name, x := range map[string]struct {
		change func(*ReviewInput)
		want   string // of the summary, or empty when nothing is missing
	}{
		"nothing":   {func(*ReviewInput) {}, ""},
		"services":  {func(in *ReviewInput) { in.ServicesUnread = errors.New("refused") }, "the list of services"},
		"schedules": {func(in *ReviewInput) { in.SchedulesUnread = errors.New("refused") }, "some schedules"},
		"another VDOM, and nobody chose one": {func(in *ReviewInput) {
			in.readVDOM, in.Interfaces[0].VDOM, in.Interfaces[1].VDOM = "root", "root", "shop"
		}, "the other virtual domains"},
		"another VDOM than the one in the config": {func(in *ReviewInput) {
			in.VDOM, in.readVDOM, in.Interfaces[0].VDOM, in.Interfaces[1].VDOM = "root", "root", "root", "shop"
		}, ""},
	} {
		now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
		in := ReviewInput{
			Now:            now,
			Policies:       []Policy{{ID: 1, Name: "Web", Enabled: true, Action: "accept", From: []string{"lan1"}, To: []string{"lan2"}, Sources: []string{"net"}, Destinations: []string{"server"}, Services: []string{"HTTPS"}, Schedule: "always", Logging: "all"}},
			Interfaces:     []Interface{{Name: "lan1", Role: "lan"}, {Name: "lan2", Role: "lan"}, {Name: "wan1", Role: "wan"}},
			Addresses:      map[string]AddressObject{"net": {}, "server": {}},
			Services:       []Service{{Name: "HTTPS", TCP: "443"}},
			Hits:           []PolicyHits{{ID: 1, HitCount: new(int64(5)), LastUsed: &now}},
			PasswordPolicy: &PasswordPolicy{Status: new("enable"), ApplyTo: new("admin-password")},
		}
		x.change(&in)
		r, err := review(t.Context(), in)
		if err != nil {
			t.Fatal(name, err)
		}
		if warns := connectortest.Summary(t, r); len(r.NotChecked) > 0 || warns != (x.want != "") || !strings.Contains(r.Summary, x.want) {
			t.Errorf("%s: %q, gaps %+v", name, r.Summary, r.NotChecked)
		}
	}
}

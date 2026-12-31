// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/connectors/fortigate"
)

// The simulated new fields of 7.6 and 8.0 don't change what the review finds, and those that say
// something are read. This is the simulation, no FortiGate of these versions.
func TestNewerFortiOS(t *testing.T) {
	t.Parallel()
	now := time.Now()
	review := func(version string) (*fortigate.Report, string) {
		conn, m := lab(t, now)
		m.Version = version
		if err := m.SetResults(fortigate.PathServices, []map[string]string{{"name": "Lite", "protocol": "TCP/UDP/SCTP", "tcp-portrange": "", "udp-portrange": "", "sctp-portrange": "", "udplite-portrange": "5004"}}); err != nil {
			t.Fatal(err)
		}
		d, _ := conn.Device("")
		rep, err := conn.Review(t.Context(), d)
		if err != nil {
			t.Fatal(version, err)
		}
		return rep, answer(t, conn, "list_service_objects")
	}
	old, _ := review("v7.4.14")
	want, _ := json.Marshal(old.Findings)
	for _, version := range []string{"v7.6.8", "v8.0.0", "v8.0.3"} {
		rep, services := review(version)
		if got, _ := json.Marshal(rep.Findings); string(got) != string(want) || len(rep.NotChecked) != len(old.NotChecked) {
			t.Errorf("%s: %s, not checked %v, want %s", version, got, rep.NotChecked, want)
		}
		if !strings.Contains(rep.VersionNote, "This FortiGate has") {
			t.Errorf("%s: %q", version, rep.VersionNote)
		}
		if !strings.Contains(services, `"protocol":"TCP/UDP/UDP-Lite/SCTP"`) || !strings.Contains(services, `"udp_lite":"5004"`) || strings.Contains(services, "not_sent") {
			t.Errorf("%s: %s", version, services)
		}
		conn, m := lab(t, now)
		m.Version = version
		d, _ := conn.Device("")
		m.LeaveOut = map[string][]string{fortigate.PathServices: {"udplite-portrange"}}
		if services := answer(t, conn, "list_service_objects"); !strings.Contains(services, `"not_sent":["udplite-portrange"]`) {
			t.Errorf("%s without the ports of UDP-Lite: %s", version, services)
		}
		policies, err := d.Policies(t.Context())
		if err != nil || slices.ContainsFunc(policies, func(p fortigate.Policy) bool { return len(p.OtherLimits)+len(p.NotSent) > 0 }) {
			t.Errorf("%s: an ordinary policy has something special: %v %+v", version, err, policies)
		}
	}
}

// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate_test

import (
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/connectors/fortigate"
)

func TestSupportOf(t *testing.T) {
	t.Parallel()
	const (
		regular   = "By Fortinet's list, FortiOS 7.4 gets regular fixes until 2027-05-11 and is supported until 2028-11-11."
		necessary = "By Fortinet's list, regular fixes for FortiOS 7.4 ended on 2027-05-11. Until 2028-11-11 it gets only the most necessary ones."
		ended     = "By Fortinet's list, support for FortiOS 7.4 ended on 2028-11-11. Since then Fortinet promises no more fixes, also none for security."
		later     = "can have a later date"
	)
	for _, c := range []struct{ version, now, fixes, until, note string }{
		{"v7.4.14", "2026-12-24T12:00:00Z", "2027-05-11", "2028-11-11", regular},
		{"v7.4.14", "2027-05-11T23:59:59Z", "2027-05-11", "2028-11-11", regular},
		{"v7.4.14", "2027-05-12T01:00:00+02:00", "2027-05-11", "2028-11-11", regular}, // still the 11th in UTC
		{"v7.4.14", "2027-05-12T00:00:00Z", "2027-05-11", "2028-11-11", necessary},
		{"v7.4.14", "2028-11-11T23:59:59Z", "2027-05-11", "2028-11-11", necessary},
		{"v7.4.14", "2028-11-12T00:00:00Z", "2027-05-11", "2028-11-11", ended},
		{"v7.2.12", "2026-12-24T12:00:00Z", "2025-03-31", "2026-09-30", "support for FortiOS 7.2 ended on 2026-09-30"},
		{"v8.0.0", "2026-12-24T12:00:00Z", "2029-04-21", "2030-10-21", "FortiOS 8.0 gets regular fixes"},
		{"v7.40.1", "2026-12-24T12:00:00Z", "not known", "not known", "no support dates for FortiOS 7.40."},
		{"v8.2.0", "2026-12-24T12:00:00Z", "not known", "not known", "no support dates for FortiOS 8.2."},
		{"7.4", "2026-12-24T12:00:00Z", "not known", "not known", "can't tell which FortiOS version"},
		{"", "2026-12-24T12:00:00Z", "not known", "not known", "can't tell which FortiOS version"},
	} {
		now, err := time.Parse(time.RFC3339, c.now)
		if err != nil {
			t.Fatal(err)
		}
		got := fortigate.SupportOf(c.version, now)
		if got.FixesUntil != c.fixes || got.Until != c.until || !strings.Contains(got.Note, c.note) || !strings.Contains(got.Note, "https://support.fortinet.com/rss/software.xml") {
			t.Errorf("%q on %s: %+v", c.version, c.now, got)
		}
		// Known dates come with what they don't say, and an end with its exceptions.
		for _, s := range []string{"read on 2026-12-24, and Fortinet can have changed them since", "The support for the model itself can end earlier, and the relay doesn't check that. Fortinet's list of models: https://support.fortinet.com/rss/hardware.xml ",
			"The relay also doesn't know whether a newer "} {
			if known := c.fixes != "not known"; strings.Contains(got.Note, s) != known || known && !strings.Contains(got.Note, " newer "+c.version[1:4]+" version is out.") {
				t.Errorf("%q on %s, %q: %s", c.version, c.now, s, got.Note)
			}
		}
		if past := c.note == necessary || strings.Contains(c.note, "ended on"); strings.Contains(got.Note, later) != past {
			t.Errorf("%q on %s, exceptions: %s", c.version, c.now, got.Note)
		}
	}
}

// The table has what Fortinet's list says. These lines are typed from the list, not from the code.
func TestSupportTable(t *testing.T) {
	t.Parallel()
	want := map[string][2]string{
		"8.0": {"2029-04-21", "2030-10-21"},
		"7.6": {"2028-07-25", "2030-01-25"},
		"7.4": {"2027-05-11", "2028-11-11"},
		"7.2": {"2025-03-31", "2026-09-30"},
		"7.0": {"2024-03-30", "2025-09-30"},
		"6.4": {"2023-03-31", "2024-09-30"},
		"6.2": {"2022-03-28", "2023-09-28"},
		"6.0": {"2021-03-29", "2022-09-29"},
	}
	if !maps.Equal(fortigate.SupportDates, want) {
		t.Errorf("%v, want %v", fortigate.SupportDates, want)
	}
}

// The status answer has the dates, by the clock of the relay, and the link arrives whole.
func TestStatusSaysHowLongTheVersionIsSupported(t *testing.T) {
	t.Parallel()
	conn, m := lab(t, time.Now())
	d, err := conn.Device("")
	if err != nil {
		t.Fatal(err)
	}
	fortigate.SetClientNowForTest(d, func() time.Time { return time.Date(2028, 1, 1, 0, 0, 0, 0, time.UTC) })
	for version, want := range map[string]string{
		"v7.4.14": `"regular_fixes_until":"2027-05-11","support_until":"2028-11-11","note":"By Fortinet's list, regular fixes for FortiOS 7.4 ended`,
		"v9.0.0":  `"regular_fixes_until":"not known","support_until":"not known"`,
		"":        `"regular_fixes_until":"not known","support_until":"not known"`,
	} {
		m.Version = version
		b := answer(t, conn, "get_device_status")
		if !strings.Contains(b, want) || !strings.Contains(b, "https://support.fortinet.com/rss/software.xml") {
			t.Errorf("%q: %s", version, b)
		}
	}
}

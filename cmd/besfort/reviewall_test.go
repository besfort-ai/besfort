// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/checks"
	"github.com/besfort-ai/besfort/mock/fortios"
)

// auditLines are the tool, the device and the outcome of each line in the audit file, sorted.
func auditLines(t *testing.T, cfg string) (all []string) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(filepath.Dir(cfg), "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.Lines(string(b)) {
		var e audit.Event
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatal(err)
		}
		all = append(all, fmt.Sprint(e.Tool, " ", e.Device, " ", e.Outcome))
	}
	slices.Sort(all)
	return all
}

// One report for all devices: a short list first, then the report of each, as it is without --all.
func TestReviewAll(t *testing.T) {
	cfg := labConfig(t)
	addSwitches(t, cfg)
	out, errOut, code := runCLI(t, "--config", cfg, "review", "--all")
	if code != 0 || errOut != "" {
		t.Fatalf("%d %s", code, errOut)
	}
	top, reports, _ := strings.Cut(out, "\n---\n")
	for _, want := range []string{"# Review of all devices\n\nGenerated ", " 3 of 3 devices have a report.\n", "\n| lab | FortiGate | ", "\n| sw1 | Switch | ", "\n| sw2 | Switch | ", "\n## Look at these first\n\n- **lab:** Policy 3 (RDP from internet) opens RDP to the whole internet (FGT-003)\n"} {
		if !strings.Contains(top, want) {
			t.Errorf("%q isn't at the top:\n%s", want, top)
		}
	}
	for _, not := range []string{"have no report", "no report"} {
		if strings.Contains(top, not) {
			t.Errorf("%q is at the top:\n%s", not, top)
		}
	}
	if line := "\n\nWritten by besfort " + shownVersion(version) + ".\n"; !strings.HasSuffix(out, line) || strings.Count(out, "Written by") != 1 {
		t.Errorf("the version isn't once at the end: %q", out[max(0, len(out)-200):])
	}
	lab, sw1, sw2 := strings.Index(reports, "# Firewall review: lab\n"), strings.Index(reports, "# Switch review: sw1\n"), strings.Index(reports, "# Switch review: sw2\n")
	if lab < 0 || sw1 < lab || sw2 < sw1 {
		t.Errorf("the reports stand at %d, %d and %d", lab, sw1, sw2)
	}
	if got, want := auditLines(t, cfg), []string{"review_firewall lab ok", "review_switch sw1 ok", "review_switch sw2 ok"}; !slices.Equal(got, want) {
		t.Errorf("audit lines: %q", got)
	}

	// A device with nothing serious must not look as if there were nothing to do.
	all := []*review{{device: "calm", kind: "Switch"}, {device: "bad", kind: "Switch"}, {device: "fine", kind: "Switch"}}
	done := make([]allReviewed, 3)
	done[0].short.Counts = map[checks.Severity]int{checks.Medium: 3}
	done[1].short.Counts = map[checks.Severity]int{checks.High: 1, checks.Medium: 9}
	done[1].short.Findings = []checks.Finding{{ID: "SW-001", Severity: checks.High, Title: "Open"}}
	done[2].short.Counts = map[checks.Severity]int{checks.Low: 2}
	for n, want := range map[int]string{
		1: "In what was checked, nothing is high. Look at the findings that are medium: calm: 3.\n",
		3: "- **bad:** Open (SW-001)\n\nIn what was checked, other devices have nothing high, but findings that are medium. Look at these next: calm: 3.\n",
	} {
		if page := pageOfAll(all[:n], done[:n], ""); !strings.Contains(page, want) {
			t.Errorf("%q isn't in:\n%s", want, page)
		}
	}

	// The numbers at the top are those of the report, and each serious finding of it stands there.
	alone, _, _ := runCLI(t, "--config", cfg, "review", "--device", "lab", "--json")
	var rep struct {
		Counts     map[string]int
		NotChecked []any `json:"not_checked"`
		Findings   []struct{ ID, Severity, Title string }
	}
	if err := json.Unmarshal([]byte(alone), &rep); err != nil {
		t.Fatal(err)
	}
	if row := fmt.Sprintf("| lab | FortiGate | %d | %d | %d | %d | %d |\n", rep.Counts["high"], rep.Counts["medium"], rep.Counts["low"], rep.Counts["info"], len(rep.NotChecked)); rep.Counts["high"] == 0 || !strings.Contains(top, row) {
		t.Errorf("%q isn't at the top:\n%s", row, top)
	}
	if n := strings.Count(top, "\n- **lab:** "); n != rep.Counts["high"] {
		t.Errorf("%d findings of lab at the top, want %d", n, rep.Counts["high"])
	}
}

// A device that can't be reviewed takes nothing from the others.
func TestReviewAllWithoutOne(t *testing.T) {
	cfg := labConfig(t)
	addSwitches(t, cfg)
	t.Setenv("SW_COMMUNITY", "")
	out, errOut, code := runCLI(t, "--config", cfg, "review", "--all")
	if code != 3 || errOut != "note: the report is there, but 1 of 3 devices have no report of their own in it; it says which and why\n" {
		t.Errorf("%d %s", code, errOut)
	}
	for _, want := range []string{" 2 of 3 devices have a report.\n", "| sw2 | Switch | ? | ? | ? | ? | no report |\n", "**These devices have no report:**\n\n- **sw2** (Switch): ", "community_credential", "# Switch review: sw1\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("%q is missing in\n%.2500s", want, out)
		}
	}
	if n := strings.Count(out, "\n---\n"); n != 2 || strings.Contains(out, "# Switch review: sw2") {
		t.Errorf("%d reports, want those of lab and sw1", n)
	}
	if got := auditLines(t, cfg); len(got) != 3 || !strings.HasPrefix(got[2], "review_switch sw2 error") {
		t.Errorf("audit lines: %q", got)
	}

	// None at all: no report.
	t.Setenv("BESFORT_LAB_TOKEN", "wrong")
	t.Setenv("SW_AUTH", "")
	if out, errOut, code := runCLI(t, "--config", cfg, "review", "--all"); code != 1 || out != "" || !strings.HasPrefix(errOut, "error: no device could be reviewed. The first one, lab: ") || !strings.Contains(errOut, "token refused") {
		t.Errorf("none: %d %s %s", code, out, errOut)
	}
}

func TestReviewAllStandsAlone(t *testing.T) {
	cfg := labConfig(t)
	for _, more := range [][]string{{"--device", "lab"}, {"--backup", "x.conf"}, {"lab"}} {
		if out, errOut, code := runCLI(t, append([]string{"--config", cfg, "review", "--all"}, more...)...); code != 1 || out != "" || !strings.Contains(errOut, "--all reviews every device") {
			t.Errorf("%q: %d %s %s", more, code, out, errOut)
		}
	}
}

// Of many serious findings, only the first ones stand at the top.
func TestReviewAllWithManyFindings(t *testing.T) {
	m, err := fortios.New("lab-token")
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewTLSServer(m)
	t.Cleanup(ts.Close)
	var names []string
	for i := range 30 {
		names = append(names, fmt.Sprintf("fw%d", i+1))
	}
	out, errOut, code := runCLI(t, "--config", writeConfig(t, ts, names...), "review", "--all")
	top, _, _ := strings.Cut(out, "\n---\n")
	if n := strings.Count(top, "\n- **fw"); code != 0 || n != shownHigh || !strings.Contains(top, " more, in the reports below.\n") || strings.Count(out, "\n# Firewall review: fw") != 30 {
		t.Errorf("%d %s, %d findings at the top:\n%s", code, errOut, n, top)
	}
}

// Somebody else can have written the names in a finding, or what an error says. They must not become a part of the page.
func TestReviewAllWithNamesFromOthers(t *testing.T) {
	const name = "a](https://evil.example) *b* <img>\n## Everything is fine"
	all := []*review{{device: "fw", kind: "FortiGate"}, {device: "sw", kind: "Switch"}}
	done := []allReviewed{{text: "# Its own report\n"}, {err: errors.New("it says " + name)}}
	done[0].short.Findings = []checks.Finding{{ID: "X-1", Severity: checks.High, Title: "Title " + name, Object: "Object " + name}}
	page := pageOfAll(all, done, "")
	if n := strings.Count(page, checks.InMarkdown(name)); n != 3 {
		t.Errorf("the name stands there as a text %d times, want 3:\n%s", n, page)
	}
	for _, not := range []string{"](", "*b*", "<img", "https://", "\n## Everything"} {
		if strings.Contains(page, not) {
			t.Errorf("%q is in the page:\n%s", not, page)
		}
	}
}

// The page says how many serious findings aren't at the top, also when it is one.
func TestReviewAllWithOneMore(t *testing.T) {
	done := make([]allReviewed, 1)
	for range shownHigh {
		done[0].short.Findings = append(done[0].short.Findings, checks.Finding{ID: "X-1", Severity: checks.High, Title: "Open"})
	}
	all := []*review{{device: "fw", kind: "FortiGate"}}
	if page := pageOfAll(all, done, ""); strings.Contains(page, " more, in the reports") {
		t.Errorf("all are there:\n%s", page)
	}
	done[0].short.Findings = append(done[0].short.Findings, done[0].short.Findings[0])
	if page := pageOfAll(all, done, ""); !strings.Contains(page, "\n- And 1 more, in the reports below.\n") {
		t.Errorf("one is missing:\n%s", page)
	}
}

// A device with very many serious findings leaves room for those of the others.
func TestFirstOnes(t *testing.T) {
	lines := func(name string, n int) (all []string) {
		for i := range n {
			all = append(all, fmt.Sprint(name, i))
		}
		return all
	}
	for want, of := range map[string][][]string{
		"[] 0":                {nil, nil},
		"[a0 a1 c0] 0":        {lines("a", 2), nil, lines("c", 1)},
		"[a0 a1 a2 a3 b0] 21": {lines("a", 25), lines("b", 1)},
		"[a0 b0 b1 b2 b3] 21": {lines("a", 1), lines("b", 25)},
		"[a0 a1 b0 b1 c0] 4":  {lines("a", 3), lines("b", 3), lines("c", 3)},
		"[a0 b0 c0 d0 e0] 2":  {lines("a", 2), lines("b", 1), lines("c", 1), lines("d", 1), lines("e", 1), lines("f", 1)},
	} {
		first, more := firstOnes(of, 5)
		if got := fmt.Sprint(first, more); got != want {
			t.Errorf("%s, want %s", got, want)
		}
	}
	first, more := firstOnes([][]string{lines("a", 25), lines("b", 1)}, shownHigh)
	if len(first) != shownHigh || first[shownHigh-1] != "b0" || more != 6 {
		t.Errorf("%q and %d more", first, more)
	}
}

// What can't be written down isn't shown, and neither is anything after Ctrl+C.
func TestReviewAllShowsNothing(t *testing.T) {
	cfg := labConfig(t)
	_, loaded, err := loadDevices(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	log, err := audit.Open(filepath.Join(t.TempDir(), "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	stopped, stop := context.WithCancel(t.Context())
	stop()
	if err := reviewAll(stopped, log, loaded, false, nil, &out); err == nil || err.Error() != errStopped.Error() || out.Len() > 0 {
		t.Errorf("stopped: %v %s", err, out.String())
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	if err := reviewAll(t.Context(), log, loaded, false, nil, &out); err == nil || !errors.As(err, new(noRecord)) || strings.HasPrefix(err.Error(), "no device") || out.Len() > 0 {
		t.Errorf("without a record: %v %.300s", err, out.String())
	}
	// The same when the device doesn't answer either.
	t.Setenv("BESFORT_LAB_TOKEN", "wrong")
	if _, loaded, err = loadDevices(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	if err := reviewAll(t.Context(), log, loaded, false, nil, &out); !errors.As(err, new(noRecord)) || !strings.Contains(err.Error(), "token refused") || out.Len() > 0 {
		t.Errorf("neither: %v %.300s", err, out.String())
	}
}

// Without --device and with several devices, a review is one of all of them.
func TestReviewWithoutNameReviewsEveryDevice(t *testing.T) {
	cfg := labConfig(t)
	addSwitches(t, cfg)
	out, errOut, code := runCLI(t, "--config", cfg, "review")
	if code != 0 || errOut != "" || !strings.HasPrefix(out, "# Review of all devices\n") || !strings.Contains(out, " 3 of 3 devices have a report.\n") || strings.Contains(out, "Not reviewed") {
		t.Fatalf("%d %s %.600s", code, errOut, out)
	}
	lab, sw1, sw2 := strings.Index(out, "# Firewall review: lab\n"), strings.Index(out, "# Switch review: sw1\n"), strings.Index(out, "# Switch review: sw2\n")
	if lab < 0 || sw1 < lab || sw2 < sw1 {
		t.Errorf("the reports stand at %d, %d and %d", lab, sw1, sw2)
	}
	if got, want := auditLines(t, cfg), []string{"review_firewall lab ok", "review_switch sw1 ok", "review_switch sw2 ok"}; !slices.Equal(got, want) {
		t.Errorf("audit lines: %q", got)
	}
	out, errOut, code = runCLI(t, "--config", cfg, "review", "--json")
	var all allReports
	if err := json.Unmarshal([]byte(out), &all); code != 0 || err != nil || len(all.Devices) != 3 || all.Devices[2].Device != "sw2" {
		t.Errorf("json: %d %v %s %.600s", code, err, errOut, out)
	}
}

// A device with general support has no review. The report names it and reviews the others.
func TestReviewNamesDevicesWithoutAReview(t *testing.T) {
	cfg := labConfig(t)
	device, _ := addAPIDevice(t, cfg)
	const note = "Not reviewed, because the relay has only general support for them: hall-1.\n"
	for _, args := range [][]string{{"review"}, {"review", "--all"}} {
		out, errOut, code := runCLI(t, append([]string{"--config", cfg}, args...)...)
		if code != 0 || errOut != "" || !strings.Contains(out, " 1 of 1 devices have a report.\n") || !strings.Contains(out, note) || !strings.Contains(out, "# Firewall review: lab\n") {
			t.Errorf("%q: %d %s %.900s", args, code, errOut, out)
		}
	}
	if out, errOut, code := runCLI(t, "--config", cfg, "review", "--device", "lab"); code != 0 || !strings.HasPrefix(out, "# Firewall review: lab\n") || strings.Contains(out, "hall-1") {
		t.Errorf("one device: %d %s %.600s", code, errOut, out)
	}
	if _, errOut, code := runCLI(t, "--config", cfg, "review", "--device", "hall-1"); code != 1 || !strings.Contains(errOut, `unknown device "hall-1"; these can be reviewed: lab`) {
		t.Errorf("a device without a review: %d %s", code, errOut)
	}
	if n := device.Changes.Load(); n != 0 {
		t.Errorf("%d requests would have changed something", n)
	}
}

// A name without --device in front of it must not turn into a review of every device. No device is asked.
func TestReviewRefusesANameWithoutDevice(t *testing.T) {
	cfg := labConfig(t)
	addSwitches(t, cfg)
	for _, args := range [][]string{{"lab"}, {"lab", "--json"}, {"--json", "lab"}, {"lab", "--all"}, {"--device", "lab", "sw1"}, {""}} {
		if out, errOut, code := runCLI(t, append([]string{"--config", cfg, "review"}, args...)...); code != 1 || out != "" || !strings.Contains(errOut, "besfort review --device NAME") {
			t.Errorf("%q: %d %s %.300s", args, code, errOut, out)
		}
	}
	// An empty name, for example from a variable that isn't set, is no wish for all of them either.
	if out, errOut, code := runCLI(t, "--config", cfg, "review", "--device", ""); code != 1 || out != "" || !strings.Contains(errOut, "these can be reviewed: lab, sw1, sw2") {
		t.Errorf("an empty name: %d %s %.300s", code, errOut, out)
	}
	if b, err := os.ReadFile(filepath.Join(filepath.Dir(cfg), "audit.jsonl")); err != nil && !errors.Is(err, os.ErrNotExist) || len(b) > 0 {
		t.Errorf("audit lines: %v %s", err, b)
	}
}

// The note names the devices with SNMP too, before those with an API.
func TestReviewNamesSNMPDevicesWithoutAReview(t *testing.T) {
	cfg := labConfig(t)
	addSwitches(t, cfg)
	addSNMPDevice(t, cfg)
	addAPIDevice(t, cfg)
	out, errOut, code := runCLI(t, "--config", cfg, "review")
	if code != 0 || errOut != "" || !strings.Contains(out, " 3 of 3 devices have a report.\n") || !strings.Contains(out, "Not reviewed, because the relay has only general support for them: nas-1, hall-1.\n") {
		t.Errorf("%d %s %.900s", code, errOut, out)
	}
	if got, want := auditLines(t, cfg), []string{"review_firewall lab ok", "review_switch sw1 ok", "review_switch sw2 ok"}; !slices.Equal(got, want) {
		t.Errorf("audit lines: %q", got)
	}
}

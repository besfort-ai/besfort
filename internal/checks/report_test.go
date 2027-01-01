// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package checks_test

import (
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/internal/checks"
)

// The whole text of a report. The reason and the advice of a check stand once, after its last finding.
func TestReport(t *testing.T) {
	first, second := &checks.Check{ID: "X-1", Reason: "Reason one.", Fix: "Fix one."}, &checks.Check{ID: "X-2", Reason: "Reason two.", Fix: "Fix two."}
	report := checks.Report{
		Heading: "# Review: lab", Counts: map[string]int{"high": 1, "medium": 2, "low": 3, "info": 4},
		NotChecked: []checks.Gap{{ID: "X-3", Title: "A check", Reason: "No right."}}, Checks: []*checks.Check{first, second}, Notes: []string{"A note.", "Another one."},
		Findings: []checks.Finding{{ID: "X-1", Severity: checks.High, Title: "One", Detail: "It is one."}, {ID: "X-1", Severity: checks.Medium, Title: "Two", Detail: "It is two."}, {ID: "X-2", Severity: checks.Low, Title: "Three", Detail: "It is three."}},
	}
	const table = "# Review: lab\n\n| High | Medium | Low | Info |\n|---|---|---|---|\n| 1 | 2 | 3 | 4 |\n\n"
	const notes = "## Notes\n\n- A note.\n- Another one.\n"
	if got, want := report.Markdown(), table+"## Could not be checked, or only in part\n\n- X-3, A check: No right.\n\n"+
		"## [HIGH] One (X-1)\n\nIt is one.\n\n## [MEDIUM] Two (X-1)\n\nIt is two.\n\nWhy it matters: Reason one.\n\nWhat to do: Fix one.\n\n"+
		"## [LOW] Three (X-2)\n\nIt is three.\n\nWhy it matters: Reason two.\n\nWhat to do: Fix two.\n\n"+notes; got != want {
		t.Errorf("the report is\n%s\nand not\n%s", got, want)
	}
	report.NotChecked, report.Findings = nil, nil
	if got := report.Markdown(); got != table+"No findings.\n\n"+notes {
		t.Errorf("without findings it is\n%s", got)
	}
}

// A name from a device stays a name, wherever it stands.
func TestReportShowsNamesAsText(t *testing.T) {
	const name = "a](https://example.com)<b>\n## [HIGH] Made up"
	got := checks.Report{
		Heading:    "# Review of " + checks.InMarkdown("0 "+name),
		NotChecked: []checks.Gap{{ID: "X-1", Title: "A check", Reason: "1 " + name}},
		Findings:   []checks.Finding{{ID: "X-1", Severity: checks.Low, Title: "2 " + name, Detail: "3 " + name}},
		Notes:      []string{"4 " + name},
	}.Markdown()
	for _, n := range []string{"0", "1", "2", "3", "4"} {
		if !strings.Contains(got, n+" a]&#40;https:/&#47;example.com)&lt;b> ## [HIGH] Made up") {
			t.Errorf("text %s:\n%s", n, got)
		}
	}
	if strings.Contains(got, "\n## [HIGH]") {
		t.Errorf("a name looks like a finding:\n%s", got)
	}
}

// In a report, each name shows as it is on the device.
func TestInMarkdown(t *testing.T) {
	for in, want := range map[string]string{
		"Web_ports_2 for Büro_Süd": "Web_ports_2 for Büro_Süd",
		"R&D, AT&T & 10.0.0.0/8":   "R&D, AT&T & 10.0.0.0/8",
		"_old_":                    "&#95;old&#95;",
		"a_ _b a__b":               "a&#95; &#95;b a&#95;&#95;b",
		"a*b*c d~e~f":              "a&#42;b&#42;c d&#126;e&#126;f",
		"*all* ~~off~~":            "&#42;all&#42; &#126;&#126;off&#126;&#126;",
		"`x` CORP\\admin_2 \\o/":   "&#96;x&#96; CORP\\admin_2 \\o/",
		`a\_b \\c d\`:              `a&#92;&#95;b &#92;\c d&#92;`,
		"&#65; &#x41; &lt; R&D;":   "&#38;#65; &#38;#x41; &#38;lt; R&#38;D;",
		"[a](b) [a] (b) <i>":       "[a]&#40;b) [a] (b) &lt;i>",
		"https://a.example/_x HTTP://b www.c_ Www.d": "https:/&#47;a.example/&#95;x HTTP:/&#47;b www&#46;c&#95; Www&#46;d",
		"b_www.e www-1 a:/b //c":                     "b_www&#46;e www-1 a:/b //c",
		"a\r\nb\nc\rd\u2028e":                        "a b c d e",
	} {
		if got := checks.InMarkdown(in); got != want {
			t.Errorf("%q is %q and not %q", in, got, want)
		}
	}
}

// A UNC path reads the same in a terminal and where Markdown is shown: as it is, in a code span.
func TestInMarkdownUNCPaths(t *testing.T) {
	for in, want := range map[string]string{
		`\\fileserver\share`:                             "`\\\\fileserver\\share`",
		`Jobs write to \\fileserver\share.`:              "Jobs write to `\\\\fileserver\\share`.",
		`(\\nas\c$\Büro_1\), \\nas\www.old`:              "(`\\\\nas\\c$\\Büro_1\\`), `\\\\nas\\www.old`",
		`\\nas\a<b> \\nas\x|y \\nas\q` + "`z":            "`\\\\nas\\a`&lt;b> `\\\\nas\\x`|y `\\\\nas\\q`&#96;z",
		`\\nas\share\Backup(1)`:                          "`\\\\nas\\share\\Backup(1)`",
		`(\\nas\share\Backup(1))`:                        "(`\\\\nas\\share\\Backup(1)`)",
		`(see \\nas\share\Backup(1).), \\nas\a(b)\c).`:   "(see `\\\\nas\\share\\Backup(1)`.), `\\\\nas\\a(b)\\c`).",
		`[\\nas\share], {\\nas\share}, ([\\nas\share]).`: "[`\\\\nas\\share`], {`\\\\nas\\share`}, ([`\\\\nas\\share`]).",
		`[\\nas\share\Backup[1]] {\\nas\share\{a}}`:      "[`\\\\nas\\share\\Backup[1]`] {`\\\\nas\\share\\{a}`}",
		`“\\nas\share”, „\\nas\share“, ‘\\nas\share’`:    "“`\\\\nas\\share`”, „`\\\\nas\\share`“, ‘`\\\\nas\\share`’",
		`«\\nas\share», »\\nas\share«, ‹\\nas\share›`:    "«`\\\\nas\\share`», »`\\\\nas\\share`«, ‹`\\\\nas\\share`›",
		`a\\b\c and C:\\temp\\x are not such paths`:      "a&#92;\\b\\c and C:&#92;\\temp&#92;\\x are not such paths",
	} {
		if got := checks.InMarkdown(in); got != want {
			t.Errorf("%q is %q and not %q", in, got, want)
		}
	}
}

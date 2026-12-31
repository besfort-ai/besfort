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
	"github.com/besfort-ai/besfort/internal/connectortest"
)

// passwords is what a report says about the password policy: the title of the finding, or why it
// could not be checked.
func passwords(t *testing.T, rep *fortigate.Report) (title, gap string) {
	t.Helper()
	for _, f := range rep.Findings {
		if f.ID == "FGT-012" {
			if title != "" || f.Severity != "low" || f.Object != "password policy" || f.Rule != "no_rules_for_admins" || f.PolicyID != 0 || f.Interface != "" {
				t.Errorf("a finding %+v", f)
			}
			title = f.Title
		}
	}
	for _, g := range rep.NotChecked {
		if g.ID == "FGT-012" {
			gap = g.Reason
		}
	}
	return title, gap
}

const (
	noRules    = "The FortiGate has no rules for the passwords of its admins"
	notForThem = "The password policy doesn't count for the admins"
)

func TestPasswordRules(t *testing.T) {
	t.Parallel()
	for policy, want := range map[string]struct{ title, gap string }{
		`{"status":"enable","apply-to":"admin-password"}`:                      {},
		`{"status":"enable","apply-to":"admin-password ipsec-preshared-key"}`:  {},
		`{"status":"enable","apply-to":"ipsec-preshared-key admin-password "}`: {},
		`{"status":"disable","apply-to":"admin-password"}`:                     {title: noRules},
		`{"status":"disable"}`:                                     {title: noRules},
		`{"status":"enable","apply-to":"ipsec-preshared-key"}`:     {title: notForThem},
		`{"status":"enable","apply-to":""}`:                        {gap: "doesn't know for which passwords"},
		`{"status":"enable","apply-to":"ipsec-preshared-key new"}`: {gap: "doesn't know for which passwords"},
		`{"status":"enable"}`:                                      {gap: "left out for which passwords"},
		`{"status":"hunter2","apply-to":"admin-password"}`:         {gap: "doesn't know this state"},
		`{"apply-to":"admin-password"}`:                            {gap: "left out whether"},
		`{}`:                                                       {gap: "left out whether"},
		`{"status":1}`:                                             {gap: "could not be read"},
		`[]`:                                                       {gap: "could not be read"},
	} {
		conn, m := lab(t, time.Now())
		before := len(reviewed(t, conn).Findings)
		if err := m.SetResults(fortigate.PathAdminRules, json.RawMessage(policy)); err != nil {
			t.Fatal(err)
		}
		rep := reviewed(t, conn)
		title, gap := passwords(t, rep)
		if title != want.title || (gap == "") != (want.gap == "") || !strings.Contains(gap, want.gap) || strings.Contains(gap, "hunter2") {
			t.Errorf("%s: %q, not checked: %q, want %+v", policy, title, gap, want)
		}
		if more := len(rep.Findings) - before; more != 0 && title == "" || more != 1 && title != "" {
			t.Errorf("%s: %d findings more", policy, more)
		}
		if strings.Contains(strings.Join(rep.Notes, " "), "The password policy could not be read") != strings.Contains(want.gap, "could not") {
			t.Errorf("%s: %q", policy, rep.Notes)
		}
	}
}

func reviewed(t *testing.T, conn *fortigate.Connector) *fortigate.Report {
	t.Helper()
	d, _ := conn.Device("")
	rep, err := conn.Review(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}
	connectortest.Summary(t, rep)
	return rep
}

// Without the right, the rest of the review goes on. A FortiGate without policies has admins too.
func TestPasswordRulesAlone(t *testing.T) {
	t.Parallel()
	conn, m := lab(t, time.Now())
	m.Hidden[fortigate.PathAdminRules] = true
	rep := reviewed(t, conn)
	if title, gap := passwords(t, rep); title != "" || !strings.Contains(gap, "could not be read") || len(rep.Findings) < 5 || !strings.Contains(strings.Join(rep.Notes, " "), "HTTP 403") {
		t.Errorf("%q, %q, %d findings, %q", title, gap, len(rep.Findings), rep.Notes)
	}

	conn, m = lab(t, time.Now())
	if err := m.SetResults(fortigate.PathAdminRules, map[string]any{"status": "disable", "q_limited_permission": true}); err != nil {
		t.Fatal(err)
	}
	rep = reviewed(t, conn)
	if title, gap := passwords(t, rep); title != "" || !strings.Contains(gap, "could not be read") || !strings.Contains(strings.Join(rep.Notes, " "), "may not read System.") {
		t.Errorf("wrong values: %q, %q, %q", title, gap, rep.Notes)
	}

	conn, m = lab(t, time.Now())
	if err := m.SetResults(fortigate.PathPolicies, []any{}); err != nil {
		t.Fatal(err)
	}
	if title, gap := passwords(t, reviewed(t, conn)); title != "" || gap != "" {
		t.Errorf("no policies: %q, %q", title, gap)
	}

	conn, m = lab(t, time.Now())
	m.LeaveOut = map[string][]string{fortigate.PathPolicies: {"status"}}
	if title, gap := passwords(t, reviewed(t, conn)); title != "" || gap != "" {
		t.Errorf("no status of a policy: %q, %q", title, gap)
	}
	if title, gap := passwords(t, fortigate.Review(fortigate.ReviewInput{})); title != "" || !strings.Contains(gap, "was not read") {
		t.Errorf("not asked: %q, %q", title, gap)
	}
}

// A backup leaves out what is at its default, and that is another one since 7.6.5.
func TestPasswordRulesInABackup(t *testing.T) {
	t.Parallel()
	const rest = "config system interface\nedit \"wan1\"\nset role wan\nnext\nend\nconfig firewall policy\nedit 1\nnext\nend\n"
	const one = "#global_vdom=0:vd_name=root\n"
	policy := func(lines string) string { return "config system password-policy\n" + lines + "end\n" }
	for _, x := range []struct{ version, comment, part, title, gap string }{
		{"7.4.14", "", "", noRules, ""},
		{"7.6.4", "", "", noRules, ""},
		{"7.6.5", "", "", "", ""},
		{"7.10.1", "", "", "", ""},
		{"8.0.0", "", "", "", ""},
		{"7.4.14", "", policy(""), noRules, ""},
		{"7.4.14", "", policy("set minimum-length 12\n"), noRules, ""},
		{"7.4.14", "", policy("set status enable\nset minimum-length 12\n"), "", ""},
		{"7.4.14", "", policy("set status enable\nset apply-to ipsec-preshared-key\n"), notForThem, ""},
		{"7.4.14", "", policy("set status enable\nset apply-to admin-password ipsec-preshared-key\n"), "", ""},
		{"7.4.14", "", policy("set status enable\nunset status\n"), noRules, ""},
		{"8.0.0", "", policy("set status disable\n"), noRules, ""},
		{"8.0.0", "", policy("set status disable\nunset status\n"), "", ""},
		{"7.4.14", "", "config system other\nset status enable\nend\n", noRules, ""},
		{"7.4.14", "", policy("config other\nset status enable\nend\n"), noRules, ""},
		{"7.4.14", one, "", "", "could not be read"},
	} {
		head := strings.Replace(backupHead, "7.4.14", x.version, 1)
		if x.comment != "" {
			head = strings.Replace(head, "vdom=0", "vdom=1", 1) + x.comment
		}
		rep, err := reviewBackup(t, head+x.part+rest)
		if err != nil {
			t.Errorf("%s %q: %v", x.version, x.part, err)
			continue
		}
		if title, gap := passwords(t, rep); title != x.title || (gap == "") != (x.gap == "") || !strings.Contains(gap, x.gap) {
			t.Errorf("%s %q: %q, not checked: %q", x.version, x.part, title, gap)
		}
		if x.comment != "" && !slices.ContainsFunc(rep.Notes, func(n string) bool { return strings.Contains(n, "backup of a single VDOM") }) {
			t.Errorf("one VDOM: %q", rep.Notes)
		}
	}
	// What no FortiGate writes there.
	for _, lines := range []string{"set Status enable\n", "set status " + strings.Repeat("x", 5000) + "\n"} {
		if _, err := reviewBackup(t, backupHead+policy(lines)+rest); err == nil {
			t.Errorf("%.40q was read", lines)
		}
	}
}

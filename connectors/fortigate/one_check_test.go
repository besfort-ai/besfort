// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate_test

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/connectors/fortigate"
	"github.com/besfort-ai/besfort/internal/devicetls"
	"github.com/besfort-ai/besfort/mock/fortios"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

// Somebody can ask for one kind of finding, and thousands of policies nobody can judge don't fill every page.
func TestReviewOneCheck(t *testing.T) {
	t.Parallel()
	const policies = 300
	conn, m := lab(t, time.Now())
	hits := fortios.GeneratePolicyHits(policies)
	raw, err := json.Marshal(hits)
	if err != nil {
		t.Fatal(err)
	}
	var counted []map[string]any
	if err := json.Unmarshal(raw, &counted); err != nil {
		t.Fatal(err)
	}
	for i := range counted { // traffic, but no new connection: nobody can say whether the policy is still used
		counted[i]["hit_count"], counted[i]["bytes"] = 0, 1000
	}
	generated := fortios.GeneratePolicies(policies)
	for _, p := range generated { // to the internet, and the profiles see only which server it is
		p["dstintf"], p["utm-status"], p["av-profile"], p["ssl-ssh-profile"] = []map[string]string{{"name": "port1"}}, "enable", "default", "certificate-inspection"
	}
	if err := errors.Join(m.SetResults(fortigate.PathPolicies, generated), m.SetResults(fortigate.PathPolicyHits, counted)); err != nil {
		t.Fatal(err)
	}
	ask := func(args string) (*fortigate.ReviewPage, error) {
		out, err := toolByName(t, conn, "review_firewall").Call(t.Context(), json.RawMessage(args))
		if err != nil {
			return nil, err
		}
		return out.(*fortigate.ReviewPage), nil
	}
	whole, err := ask(`{"limit":200}`)
	if err != nil {
		t.Fatal(err)
	}
	d, _ := conn.Device("")
	report, err := conn.Review(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}
	total := 0
	for _, c := range fortigate.Checks.Checks {
		one, err := ask(`{"limit":200,"check":" ` + strings.ToLower(c.ID) + `"}`)
		if err != nil {
			t.Fatal(c.ID, err)
		}
		total += one.Total
		for _, f := range one.Findings {
			if f.ID != c.ID {
				t.Errorf("%s: a finding of %s", c.ID, f.ID)
			}
		}
		if len(one.Checks) != 1 || one.Checks[0].ID != c.ID || !maps.Equal(one.Counts, whole.Counts) || !maps.Equal(one.CountsByRule, whole.CountsByRule) || one.More != (one.Total > 200) {
			t.Errorf("%s: %d checks, counts %v, total %d, more %v", c.ID, len(one.Checks), one.Counts, one.Total, one.More)
		}
		var want []fortigate.Gap
		for _, g := range report.NotChecked {
			if g.ID == c.ID {
				want = append(want, g)
			}
		}
		if len(want) != len(one.NotChecked) || len(want) == 1 && want[0] != one.NotChecked[0] || one.NotChecked == nil {
			t.Errorf("%s: not checked %v, want %v", c.ID, one.NotChecked, want)
		}
	}
	if total != whole.Total || total == 0 {
		t.Errorf("%d findings one by one, and %d together", total, whole.Total)
	}

	long := false
	for i, g := range whole.NotChecked {
		if all := report.NotChecked[i].Reason; strings.Contains(all, ", 298, 299, 300") {
			long = true
			if !strings.Contains(g.Reason, ", 19, 20 and 280 more") || strings.Contains(g.Reason, "21") || !strings.HasSuffix(g.Reason, " The command besfort review names all of them, and so does this review with check "+g.ID+".") {
				t.Errorf("%s: %s", g.ID, g.Reason)
			}
		} else if g.Reason != all {
			t.Errorf("%s: %q became %q", g.ID, all, g.Reason)
		}
	}
	if !long {
		t.Errorf("no long list: %v", report.NotChecked)
	}
	if _, err := report.Page(0, 10, ""); err != nil { // a page leaves the report as it is
		t.Fatal(err)
	}
	i := slices.IndexFunc(report.Notes, func(n string) bool { return strings.Contains(n, ", 298, 299, 300 the security profiles") })
	if i < 0 || len(whole.Notes) != len(report.Notes) || !strings.Contains(whole.Notes[i], ", 19, 20 and 280 more the security profiles") || !strings.HasSuffix(whole.Notes[i], " The command besfort review names all of them.") {
		t.Errorf("the notes %q became %q", report.Notes, whole.Notes)
	}
	if text := report.Markdown(); strings.Count(text, ", 298, 299, 300") < 2 {
		t.Error("besfort review leaves some out")
	}
	if _, err := ask(`{"check":"OPN-001"}`); err == nil || !strings.Contains(err.Error(), "no check with this ID. It has FGT-001, ") || strings.Contains(err.Error(), "OPN") {
		t.Errorf("a check of something else: %v", err)
	}
}

// Policy 3 opens RDP and has no protection either, but FGT-011 leaves it to FGT-003. An answer about FGT-011 alone says so.
func TestOneCheckNamesThoseThatComeFirst(t *testing.T) {
	t.Parallel()
	conn, _ := lab(t, time.Now())
	ask := func(args string) *fortigate.ReviewPage {
		t.Helper()
		out, err := toolByName(t, conn, "review_firewall").Call(sdk.WithFingerprint(t.Context(), []byte("one")), json.RawMessage(args))
		if err != nil {
			t.Fatal(err)
		}
		return out.(*fortigate.ReviewPage)
	}
	whole := ask(`{"limit":200}`)
	for id, first := range map[string]string{"FGT-011": "FGT-001 and FGT-003", "FGT-007": "FGT-006", "FGT-008": "FGT-006", "FGT-004": "", "FGT-006": ""} {
		r := ask(`{"check":"` + id + `"}`)
		if len(r.Notes) != len(whole.Notes)+1 || !strings.HasPrefix(r.Notes[0], "Only the findings of "+id+" are here. ") {
			t.Fatalf("%s: %q", id, r.Notes)
		}
		if !strings.HasSuffix(r.Notes[0], "Ask for "+first+" too.") && first != "" || first == "" && strings.Contains(r.Notes[0], "leaves out") {
			t.Errorf("%s: %s", id, r.Notes[0])
		}
	}
	if r := ask(`{"check":"FGT-011"}`); r.Total != 0 || len(r.NotChecked) != 0 {
		t.Errorf("the simulated FortiGate has more to say about FGT-011 now: %+v", r)
	}
	// Pages and what a server asks for work as in the whole review.
	const id = "FGT-004"
	var want []fortigate.Finding
	for _, f := range whole.Findings {
		if f.ID == id {
			want = append(want, f)
		}
	}
	r := ask(`{"check":"FGT-004","offset":1,"limit":1}`)
	if len(want) < 2 || r.Total != len(want) || r.More != (len(want) > 2) || len(r.Findings) != 1 || r.Findings[0].Title != want[1].Title || len(r.Findings[0].Objects) == 0 || !maps.Equal(r.Findings[0].Objects, want[1].Objects) {
		t.Errorf("%s: %d of %d, more %v: %+v, want %+v", id, len(r.Findings), r.Total, r.More, r.Findings, want)
	}
}

// The answer for a check that doesn't exist needs nothing from the FortiGate, and a review asks it 11 times.
func TestUnknownCheckAsksNothing(t *testing.T) {
	t.Parallel()
	m, _, _ := newLab(t)
	var asked atomic.Int64
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { asked.Add(1); m.ServeHTTP(w, r) }))
	t.Cleanup(ts.Close)
	sum := sha256.Sum256(ts.Certificate().Raw)
	conn, err := fortigate.New(newClient(t, ts.URL, devicetls.FormatPin(sum[:]), token))
	if err != nil {
		t.Fatal(err)
	}
	for args, some := range map[string]bool{`{"check":"FGT-999"}`: false, `{"check":"FGT-006"}`: true} {
		asked.Store(0)
		if _, err := toolByName(t, conn, "review_firewall").Call(t.Context(), json.RawMessage(args)); (err == nil) != some || (asked.Load() > 0) != some {
			t.Errorf("%s: asked %d times, %v", args, asked.Load(), err)
		}
	}
}

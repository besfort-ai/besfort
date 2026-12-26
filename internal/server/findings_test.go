package server

import (
	"context"
	"crypto/md5"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/besfort-ai/relay/pkg/link"

	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/findings"
	"github.com/besfort-ai/besfort/internal/store"
)

// withoutList reads the accepted findings, but not the list of a device while off is set.
type withoutList struct {
	Findings
	off atomic.Bool
}

func (w *withoutList) List(ctx context.Context, tenantID, device string) ([]findings.Listed, error) {
	if w.off.Load() {
		return nil, errors.New("away")
	}
	return w.Findings.List(ctx, tenantID, device)
}

func TestAcceptAFinding(t *testing.T) {
	p := newPortal(t)
	p.startRelays(t)
	stored := &withoutList{Findings: p.srv.findings}
	p.srv.WithFindings(stored)
	bob := p.viewer(t)
	id, key, err := link.Enroll(t.Context(), p.url, link.Network{}, p.code(t, p.alice), "office")
	if err != nil {
		t.Fatal(err)
	}
	rule := func(n int, print string) string {
		return fmt.Sprintf(`{"id":"any-any","severity":"high","title":"Rule %d lets <b>all</b> in","detail":"d%d","objects":{"rule %d":"%x"}}`, n, n, n, md5.Sum([]byte(print)))
	}
	list := make(chan string, 1)
	r := &link.Relay{Server: p.url, ID: id, Key: key, Version: "v1",
		Tools: []link.Tool{{Name: "review_firewall", Access: link.ReadOnly, InputSchema: json.RawMessage(`{"type":"object"}`)}},
		Run: func(ctx context.Context, c link.Call) link.Result {
			if !c.Objects {
				return link.Result{Texts: []string{"nobody asked what the findings are about"}, Failed: true}
			}
			return link.Result{Texts: []string{`{"policies_reviewed":2,"counts":{"high":3},"total":3,"notes":["n"],"findings":[` + <-list + `]}`}}
		},
		Devices: func(context.Context) []link.Device {
			return []link.Device{{Name: "fw", Type: "FortiGate", Reachable: true, Since: time.Now()}}
		}}
	connected, disconnect := context.WithCancel(t.Context())
	defer disconnect()
	go func() { _ = r.Connect(connected) }()
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if _, page := p.get(t, &bob, "/devices"); strings.Contains(page, "Review this firewall") {
			break
		} else if time.Now().After(end) {
			t.Fatal(page)
		}
	}
	// open is the part with the open findings, done the part with the accepted ones.
	review := func(u store.User, all ...string) (open, done string) {
		t.Helper()
		list <- strings.Join(all, ",")
		status, page := p.review(t, t.Context(), u, "device=fw")
		open, done, _ = strings.Cut(page, `id="findings-accepted"`)
		if status != 200 || !strings.Contains(open, "3 findings") {
			t.Fatalf("%d %s", status, page)
		}
		return open, done
	}
	send := func(u store.User, path string, form url.Values, part bool) (int, string) {
		t.Helper()
		req, _ := http.NewRequestWithContext(t.Context(), "POST", p.url+path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if part {
			req.Header.Set("HX-Request", "true")
		}
		req.AddCookie(p.cookies[u.ID])
		res, err := client(t, false).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return res.StatusCode, res.Header.Get("Location") + body(t, res)
	}
	old := `{"id":"old","severity":"low","title":"From an older relay","detail":"d"}`
	open, done := review(p.alice, rule(1, "x"), rule(2, "y"), old)
	if strings.Count(open, "Accept this finding") != 2 || done != "" {
		t.Errorf("only a finding with its objects can be accepted: %s", open)
	}
	noted := `{"id":"noted","severity":"low","title":"No fingerprint","detail":"d","objects":{"interface pass-through":"[removed by relay: secret]"}}`
	if open, _ := review(p.alice, rule(1, "x"), rule(2, "y"), noted); strings.Count(open, "Accept this finding") != 2 {
		t.Errorf("a note is no fingerprint: %s", open)
	}
	if open, _ := review(bob, rule(1, "x"), rule(2, "y"), old); strings.Contains(open, "Accept this finding") {
		t.Error("a viewer gets the form")
	}

	// Without what any finding is about, as in a very large answer, the page says it when that hides something.
	const missing, bare = "tell which ones were accepted", `{"id":"any-any","severity":"medium","title":"t","detail":"d"}`
	if open, _ := review(p.alice, bare); strings.Contains(open, missing) || strings.Contains(open, "Accept this finding") {
		t.Errorf("nothing was accepted: %s", open)
	}

	// Another form of it, or a check without a name, leaves the review readable and takes only the button away.
	for _, odd := range []string{`{"id":"odd","severity":"low","title":"t","detail":"d","objects":["rule 1"]}`, strings.Replace(rule(3, "x"), `"any-any"`, `""`, 1), strings.Replace(rule(3, "x"), "any-any", strings.Repeat("c", 201), 1)} {
		if open, _ := review(p.alice, rule(1, "x"), rule(2, "y"), odd); strings.Count(open, "Accept this finding") != 2 || strings.Contains(open, "cannot read") {
			t.Errorf("%s: %s", odd, open)
		}
	}

	form := url.Values{"number": {"1"}, "device": {"fw"}, "check": {"any-any"}, "severity": {"medium"}, "title": {"Rule 1"}, "objects": {fmt.Sprintf(`{"rule 1":"%x"}`, md5.Sum([]byte("x")))}, "reason": {" "}}
	if !strings.Contains(open, fmt.Sprintf(`value="{&#34;rule 1&#34;:&#34;%x&#34;}"`, md5.Sum([]byte("x")))) {
		t.Errorf("the form holds something else: %s", open)
	}
	// The script shows there why an answer was refused, and leaves the form open at a click elsewhere.
	if strings.Count(open, " data-wrong ") != 2 || strings.Count(open, " data-keep ") != 2 {
		t.Errorf("a form without a place for the reason, or one that closes: %s", open)
	}
	mild := func(print string) string { return strings.Replace(rule(1, print), `"high"`, `"medium"`, 1) }
	if status, page := send(p.alice, acceptPath, form, true); status != 200 || !strings.Contains(page, "Write a reason") || strings.Contains(page, "<html") {
		t.Errorf("no reason: %d %s", status, page)
	}
	if status, page := send(p.alice, acceptPath, form, false); status != 400 || !strings.Contains(page, "Go back to try again") || !strings.Contains(page, "data-back") {
		t.Errorf("no reason, without the script: %d %s", status, page)
	}
	form.Set("reason", "Only <i>the lab")
	for name, wrong := range map[string]url.Values{"a day that was": {"until": {"2020-01-01"}}, "no day": {"until": {"soon"}}, "no objects": {"objects": {"[]"}}, "a device that the relay doesn't have": {"device": {"gone"}}} {
		bad := url.Values{}
		for k, v := range form {
			bad[k] = v
		}
		for k, v := range wrong {
			bad[k] = v
		}
		if status, page := send(p.alice, acceptPath, bad, true); status != 200 || !strings.Contains(page, "Nothing was accepted") || !strings.Contains(page, "Only &lt;i&gt;the lab") {
			t.Errorf("%s: %d %s", name, status, page)
		}
	}
	if status, _ := send(bob, acceptPath, form, true); status != http.StatusForbidden {
		t.Errorf("a viewer accepts: %d", status)
	}
	if status, page := send(p.alice, acceptPath, form, true); status != 200 || !strings.Contains(page, "Accepted. The next review shows it under \"Accepted\".") || strings.Contains(page, "<html") {
		t.Errorf("%d %s", status, page)
	}
	open, done = review(bob, mild("x"), rule(2, "y"), old)
	if strings.Contains(open, "Rule 1 lets") || !strings.Contains(open, "Rule 2 lets") || !strings.Contains(done, "Rule 1 lets &lt;b&gt;all") || !strings.Contains(done, "Only &lt;i&gt;the lab") {
		t.Errorf("open: %s\n\naccepted: %s", open, done)
	}
	if open, done = review(bob, bare); done != "" || !strings.Contains(open, missing) {
		t.Errorf("a finding that was accepted, without what it is about: %s", open)
	}
	if open, _ = review(p.alice, old); strings.Contains(open, missing) {
		t.Errorf("only another check was accepted: %s", open)
	}
	// Each finding has the reason that was given for it, also when it is open again.
	second := url.Values{"number": {"2"}, "device": {"fw"}, "check": {"any-any"}, "severity": {"high"}, "title": {"Rule 2"}, "objects": {fmt.Sprintf(`{"rule 2":"%x"}`, md5.Sum([]byte("y")))}, "reason": {"Two has its own"}}
	if status, page := send(p.alice, acceptPath, second, true); status != 200 || !strings.Contains(page, "Accepted.") {
		t.Errorf("a second one: %d %s", status, page)
	}
	inOrder := func(when, page string, want ...string) {
		t.Helper()
		for _, w := range want {
			_, after, found := strings.Cut(page, w)
			if !found {
				t.Errorf("%s: %q is missing or not in its place: %s", when, w, page)
				return
			}
			page = after
		}
	}
	_, done = review(bob, mild("x"), rule(2, "y"), old)
	inOrder("both hold", done, "Rule 2 lets", "Two has its own", "Rule 1 lets", "the lab")
	open, _ = review(bob, mild("z"), rule(2, "z"), old)
	inOrder("both have changed", open, "Rule 2 lets", "Two has its own", "Rule 1 lets", "the lab")
	p.past(t, p.alice, `DELETE FROM accepted_findings WHERE reason = 'Two has its own'`)

	// With a change of the rule it is open again, and says what was accepted.
	open, done = review(p.alice, mild("z"), rule(2, "y"), old)
	if done != "" || !strings.Contains(open, "Accepted before:") || !strings.Contains(open, "something has changed since") || strings.Count(open, "Accept this finding") != 2 {
		t.Errorf("after a change: %s %s", open, done)
	}
	// Then another one of this check without what it is about can still be the accepted one.
	if open, _ = review(p.alice, mild("z"), rule(2, "y"), bare); strings.Count(open, "tell whether this is one of them") != 1 {
		t.Errorf("after a change, with one that nobody can recognize: %s", open)
	}
	// So it is when it is more serious than it was.
	if open, done = review(p.alice, rule(1, "x"), rule(2, "y"), old); done != "" || !strings.Contains(open, "it is more serious now") {
		t.Errorf("more serious: %s %s", open, done)
	}
	p.past(t, p.alice, `UPDATE accepted_findings SET severity = 'high'`)
	// The same fingerprint with another name is the same rule.
	if open, done = review(p.alice, strings.Replace(rule(1, "x"), `"rule 1"`, `"rule one"`, 1), rule(2, "y"), old); !strings.Contains(done, "Rule 1 lets") || strings.Contains(open, "Accepted before:") {
		t.Errorf("with another name: %s\n\n%s", open, done)
	}
	// Another finding that shares a rule says nothing about one that still holds.
	both := fmt.Sprintf(`{"id":"any-any","severity":"high","title":"Both","detail":"d","objects":{"rule 1":"%x","rule 2":"%x"}}`, md5.Sum([]byte("x")), md5.Sum([]byte("y")))
	for _, all := range [][]string{{rule(1, "x"), both, old}, {both, rule(1, "x"), old}} {
		if open, done = review(p.alice, all...); !strings.Contains(done, "Rule 1 lets") || !strings.Contains(open, "Both") || strings.Contains(open, "Accepted before:") {
			t.Errorf("a shared rule: %s\n\n%s", open, done)
		}
	}
	// When only a part of them can be read, none is shown as accepted, as the note says.
	stored.off.Store(true)
	if open, done = review(bob, rule(1, "x"), rule(2, "y"), old); done != "" || !strings.Contains(open, "Rule 1 lets") || !strings.Contains(open, "So all of them are shown as open") {
		t.Errorf("with a part of the accepted findings: %s\n\n%s", open, done)
	}
	stored.off.Store(false)
	p.past(t, p.alice, `UPDATE accepted_findings SET until = (now() AT TIME ZONE 'UTC')::date - 1`)
	if open, done = review(bob, rule(1, "x"), rule(2, "y"), old); done != "" || !strings.Contains(open, "that day has passed") {
		t.Errorf("after the last day: %s %s", open, done)
	}
	if open, _ = review(bob, bare); strings.Contains(open, missing) {
		t.Errorf("nothing is accepted any more: %s", open)
	}

	p.past(t, p.alice, `ALTER TABLE accepted_findings RENAME TO away`)
	if open, _ = review(bob, rule(1, "x"), rule(2, "y"), old); !strings.Contains(open, "cannot read right now which findings were accepted") {
		t.Errorf("without the accepted findings: %s", open)
	}
	p.past(t, p.alice, `ALTER TABLE away RENAME TO accepted_findings`)

	_, page := p.get(t, &bob, "/devices/findings?device=fw")
	if !strings.Contains(page, `name="type" value="FortiGate"`) || !strings.Contains(page, "Review this firewall") {
		t.Errorf("no way to a new review: %s", page)
	}
	if status, _ := p.get(t, &bob, "/devices/findings?device=%00"); status != http.StatusSeeOther {
		t.Errorf("a zero character: %d", status)
	}
	if status, page := p.get(t, &bob, "/devices/findings?device=gone"); status != 200 || strings.Contains(page, "Review this") {
		t.Errorf("a device that the relay doesn't have can be reviewed: %s", page)
	}
	if !strings.Contains(page, "any-any") || !strings.Contains(page, "rule 1") || !strings.Contains(page, "That day has passed") || strings.Contains(page, "Take back") {
		t.Errorf("the list for a viewer: %s", page)
	}
	_, page = p.get(t, &p.alice, "/devices/findings?device=fw")
	back := regexp.MustCompile(`/devices/findings/[0-9a-f-]{36}/open`).FindString(page)
	if status, _ := send(bob, back, url.Values{"device": {"fw"}}, false); status != http.StatusForbidden {
		t.Errorf("a viewer takes it back: %d", status)
	}
	for range 2 { // the second time it is gone already, and that is fine
		if status, to := send(p.alice, back, url.Values{"device": {"fw"}}, false); status != http.StatusSeeOther || !strings.HasPrefix(to, "/devices/findings?device=fw") {
			t.Errorf("taking back: %d %s", status, to)
		}
	}
	if _, page = p.get(t, &p.alice, "/devices/findings?device=fw"); !strings.Contains(page, "Nothing is accepted for this device") {
		t.Error(page)
	}
	for _, want := range []string{"Finding open again", "Finding accepted"} {
		if _, page := p.get(t, &p.alice, "/audit"); !strings.Contains(page, want) {
			t.Errorf("the audit trail has no %q: %s", want, page)
		}
	}

	// A finding about many rules is a large form.
	many := map[string]string{}
	for i := range findings.MaxObjects {
		many[fmt.Sprintf("rule %d with a long name", i)] = strings.Repeat("f", 32)
	}
	objects, _ := json.Marshal(many)
	form.Set("objects", string(objects))
	if status, page := send(p.alice, acceptPath, form, true); status != 200 || !strings.Contains(page, "Accepted.") {
		t.Errorf("many rules: %d %.300s", status, page)
	}
	if _, page := p.get(t, &p.alice, "/devices/findings?device=fw"); !strings.Contains(page, "and 990 more") {
		t.Errorf("many rules in the list: %.3000s", page)
	}

	// The list and the newest record know the title of a check, although only its ID is stored.
	form.Set("check", "FGT-003")
	if status, page := send(p.alice, acceptPath, form, true); status != 200 || !strings.Contains(page, "Accepted.") {
		t.Errorf("a check with a title: %d %.300s", status, page)
	}
	const title = "A policy opens a risky service to the whole internet"
	if _, page := p.get(t, &p.alice, "/devices/findings?device=fw"); !strings.Contains(page, "FGT-003: "+title) {
		t.Errorf("the list has no title: %.3000s", page)
	}
	_, page = p.get(t, &p.alice, "/audit")
	if _, page = p.get(t, &p.alice, regexp.MustCompile(`/audit/\d+`).FindString(page)); !strings.Contains(page, `FGT-003 is the check "`+title+`"`) {
		t.Errorf("the record has no title: %s", page)
	}
	p.past(t, p.alice, `DELETE FROM accepted_findings WHERE check_id = 'FGT-003'`)

	// The relay has the firewall under another name now.
	const without, room = "Accepted findings without a device", "take up room"
	if _, page := p.get(t, &p.alice, "/devices"); strings.Contains(page, without) {
		t.Errorf("a device that is still there counts as gone: %s", page)
	}
	if _, page := p.get(t, &p.alice, "/devices/findings?device=fw"); strings.Contains(page, room) {
		t.Errorf("the list of a device that is still there: %.3000s", page)
	}
	p.past(t, p.alice, `UPDATE accepted_findings SET device = 'fw & <old>'`)
	if _, page := p.get(t, &p.alice, "/devices"); !strings.Contains(page, `hx-select-oob="#without-device"`) || !strings.Contains(page, `<div id="without-device"><section`) {
		t.Errorf("a page that stays open doesn't follow: %s", page)
	}
	for _, u := range []*store.User{&p.alice, &bob} {
		_, page := p.get(t, u, "/devices")
		if _, gone, _ := strings.Cut(page, without); !strings.Contains(gone, `href="/devices/findings?device=fw+%26+%3Cold%3E"`) || !strings.Contains(gone, "fw &amp; &lt;old&gt;</a>: 1 accepted finding<") || strings.Contains(gone, "There are more") {
			t.Errorf("the page of the devices: %s", page)
		}
		_, page = p.get(t, u, "/devices/findings?device=fw+%26+%3Cold%3E")
		if admin := u == &p.alice; !strings.Contains(page, "The relay has no device with this name any more.") || strings.Contains(page, room) != admin || strings.Contains(page, "An admin accepts again there") == admin {
			t.Errorf("the list for %s: %.3000s", u.DisplayName, page)
		}
	}

	// Another organization has its own. While its relay starts, nobody knows yet which device is gone.
	p.past(t, p.carol, `INSERT INTO accepted_findings (tenant_id, device, check_id, severity, objects, reason, user_name)
		SELECT tenant_id, 'core', 'any-any', 'high', '{"rule 1": "x"}', 'x', 'x' FROM users`)
	id, key, err = link.Enroll(t.Context(), p.url, link.Network{}, p.code(t, p.carol), "office")
	if err != nil {
		t.Fatal(err)
	}
	tell := make(chan struct{})
	other := &link.Relay{Server: p.url, ID: id, Key: key, Version: "v1", Tools: r.Tools, Run: r.Run, Devices: func(context.Context) []link.Device {
		<-tell
		return []link.Device{{Name: "new core", Type: "FortiGate", Reachable: true, Since: time.Now()}}
	}}
	go func() { _ = other.Connect(t.Context()) }()
	until := func(want string) (page string) {
		t.Helper()
		for end := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
			if _, page = p.get(t, &p.carol, "/devices"); strings.Contains(page, want) {
				return page
			} else if time.Now().After(end) {
				t.Fatalf("no %q: %s", want, page)
			}
		}
	}
	if page := until("Waiting for the relay"); strings.Contains(page, without) {
		t.Errorf("while the relay starts, every device counts as gone: %s", page)
	}
	if _, page := p.get(t, &p.carol, "/devices/findings?device=core"); !strings.Contains(page, "any-any") || strings.Contains(page, "any more") {
		t.Errorf("the list while the relay starts: %.3000s", page)
	}
	close(tell)
	if _, gone, _ := strings.Cut(until("new core"), without); !strings.Contains(gone, ">core</a>: 1 accepted finding<") || strings.Contains(gone, "old") {
		t.Errorf("the devices of another organization: %s", gone)
	}
	// The open page asks again, and gets something new only when there is something new.
	_, page = p.get(t, &p.alice, "/devices")
	again := html.UnescapeString(regexp.MustCompile(`hx-get="([^"]+)"`).FindStringSubmatch(page)[1])
	ask := func() (int, string) {
		req, _ := http.NewRequestWithContext(t.Context(), "GET", p.url+again, nil)
		req.Header.Set("HX-Request", "true")
		req.AddCookie(p.cookies[p.alice.ID])
		res, err := client(t, false).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return res.StatusCode, body(t, res)
	}
	if status, page := ask(); status != http.StatusNoContent {
		t.Errorf("nothing is new: %d %s", status, page)
	}
	p.past(t, p.alice, `INSERT INTO accepted_findings (tenant_id, device, check_id, severity, objects, reason, user_name)
		SELECT tenant_id, device, 'another', severity, objects, reason, user_name FROM accepted_findings`)
	if status, page := ask(); status != 200 || !strings.Contains(page, "</a>: 2 accepted findings<") {
		t.Errorf("one more: %d %s", status, page)
	}
	p.past(t, p.alice, `DELETE FROM accepted_findings WHERE check_id = 'another'`)
	p.past(t, p.alice, `INSERT INTO accepted_findings (tenant_id, device, check_id, severity, objects, reason, user_name)
		SELECT tenant_id, 'old ' || n, check_id, severity, objects, reason, user_name FROM accepted_findings, generate_series(10, 29) n`)
	if _, page := p.get(t, &p.alice, "/devices"); strings.Count(page, ": 1 accepted finding<") != 20 || !strings.Contains(page, "There are more.") {
		t.Errorf("many of them: %s", page)
	}

	// All of a device that is gone, in one step.
	p.past(t, p.alice, `INSERT INTO accepted_findings (tenant_id, device, check_id, severity, objects, reason, user_name)
		SELECT DISTINCT tenant_id, d, 'check ' || n, 'high', '{"rule 1": "x"}'::jsonb, 'x', 'x' FROM accepted_findings, generate_series(1, 3) n, unnest(ARRAY['fw', 'away & <gone>']) d`)
	const all, takeAll = "Yes, take back all 3", "/devices/findings/open"
	left := func(device string) int {
		_, page := p.get(t, &p.alice, "/devices/findings?device="+url.QueryEscape(device))
		return strings.Count(page, "Reason:</strong>")
	}
	gone := url.Values{"device": {"away & <gone>"}}
	for _, x := range []struct {
		who    *store.User
		device string
		want   bool
	}{{&p.alice, "away & <gone>", true}, {&bob, "away & <gone>", false}, {&p.alice, "fw", false}, {&p.alice, "old 10", false}} {
		if _, page := p.get(t, x.who, "/devices/findings?device="+url.QueryEscape(x.device)); strings.Contains(page, "Take all back") != x.want || strings.Contains(page, all) != x.want {
			t.Errorf("%s sees at %s: %.4000s", x.who.DisplayName, x.device, page)
		}
	}
	if status, _ := send(bob, takeAll, gone, false); status != http.StatusForbidden || left("away & <gone>") != 3 {
		t.Errorf("a viewer takes all back: %d", status)
	}
	if status, page := send(p.alice, takeAll, url.Values{"device": {"fw"}}, false); status != http.StatusConflict || !strings.Contains(page, `href="/devices/findings?device=fw"`) || left("fw") != 3 {
		t.Errorf("all of a device that the relay has: %d %s", status, page)
	}
	for _, name := range []string{"", "a\x00b", "\xff"} { // the database refuses such a text
		if status, page := send(p.alice, takeAll, url.Values{"device": {name}}, false); status != http.StatusSeeOther {
			t.Errorf("all of %q: %d %s", name, status, page)
		}
	}
	// The way to the device is there only when it has a page.
	for name, want := range map[string]bool{"fw": true, "away & <gone>": false} {
		if _, page := p.get(t, &bob, "/devices/findings?device="+url.QueryEscape(name)); strings.Contains(page, `href="/devices/device?name=`) != want || want && !strings.Contains(page, `href="/devices/device?name=fw"`) {
			t.Errorf("the way to the device from %s: %.4000s", name, page)
		}
	}
	for range 2 { // the second time they are gone already, and that is fine
		if status, _ := send(p.alice, takeAll, gone, false); status != http.StatusSeeOther || left("away & <gone>") != 0 || left("old 10") != 1 || left("fw") != 3 {
			t.Errorf("taking all back: %d", status)
		}
	}
	records, _, err := p.trail.List(t.Context(), p.alice.TenantID, audit.Filter{})
	if err != nil || records[0].Target != "all accepted findings of away & <gone>: 3" || strings.HasPrefix(records[1].Target, "all ") {
		t.Fatalf("%v, %+v", err, records)
	}
	if _, page := p.get(t, &p.alice, fmt.Sprintf("/audit/%d", records[0].Seq)); !strings.Contains(page, "Finding open again") || !strings.Contains(page, "all accepted findings of away &amp; &lt;gone&gt;: 3") {
		t.Errorf("the record: %.6000s", page)
	}
	p.past(t, p.alice, `DELETE FROM accepted_findings WHERE device = 'fw'`)
	p.past(t, p.alice, `ALTER TABLE accepted_findings RENAME TO away`)
	if status, page := p.get(t, &p.alice, "/devices"); status != 200 || strings.Contains(page, without) || !strings.Contains(page, "Review this firewall") {
		t.Errorf("the devices without the accepted findings: %d %s", status, page)
	}
	p.past(t, p.alice, `ALTER TABLE away RENAME TO accepted_findings`)

	// Without its relay nobody knows which device is gone.
	disconnect()
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if _, page := p.get(t, &p.alice, "/devices"); !strings.Contains(page, "Review this firewall") {
			if strings.Contains(page, without) {
				t.Errorf("every device counts as gone: %s", page)
			}
			break
		} else if time.Now().After(end) {
			t.Fatal("the relay stays connected")
		}
	}
	if _, page := p.get(t, &p.alice, "/devices/findings?device=old+10"); !strings.Contains(page, "any-any") || strings.Contains(page, "any more") {
		t.Errorf("the list while the relay is away: %.3000s", page)
	}
	if _, page := p.get(t, &p.alice, "/devices/findings?device=fw"); strings.Contains(page, `href="/devices/device`) {
		t.Errorf("a way to a device that may have no page now: %.3000s", page)
	}
	if status, _ := send(p.alice, takeAll, url.Values{"device": {"old 10"}}, false); status != http.StatusConflict || left("old 10") != 1 {
		t.Errorf("all of a device while the relay is away: %d", status)
	}
}

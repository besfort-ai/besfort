package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/besfort-ai/relay/pkg/link"

	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/store"
	"github.com/besfort-ai/besfort/web/views"
)

func (p *portal) review(t *testing.T, ctx context.Context, u store.User, form string) (int, string) {
	t.Helper()
	return p.press(t, ctx, u, reviewPath, form)
}

// press sends a form of a page.
func (p *portal) press(t *testing.T, ctx context.Context, u store.User, path, form string) (int, string) {
	t.Helper()
	req, _ := http.NewRequestWithContext(ctx, "POST", p.url+path, strings.NewReader(form))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(p.cookies[u.ID])
	r, err := client(t, false).Do(req)
	if err != nil {
		return 0, ""
	}
	return r.StatusCode, body(t, r)
}

func (p *portal) lastRecord(t *testing.T, u store.User) audit.Record {
	t.Helper()
	list, _, err := p.trail.List(t.Context(), u.TenantID, audit.Filter{})
	if err != nil || len(list) == 0 {
		t.Fatalf("no record: %v", err)
	}
	return list[0]
}

// signsOut ends a sign-in while a request looks for the device.
type signsOut struct {
	Relays
	do func()
}

func (s signsOut) Devices(tenantID string) ([]link.Device, time.Time, bool) {
	s.do()
	return s.Relays.Devices(tenantID)
}

func TestReviewDevice(t *testing.T) {
	p := newPortal(t)
	hub, _ := p.startRelays(t)
	bob := p.viewer(t)
	id, key, err := link.Enroll(t.Context(), p.url, link.Network{}, p.code(t, p.alice), "office")
	if err != nil {
		t.Fatal(err)
	}
	const schema = `{"type":"object","properties":{"device":{"type":"string"},"offset":{"type":"integer"},"limit":{"type":"integer"}}}`
	var answer atomic.Pointer[link.Result]
	var wait atomic.Bool
	started := make(chan struct{}, 1)
	r := &link.Relay{Server: p.url, ID: id, Key: key, Version: "v1",
		Tools: []link.Tool{{Name: "review_firewall", Access: link.ReadOnly, InputSchema: json.RawMessage(schema)}, {Name: "review_directory", Access: link.ReadOnly, InputSchema: json.RawMessage(schema)},
			{Name: "review_switch", Access: link.ReadOnly, InputSchema: json.RawMessage(schema)}},
		Run: func(ctx context.Context, _ link.Call) link.Result {
			if wait.Load() {
				time.Sleep(2500 * time.Millisecond)
			}
			if a := answer.Load(); a != nil {
				return *a
			}
			started <- struct{}{}
			<-ctx.Done()
			return link.Result{}
		},
		Devices: func(context.Context) []link.Device {
			return []link.Device{{Name: "edge", Type: "OPNsense", Reachable: true, Since: time.Now()}, {Name: "sw1", Type: "Switch", Reachable: true, Since: time.Now()}, {Name: "fw1", Type: "FortiGate", Reachable: true, Since: time.Now()}, {Name: "nas1", Type: "Storage", Reachable: true, Since: time.Now()}, {Name: "off", Type: "FortiGate", Since: time.Now()},
				{Name: "ad1", Type: "Active Directory", Reachable: true, Since: time.Now()}}
		}}
	ctx, stop := context.WithCancel(t.Context())
	go func() { _ = r.Connect(ctx) }()
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if _, page := p.get(t, &bob, "/devices"); strings.Contains(page, "nas1") {
			if strings.Count(page, "Review this firewall") != 2 || strings.Count(page, "Review this switch") != 1 || strings.Count(page, "Review this domain") != 1 || strings.Count(page, `action="/devices/review"`) != 4 {
				t.Errorf("only a firewall, a switch and a domain that can be read have the button: %s", page)
			}
			break
		} else if time.Now().After(end) {
			t.Fatal(page)
		}
	}
	says := func(texts ...string) { answer.Store(&link.Result{Texts: texts}) }
	shows := func(form string, status int, want ...string) string {
		t.Helper()
		got, page := p.review(t, t.Context(), bob, form)
		if got != status {
			t.Errorf("status %d", got)
		}
		for _, s := range want {
			if !strings.Contains(page, s) {
				t.Errorf("the page lacks %q: %s", s, page)
			}
		}
		return page
	}

	says(`{"version_note":"v8.0.1 is <b>untested","hostname":"hq","firmware":"v8.0.1","policies_reviewed":12,"counts":{"high":1,"medium":0,"low":1},"total":2,"offset":0,"notes":["No interface has the role WAN"],
		"not_checked":[{"id":"FGT-010","title":"Admin access from the internet","reason":"No interface has <i>the role."}],"checks":[{"id":"FGT-001","reason":"Anybody can reach everything."}],"findings":[
		{"id":"FGT-007","severity":"low","title":"no hits","detail":"d2","recommendation":"check it"},
		{"id":"FGT-001","severity":"high","title":"Policy 1 (<script>alert(1)</script>) is open","detail":"javascript:alert(1)","recommendation":"narrow it"}]}`,
		`{"removed_total":3}`)
	page := shows("device=fw1", 200, "Read this first", "v8.0.1 is &lt;b&gt;untested", "No interface has the role WAN", "took out 3 texts", "2 findings", "1 high, 0 medium, 1 low, 0 info",
		"(&lt;script&gt;alert(1)&lt;/script&gt;) is open", "narrow it", "hq, v8.0.1, 12 policies", "Check FGT-010, &#34;Admin access from the internet&#34;: No interface has &lt;i&gt;the role.")
	if strings.Count(page, "Why it matters:") != 1 || !strings.Contains(page, "Anybody can reach everything.") {
		t.Errorf("only the first finding has a reason: %s", page)
	}
	if v, a, b, c := strings.Index(page, "untested"), strings.Index(page, "role WAN"), strings.Index(page, "is open"), strings.Index(page, "no hits"); v > a || a > b || b > c {
		t.Error("the note about the version comes first, then the others, then the most severe finding")
	}
	if rec := p.lastRecord(t, bob); rec.UserID != bob.ID || rec.Client != "Besfort in the browser" || rec.ConnectionID != "besfort-page" || rec.Role != store.Viewer ||
		rec.Tool != "review_firewall" || rec.Device != "fw1" || rec.Decision != audit.Allowed || rec.Outcome != audit.OK || rec.Relay != "office" {
		t.Errorf("record %+v", rec)
	}

	// The relay can say other things beside an answer, and in any order. Only what it took out counts as that.
	const one = `{"policies_reviewed":1,"counts":{"low":1},"total":1,"notes":["n"],"findings":[{"severity":"low","title":"t"}]}`
	for _, c := range []struct {
		want   string
		beside []string
	}{{"", []string{`{"hidden_notice":"about names"}`}}, {"", []string{`no JSON`}}, {"", []string{`{"removed_total":0}`}}, {"", []string{`{"removed_total":-2}`}},
		{"took out 1 text ", []string{`{"removed_total":1}`, `{"hidden_notice":"about names"}`}}, {"took out 2 texts ", []string{`{"hidden_notice":"about names"}`, `{"removed_total":2}`}}} {
		says(append([]string{one}, c.beside...)...)
		if page := shows("device=fw1", 200, "Read this first", c.want); strings.Contains(page, "took out") != (c.want != "") {
			t.Errorf("beside the answer %q: %s", c.beside, page)
		}
	}

	says(one)
	if page := shows("device=fw1&type=Active+Directory", 200, `name="type" value="FortiGate"`); strings.Contains(page, ">Check ") {
		t.Errorf("a finding without a number: %s", page)
	}
	if rec := p.lastRecord(t, bob); rec.Tool != "review_firewall" { // the relay says what it is, not the page
		t.Errorf("record %+v", rec)
	}

	// Nothing found is not the same as all is fine.
	says(`{"policies_reviewed":3,"counts":{},"total":0,"notes":["Hit counters could not be read"],"findings":[]}`)
	shows("device=fw1", 200, "Hit counters could not be read", "No findings in what was checked", "does not mean that everything is fine")
	says(`{"policies_reviewed":0,"counts":{},"total":0,"notes":["The FortiGate sent no policies at all"],"findings":[]}`)
	shows("device=fw1", 200, "No policies were reviewed", "The device sent no policies, so this says nothing about the security of the device. If the device has some, check what the relay&#39;s key or account for the device is allowed to read.")

	// Other kinds of devices have other parts, and say how to fix something once for each check.
	says(`{"domain":"corp.example.com","version":"26.7","users_reviewed":40,"access_points_reviewed":1,"addresses_reviewed":1,"rules_checked":3,"policies_reviewed":1,"Ports<b>_reviewed":7,"ipv6_rules_reviewed":2,"a_very_long_name_that_a_relay_may_send_too_reviewed":3,"counts":{"low":2},"total":2,"notes":["n"],
		"checks":[{"id":"A-1","reason":"r1","fix":"turn it off"},{"id":"A-2","reason":"r2","fix":"not this one"}],
		"findings":[{"id":"A-1","severity":"low","object":"o","title":"t1","detail":"d1"},{"id":"A-2","severity":"low","title":"t2","detail":"d2","recommendation":"its own way"}]}`)
	page = shows("device=fw1", 200, "corp.example.com, 26.7, 3 a very long name that a relay may send too, 1 access point, 1 address, 2 ipv6 rules, 1 policy, 40 users.", "turn it off", "its own way")
	if strings.Contains(page, "not this one") || strings.Contains(page, "Ports") {
		t.Errorf("a fix of a finding that has its own, or a part with a strange name: %s", page)
	}
	says(`{"users_reviewed":0,"computers_reviewed":0,"counts":{},"total":0,"notes":["n"],"findings":[]}`)
	shows("device=fw1", 200, "No computers and no users were reviewed", "The device sent no computers and no users, so")
	says(`{"users_reviewed":0,"computers_reviewed":3,"counts":{},"total":0,"notes":["n"],"findings":[]}`)
	shows("device=fw1", 200, "No findings in what was checked")
	says(`{"counts":{},"total":0,"notes":["n"],"findings":[]}`)
	shows("device=fw1", 200, "It is not known what was reviewed", "The relay does not say what it looked at, so")

	// A domain has a tool of its own. This is an answer in the form of the relay.
	says(`{"device":"ad1","domain":"example.com","generated_at":"2026-12-25T01:00:00Z","users_reviewed":308,"users_enabled":285,"computers_reviewed":26,"counts":{"high":1,"low":1},"counts_by_id":{"AD-010":1,"AD-021":1},"total":2,"offset":0,
		"not_checked":[{"id":"AD-020","title":"Groups contain each other","reason":"The relay's account can't see which groups are in others."}],"notes":["Disabled accounts count only for AD-010."],
		"checks":[{"id":"AD-010","title":"A disabled account is still in an admin group","reason":"r1","fix":"Take it out of the group."},{"id":"AD-021","title":"Everybody is in an admin group","reason":"r2","fix":"f2"}],
		"findings":[{"id":"AD-010","severity":"low","object":"user jdoe","title":"The disabled account jdoe is still in an admin group","detail":"It is in Domain Admins."},{"id":"AD-021","severity":"high","object":"o","title":"Everyone has the rights of an administrator","detail":"d"}]}`)
	page = shows("device=ad1", 200, "Review of ad1", "Domain example.com, 26 computers, 308 users (285 enabled).", "Check AD-020, &#34;Groups contain each other&#34;: The relay&#39;s account", "Check AD-010", "1 high, 0 medium, 1 low", "The disabled account jdoe is still in an admin group", "Take it out of the group.")
	if strings.Index(page, "Everyone has the rights") > strings.Index(page, "The disabled account") {
		t.Error("the most severe finding comes first")
	}
	if rec := p.lastRecord(t, bob); rec.Tool != "review_directory" || rec.Device != "ad1" {
		t.Errorf("record %+v", rec)
	}

	// So has a switch. An OPNsense shares the one of the FortiGate.
	says(`{"device":"sw1","ports_reviewed":5,"ports_up":3,"ports_state_unknown":0,"counts":{},"total":0,"offset":0,"notes":["n"],"findings":[]}`)
	shows("device=sw1", 200, "Review of sw1", "5 ports (3 up).", "No findings in what was checked", "The review only looks for certain mistakes.", `name="type" value="Switch"`)
	if rec := p.lastRecord(t, bob); rec.Tool != "review_switch" || rec.Device != "sw1" {
		t.Errorf("record %+v", rec)
	}
	says(`{"device":"edge","version":"26.7.11p3","rules_reviewed":10,"rules_on":9,"counts":{},"total":0,"offset":0,"notes":["n"],"findings":[]}`)
	shows("device=edge", 200, "OPNsense 26.7.11p3, 10 rules (9 on).", `name="type" value="OPNsense"`)
	if rec := p.lastRecord(t, bob); rec.Tool != "review_firewall" || rec.Device != "edge" {
		t.Errorf("record %+v", rec)
	}
	// A number that can't be right is left out, and so is one of nothing.
	for some, want := range map[string]string{`11`: "10 rules.", `-1`: "10 rules.", `"9"`: "10 rules.", `null`: "10 rules.", `0`: "10 rules (0 on)."} {
		says(`{"rules_reviewed":10,"rules_on":` + some + `,"counts":{},"total":0,"notes":["n"],"findings":[]}`)
		shows("device=edge", 200, want)
	}

	// A large rule set comes in parts.
	many := strings.Repeat(`,{"severity":"low","title":"t"}`, 100)[1:]
	says(fmt.Sprintf(`{"policies_reviewed":900,"counts":{"low":250},"total":250,"offset":100,"notes":["n"],"findings":[%s]}`, many))
	shows("device=fw1&from=100", 200, "This page shows 101 to 200", "show 1 to 100", "show 201 to 250", `name="from" value="200"`)
	if rec := p.lastRecord(t, bob); string(rec.Args) != `{"device":"fw1","limit":100,"offset":100}` {
		t.Errorf("arguments %s", rec.Args)
	}
	says(`{"policies_reviewed":9,"counts":{"low":50},"total":50,"offset":200,"notes":["n"],"findings":[]}`)
	shows("device=fw1&from=200", 200, "this page is empty", "Review again and show 1 to 50")

	// Without the notes, or with an answer that makes no sense, there is no result.
	for _, bad := range []string{`{"total":0,"findings":[]}`, `{"total":0,"notes":["n"]}`, `{"total":0,"notes":["n"],"findings":[{}]}`, `{"notes":["n"],"findings":[]}`, `null`, `x`,
		`{"total":0,"notes":["n"],"findings":[],"policies_reviewed":"12"}`, `{"total":0,"notes":["n"],"findings":[],"users_reviewed":-3}`, `{"total":0,"notes":["n"],"findings":[],"users_reviewed":null}`, `{"total":-5,"notes":["n"],"findings":[]}`,
		`{"total":1,"notes":["n"],"findings":[{"id":"F"}],"counts":{"low":-3}}`, `{"total":0,"notes":["n"],"findings":[],"counts":{"high":3}}`, `{"total":1,"offset":-5,"notes":["n"],"findings":[{"id":"F"}]}`} {
		says(bad)
		shows("device=fw1", 200, "There is no result", "cannot read")
	}
	says(`{"truncated":true,"message":"m"}`)
	shows("device=fw1", 200, "larger than the relay may send", "besfort review --device NAME", "NAME is the name of this device")
	answer.Store(&link.Result{Texts: []string{"cannot reach <b>fw1</b>"}, Failed: true})
	shows("device=fw1", 200, "Cannot reach &lt;b&gt;fw1", "Try again")

	// A large firewall takes longer than any page may.
	limit := p.srv.pageLimit
	p.srv.pageLimit = 2 * time.Second
	wait.Store(true)
	shows("device=fw1", 200, "Cannot reach")
	wait.Store(false)
	p.srv.pageLimit = limit

	before := p.lastRecord(t, bob).Seq
	shows("device=nas1", 404)
	shows("device=other", 404)
	shows("", 404)
	if status, page := p.review(t, t.Context(), p.carol, "device=fw1&type=FortiGate"); status != 200 || !strings.Contains(page, "No relay is connected") {
		t.Errorf("another organization: %d %s", status, page)
	}
	if n := p.lastRecord(t, bob).Seq; n != before {
		t.Errorf("%d calls that never were", n-before)
	}

	// Who closes the page stops the review, and so does an admin who removes the person.
	answer.Store(nil)
	left, leave := context.WithCancel(t.Context())
	go func() { <-started; leave() }()
	_, _ = p.review(t, left, bob, "device=fw1")
	for end := time.Now().Add(5 * time.Second); p.lastRecord(t, bob).Seq == before && time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
	}
	if rec := p.lastRecord(t, bob); rec.Outcome != audit.Canceled || rec.Reason != "the page was closed before the answer came" {
		t.Errorf("record %+v", rec)
	}
	if status, _ := p.post(t, p.alice, "/relay/pause"); status != http.StatusSeeOther {
		t.Fatalf("pause: %d", status)
	}
	shows("device=fw1", 200, "All AI access of your organization is paused")
	_, _ = p.post(t, p.alice, "/relay/resume")
	hubOnly := p.srv.relays // somebody can go in the moment between the button and the start
	p.srv.relays = signsOut{hubOnly, func() { _ = p.st.RevokeSession(t.Context(), p.cookies[bob.ID].Value) }}
	shows("device=fw1", 200, "no longer signed in")
	p.srv.relays, bob = hubOnly, p.viewer(t)
	if rec := p.lastRecord(t, bob); rec.Decision != audit.Denied || !strings.Contains(rec.Reason, "no longer signed in") {
		t.Errorf("record %+v", rec)
	}
	go func() { <-started; _, _ = p.change(t, p.alice, bob.ID, "remove", "") }()
	if status, page := p.review(t, t.Context(), bob, "device=fw1"); status != 200 || !strings.Contains(page, "This person was removed") {
		t.Errorf("removed while it ran: %d %s", status, page)
	}

	stop()
	for hub.Open(p.alice.TenantID) != nil {
		time.Sleep(20 * time.Millisecond)
	}
	for kind, tool := range reviewTool {
		if status, page := p.review(t, t.Context(), p.alice, url.Values{"device": {"one"}, "type": {kind}}.Encode()); status != 200 || !strings.Contains(page, "is not connected") {
			t.Errorf("a stopped relay: %d %s", status, page)
		}
		if rec := p.lastRecord(t, p.alice); rec.Tool != tool || rec.Decision != audit.Denied {
			t.Errorf("a %s without a relay: record %+v", kind, rec)
		}
	}
	before = p.lastRecord(t, p.alice).Seq
	if status, _ := p.review(t, t.Context(), p.alice, "device=one&type=list_devices"); status != http.StatusNotFound || p.lastRecord(t, p.alice).Seq != before {
		t.Errorf("a kind that no tool can review: %d", status)
	}

}

// A relay can send as many findings and checks as fit into an answer. Reading them must not keep the server busy,
// and must not take much memory: many people can ask for a review at the same time.
func TestReadLargeReview(t *testing.T) {
	const many = 60_000
	list := strings.Repeat(",{}", many)[1:]
	read := func(gaps string) (views.Review, time.Duration, uint64) {
		text := fmt.Sprintf(`{"policies_reviewed":1,"total":%d,"notes":["n"],"findings":[%s],"checks":[%s],"not_checked":[%s]}`, many, list, list, gaps)
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		start := time.Now()
		v := readReview(link.Result{Texts: []string{text}})
		took := time.Since(start)
		runtime.ReadMemStats(&after)
		return v, took, (after.TotalAlloc - before.TotalAlloc) >> 20
	}
	v, took, memory := read(`{"id":"a","reason":"r"}`)
	if v.Problem != "" || len(v.Findings) != views.FindingsOnPage || v.Total != many || len(v.NotChecked) != 1 || took > 5*time.Second || memory > 25 {
		t.Errorf("%d findings after %s with %d MB: %s", len(v.Findings), took, memory, v.Problem)
	}
	if v := readReview(link.Result{Texts: []string{`{"policies_reviewed":1,"total":0,"notes":["n"],"findings":null}`}}); v.Problem == "" {
		t.Error("an answer without a list of findings was read")
	}
	// Each gap has a line on the page, so a list that no review can have is no review.
	if v, _, memory := read(list); v.Problem == "" || memory > 25 {
		t.Errorf("%d gaps, with %d MB", len(v.NotChecked), memory)
	}
	if v, _, _ := read(strings.Repeat(",{}", mostGaps)[1:]); v.Problem != "" || len(v.NotChecked) != mostGaps {
		t.Errorf("%d gaps: %s", len(v.NotChecked), v.Problem)
	}
}

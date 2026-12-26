package server

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/besfort-ai/relay/pkg/link"
)

func TestDevicesPage(t *testing.T) {
	const away = "The relay office has no connection to Besfort right now"
	p := newPortal(t)
	hub, _ := p.startRelays(t)
	bob := p.viewer(t)
	shows := func(path string, want ...string) (page string) {
		t.Helper()
		for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			_, page = p.get(t, &bob, path)
			if !slices.ContainsFunc(want, func(s string) bool { return !strings.Contains(page, s) }) {
				return page
			}
		}
		t.Fatalf("%s lacks one of %q: %s", path, want, page)
		return ""
	}
	devices := func(want ...string) { t.Helper(); shows("/devices", want...) }
	devices("No relay is connected", "Ask an admin")
	if _, page := p.get(t, &p.alice, "/devices"); !strings.Contains(page, `<a id="to-relay" href="/relay"`) || !strings.Contains(page, `hx-trigger="every 15s"`) {
		t.Errorf("an admin is not sent to the relay, or the page does not update itself: %s", page)
	}
	if status, _ := p.get(t, nil, "/devices"); status != http.StatusSeeOther {
		t.Errorf("without a sign-in: %d", status)
	}

	id, key, err := link.Enroll(t.Context(), p.url, link.Network{}, p.code(t, p.alice), "office")
	if err != nil {
		t.Fatal(err)
	}
	var list atomic.Pointer[[]link.Device]
	since := time.Date(2026, 12, 3, 4, 5, 6, 0, time.UTC)
	told := make(chan struct{})
	connect := func() (stop func()) {
		r := &link.Relay{Server: p.url, ID: id, Key: key, Version: "v1", Tools: []link.Tool{{Name: "slow", Access: link.ReadOnly}},
			Run: func(context.Context, link.Call) link.Result { return link.Result{} }, Devices: func(context.Context) []link.Device { <-told; return *list.Load() }}
		ctx, cancel := context.WithCancel(t.Context())
		go func() { _ = r.Connect(ctx) }()
		return cancel
	}
	list.Store(&[]link.Device{})
	stop := connect()
	devices("Waiting for the relay", "looks at the relay's log. If the log says nothing about devices, the relay needs an update.")
	close(told)
	devices("No devices yet")
	stop()
	devices(away, `<a id="to-relay" href="/relay"`)
	if _, page := p.get(t, &p.carol, "/devices"); strings.Contains(page, "office") || !strings.Contains(page, "No relay is connected") {
		t.Errorf("another organization while the relay is away: %s", page)
	}

	list.Store(&[]link.Device{
		{Name: "fw <b>one</b>", Type: "FortiGate", Address: "10.0.0.1", Version: "v8.0.1", Reachable: true, Since: since, Note: "v8.0.1 is <i>untested</i>"},
		{Name: "fw-two", Type: "FortiGate", Address: "10.0.0.2", Since: since, Problem: "the key was <i>refused</i>"},
		{Name: "office", Type: "Active Directory", Address: "10.0.0.3", Version: "functional level Windows Server 2016", Reachable: true, Since: since},
		{Name: "branch", Type: "Active Directory", Address: "10.0.0.4", Since: since, Problem: "no answer"},
	})
	_, empty := p.get(t, &bob, "/devices")
	stop = connect()
	devices("fw &lt;b&gt;one", "FortiGate firewall at 10.0.0.1", "Software version v8.0.1", ">Can be read<", "3 December 2026 at 04:05", "fw-two", ">Can't be read<", "Software version not known",
		"Why it can't be read:</strong> the key was &lt;i&gt;refused", "Good to know:</strong> v8.0.1 is &lt;i&gt;untested", "Active Directory domain at 10.0.0.3", "Functional level Windows Server 2016", "Functional level not known")
	// What the open page asks for: nothing new keeps it as it is, a change brings the new list.
	_, page := p.get(t, &bob, "/devices")
	again := regexp.MustCompile(`/devices\?state=\w{16}`)
	if status, part := p.get(t, &bob, again.FindString(page), "HX-Request"); status != http.StatusNoContent || part != "" {
		t.Errorf("nothing has changed, and the open page gets %d %s", status, part)
	}
	if _, part := p.get(t, &bob, again.FindString(empty), "HX-Request"); !strings.Contains(part, "fw-two") {
		t.Errorf("the open page does not get the new list: %s", part)
	}
	// The page about the relay says it too, because "Connected" alone looks as if all were well.
	shows("/relay", ">Connected<", "It can&#39;t read 2 of its 4 devices.", `<a id="to-devices" href="/devices" class="underline underline-offset-4">See the devices</a>`)
	if _, page := p.get(t, &p.carol, "/devices"); strings.Contains(page, "fw-two") || !strings.Contains(page, "No relay is connected") {
		t.Errorf("another organization sees the devices: %s", page)
	}
	stop()
	devices(away)
	for want, n := range map[string]int{"It can&#39;t read its device.": 1, "It can&#39;t read any of its 2 devices.": 2} {
		silent := []link.Device{{Name: "fw-one", Type: "FortiGate", Since: since}, {Name: "fw-two", Type: "FortiGate", Since: since}}[:n]
		list.Store(&silent)
		stop = connect()
		shows("/relay", want)
		if page := shows("/devices", ">Can't be read<", "The relay does not say why", "What to do about it"); strings.Contains(page, "Why it can't") || strings.Contains(page, "Good to know") { // an older relay sends neither
			t.Errorf("a line without its text: %s", page)
		}
		stop()
		devices(away)
	}
	if page := shows("/relay", "Not connected"); strings.Contains(page, "It can&#39;t read") || strings.Contains(page, "See its devices") {
		t.Errorf("the page about the relay judges devices without a relay: %s", page)
	}
	list.Store(&[]link.Device{{Name: "fw", Type: "FortiGate", Reachable: true, Since: since, Problem: "old"}})
	stop = connect()
	if page := shows("/devices", ">Can be read<"); strings.Contains(page, "Why it can't") || strings.Contains(page, "Good to know") {
		t.Errorf("a device that answers, without a note: %s", page)
	}
	if page := shows("/relay", "See its devices"); strings.Contains(page, "It can&#39;t read") {
		t.Errorf("the page about the relay with a device that answers: %s", page)
	}
	stop()
	// An open page loses the sentence about a wrong clock when the time has come, although the relay says nothing new.
	const clock = "This time has not come yet, so a clock is wrong."
	soon := time.Now().Add(5*time.Minute + 3*time.Second)
	list.Store(&[]link.Device{{Name: "fw", Type: "FortiGate", Reachable: true, Since: soon}})
	stop = connect()
	open := again.FindString(shows("/devices", clock, "sets it, and then starts the relay again."))
	time.Sleep(time.Until(soon.Add(-5*time.Minute + 100*time.Millisecond)))
	if status, part := p.get(t, &bob, open, "HX-Request"); status != http.StatusOK || strings.Contains(part, clock) {
		t.Errorf("the time has come, and the open page gets %d %s", status, part)
	}
	if err := hub.Disconnect(t.Context(), p.alice); err != nil {
		t.Fatal(err)
	}
	stop()
	devices("No relay is connected")

	// Right after an update the database still calls the relay connected, but it is not here yet.
	if _, _, err := link.Enroll(t.Context(), p.url, link.Network{}, p.code(t, p.alice), "office"); err != nil {
		t.Fatal(err)
	}
	p.past(t, p.alice, `UPDATE relays SET connection = gen_random_uuid(), last_seen_at = now()`)
	devices(away)

	p.past(t, p.alice, `ALTER TABLE relays RENAME TO relays_gone`)
	if status, page := p.get(t, &bob, "/devices"); status != http.StatusServiceUnavailable || !strings.Contains(page, "cannot reach the list of relays") {
		t.Errorf("without the list of relays: %d %s", status, page)
	}
}

// closedEarly says whether the div that this text begins with ends inside the text.
func closedEarly(text string) bool {
	depth := 0
	for _, tag := range regexp.MustCompile(`</?div\b`).FindAllString(text, -1) {
		if tag == "<div" {
			depth++
		} else if depth--; depth == 0 {
			return true
		}
	}
	return false
}

// With many devices there is a search, those that can't be read come first, and the rest is by kind.
func TestManyDevices(t *testing.T) {
	p := newPortal(t)
	p.startRelays(t)
	id, key, err := link.Enroll(t.Context(), p.url, link.Network{}, p.code(t, p.alice), "office")
	if err != nil {
		t.Fatal(err)
	}
	since := time.Date(2026, 12, 3, 4, 5, 6, 0, time.UTC)
	var list []link.Device
	for i := range link.MaxDevices {
		d := link.Device{Name: fmt.Sprintf("Site-%03d", link.MaxDevices-i), Type: "Switch", Address: fmt.Sprintf("10.0.%d.%d", i/250, i%250+1), Version: fmt.Sprintf("v%d", i), Reachable: true, Since: since}
		if i%5 == 0 {
			d.Type = "FortiGate"
		}
		if i == 7 || i == 10 {
			d.Reachable, d.Problem = false, "it does not answer"
		}
		list = append(list, d)
	}
	connect := func(list []link.Device) (stop func()) {
		r := &link.Relay{Server: p.url, ID: id, Key: key, Version: "v1", Tools: []link.Tool{{Name: "review_firewall", Access: link.ReadOnly, InputSchema: json.RawMessage(`{"type":"object"}`)}},
			Run: func(context.Context, link.Call) link.Result { return link.Result{} }, Devices: func(context.Context) []link.Device { return list }}
		ctx, cancel := context.WithCancel(t.Context())
		go func() { _ = r.Connect(ctx) }()
		return cancel
	}
	names := regexp.MustCompile(`<h[23] class="font-medium break-words"><a [^>]*>([^<]*)</a></h`)
	shows := func(path, want string) (page string, found []string) {
		t.Helper()
		for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			if _, page = p.get(t, &p.alice, path); strings.Contains(page, want) {
				for _, m := range names.FindAllStringSubmatch(page, -1) {
					found = append(found, m[1])
				}
				return page, found
			}
		}
		t.Fatalf("%s lacks %q: %.3000s", path, want, page)
		return "", nil
	}

	stop := connect(list)
	page, found := shows("/devices", "500 devices, 2 of them can&#39;t be read")
	if len(found) != link.MaxDevices || !slices.Equal(found[:4], []string{"Site-490", "Site-493", "Site-005", "Site-010"}) || found[len(found)-1] != "Site-499" {
		t.Errorf("%d devices, not in this order: %v", len(found), found)
	}
	var at []int
	for _, title := range []string{">Can&#39;t be read <", ">FortiGate firewalls <", ">Network switches <"} {
		at = append(at, strings.Index(page, title))
	}
	if !slices.IsSorted(at) || at[0] < 0 {
		t.Errorf("the groups are at %v", at)
	}
	// The button of a device has an id of its own, the same after a search: a click must not lose its place.
	buttons := map[string]bool{}
	for _, m := range regexp.MustCompile(`id="(review-[^"]+)"`).FindAllStringSubmatch(page, -1) {
		buttons[m[1]] = true
	}
	if n := strings.Count(page, `id="review-`); n != 99 || len(buttons) != 99 {
		t.Errorf("%d buttons with %d ids, want 99", n, len(buttons))
	}
	if page, _ := shows("/devices?q=site-015", "1 of 500 devices"); strings.Count(page, `id="review-`) != 1 || !strings.Contains(page, `id="review-Site-015"`) {
		t.Error("after a search the button has another id")
	}
	for search, want := range map[string]struct {
		text  string
		found []string
	}{
		" SITE-49 ":      {"10 of 500 devices, 2 of these can&#39;t be read", []string{"Site-490", "Site-493", "Site-495", "Site-491", "Site-492", "Site-494", "Site-496", "Site-497", "Site-498", "Site-499"}},
		"site-01":        {"10 of 500 devices, all of these can be read", []string{"Site-010", "Site-015", "Site-011", "Site-012", "Site-013", "Site-014", "Site-016", "Site-017", "Site-018", "Site-019"}},
		"10.0.1.250":     {"1 of 500 devices, all of these can be read", []string{"Site-001"}},
		"V499":           {"1 of 500 devices, all of these can be read", []string{"Site-001"}},
		"FORTI":          {"100 of 500 devices, 1 of these can&#39;t be read", nil},
		"switch at":      {"None of the 500 devices has &#34;switch at&#34;", nil}, // no word of the page counts
		`a\"b`:           {`None of the 500 devices has &#34;a\&#34;b&#34;`, nil},
		"<b>no such</b>": {"None of the 500 devices has &#34;&lt;b&gt;no such&lt;/b&gt;&#34;", nil},
	} {
		page, found := shows("/devices?"+url.Values{"q": {search}}.Encode(), want.text)
		if want.found == nil && search == "FORTI" {
			want.found = found // only their number counts
		}
		if value := `name="q" value="` + html.EscapeString(strings.TrimSpace(search)) + `"`; !slices.Equal(found, want.found) || !strings.Contains(page, `>Show all<`) || !strings.Contains(page, value) {
			t.Errorf("%q finds %v, want %v", search, found, want.found)
		}
		// The open page keeps its search.
		again := html.UnescapeString(regexp.MustCompile(`hx-get="([^"]*)"`).FindStringSubmatch(page)[1])
		if status, _ := p.get(t, &p.alice, again, "HX-Request"); status != http.StatusNoContent {
			t.Errorf("nothing has changed after the search for %q, and the open page gets %d", search, status)
		}
	}

	// An open page keeps its search while the relay is away for a moment, or has few devices. What it asks
	// for next is always what the last answer said.
	next := func(page string) string {
		return html.UnescapeString(regexp.MustCompile(`hx-get="([^"]*)"`).FindStringSubmatch(page)[1])
	}
	const many = " data-many "
	open, _ := shows("/devices?q=site-01", "10 of 500 devices")
	if !strings.Contains(open, many) {
		t.Error("the page does not show the search field")
	}
	// The field shows only through this style, beside a list with that mark. It stands in front of the list and
	// not in it, or what somebody types would be gone at the next update.
	group, form, list0 := strings.Index(open, `<div class="group">`), strings.Index(open, `<form method="get" action="/devices"`), strings.Index(open, `<section id="devices"`)
	if group < 0 || form < group || list0 < form || !regexp.MustCompile(`^<form [^>]*class="[^"]*group-has-\[\[data-many\]\]:flex[ "]`).MatchString(open[form:]) || closedEarly(open[group:list0]) {
		t.Errorf("the search field is not where it can show and stay: %d %d %d", group, form, list0)
	}
	if css, err := os.ReadFile("../../web/static/app.css"); err != nil || !strings.Contains(string(css), `:has([data-many])`) {
		t.Errorf("the style that shows the search field is missing: %v", err)
	}
	stop()
	open, _ = shows(next(open), "has no connection to Besfort")
	if strings.Contains(open, many) {
		t.Error("there is a search field without devices")
	}
	// Few devices stay as the relay lists them.
	stop = connect(list[:10])
	open, found = shows(next(open), "Site-500")
	if len(found) != 10 || found[0] != "Site-500" || found[7] != "Site-493" || strings.Contains(open, many) {
		t.Errorf("ten devices: %v", found)
	}
	stop()
	open, _ = shows(next(open), "has no connection to Besfort")
	defer connect(list[:11])()
	if open, found = shows(next(open), "None of the 11 devices"); len(found) != 0 || !strings.Contains(open, many) || !strings.Contains(open, "&#34;site-01&#34;") {
		t.Errorf("the search is gone after that: %v", found)
	}
}

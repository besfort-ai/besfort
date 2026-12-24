package server

import (
	"context"
	"net/http"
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
	devices("Waiting for the relay", "look at the relay's log. If the log says nothing about devices, update the relay.")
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
	})
	_, empty := p.get(t, &bob, "/devices")
	stop = connect()
	devices("fw &lt;b&gt;one", "FortiGate at 10.0.0.1", "Software version v8.0.1", ">Answers<", "3 December 2026 at 04:05", "fw-two", ">Can't be read<", "Software version not known",
		"Why it can't be read:</strong> the key was &lt;i&gt;refused", "Good to know:</strong> v8.0.1 is &lt;i&gt;untested")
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
	shows("/relay", ">Connected<", "It can&#39;t read 1 of its 2 devices.", `<a id="to-devices" href="/devices" class="underline underline-offset-4">See the devices</a>`)
	if _, page := p.get(t, &p.carol, "/devices"); strings.Contains(page, "fw-two") || !strings.Contains(page, "No relay is connected") {
		t.Errorf("another organization sees the devices: %s", page)
	}
	stop()
	devices(away)
	for want, n := range map[string]int{"It can&#39;t read its device.": 1, "It can&#39;t read 2 of its 2 devices.": 2} {
		silent := []link.Device{{Name: "fw-one", Type: "FortiGate", Since: since}, {Name: "fw-two", Type: "FortiGate", Since: since}}[:n]
		list.Store(&silent)
		stop = connect()
		shows("/relay", want)
		if page := shows("/devices", ">Can't be read<"); strings.Contains(page, "Why it can't") || strings.Contains(page, "Good to know") { // an older relay sends neither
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
	if page := shows("/devices", ">Answers<"); strings.Contains(page, "Why it can't") || strings.Contains(page, "Good to know") {
		t.Errorf("a device that answers, without a note: %s", page)
	}
	if page := shows("/relay", "See its devices"); strings.Contains(page, "It can&#39;t read") {
		t.Errorf("the page about the relay with a device that answers: %s", page)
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

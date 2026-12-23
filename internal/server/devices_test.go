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
	p := newPortal(t)
	hub, _ := p.startRelays(t)
	bob := p.viewer(t)
	devices := func(want ...string) {
		t.Helper()
		var page string
		for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			_, page = p.get(t, &bob, "/devices")
			if !slices.ContainsFunc(want, func(s string) bool { return !strings.Contains(page, s) }) {
				return
			}
		}
		t.Fatalf("the page lacks one of %q: %s", want, page)
	}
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
	devices("Waiting for the relay")
	close(told)
	devices("No devices yet")
	stop()
	devices("No relay is connected")

	list.Store(&[]link.Device{
		{Name: "fw <b>one</b>", Type: "FortiGate", Address: "10.0.0.1", Version: "v8.0.1", Reachable: true, Since: since},
		{Name: "fw-two", Type: "FortiGate", Address: "10.0.0.2", Since: since},
	})
	_, empty := p.get(t, &bob, "/devices")
	stop = connect()
	devices("fw &lt;b&gt;one", "FortiGate at 10.0.0.1", "Software version v8.0.1", ">Answers<", "3 December 2026 at 04:05", "fw-two", ">Does not answer<", "Software version not known")
	// What the open page asks for: nothing new keeps it as it is, a change brings the new list.
	_, page := p.get(t, &bob, "/devices")
	again := regexp.MustCompile(`/devices\?state=\w{16}`)
	if status, part := p.get(t, &bob, again.FindString(page), "HX-Request"); status != http.StatusNoContent || part != "" {
		t.Errorf("nothing has changed, and the open page gets %d %s", status, part)
	}
	if _, part := p.get(t, &bob, again.FindString(empty), "HX-Request"); !strings.Contains(part, "fw-two") {
		t.Errorf("the open page does not get the new list: %s", part)
	}
	if _, page := p.get(t, &p.carol, "/devices"); strings.Contains(page, "fw-two") || !strings.Contains(page, "No relay is connected") {
		t.Errorf("another organization sees the devices: %s", page)
	}
	if err := hub.Disconnect(t.Context(), p.alice); err != nil {
		t.Fatal(err)
	}
	stop()
	devices("No relay is connected")
}

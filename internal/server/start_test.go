package server

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/besfort-ai/relay/pkg/link"

	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/store"
)

func TestTheStartPageSaysWhatNeedsALook(t *testing.T) {
	const well, look = "All is well.", ">Have a look<"
	p := newPortal(t)
	hub, _ := p.startRelays(t)
	bob := p.viewer(t)
	page := func(u store.User) string {
		t.Helper()
		status, page := p.get(t, &u, "/")
		if status != http.StatusOK {
			t.Fatalf("the start page: %d %s", status, page)
		}
		return page
	}
	// has checks the lines of the list, and that all is well only without one.
	has := func(when string, u store.User, wants ...string) {
		t.Helper()
		page := page(u)
		var lines []string
		for _, m := range regexp.MustCompile(`(?s)<li class="flex flex-wrap[^>]*><span[^>]*>(.*?)</span> *<a href="(.*?)"[^>]*>(.*?)</a>`).FindAllStringSubmatch(page, -1) {
			lines = append(lines, strings.Join(m[1:], "|"))
		}
		if got, want := strings.Join(lines, "\n"), strings.Join(wants, "\n"); got != want || strings.Contains(page, look) != (len(wants) > 0) || strings.Contains(page, well) != (len(wants) == 0) {
			t.Errorf("%s, %s sees\n%s\nwant\n%s\n%s", when, u.Role, got, want, page)
		}
	}
	client := func(u store.User, id, name, since, used string) {
		p.past(t, u, `INSERT INTO ai_connections (id, tenant_id, user_id, name, client_id, client_name, resource, connected_at, last_used_at)
			VALUES ('`+id+`', '`+u.TenantID+`', '`+u.ID+`', '`+name+`', 'c', 'C', '`+publicAddress+`/mcp', now() - interval '`+since+`', `+used+`);
			INSERT INTO ai_tokens (token_hash, tenant_id, connection_id, kind, request, expires_at) VALUES ('`+id+`', '`+u.TenantID+`', '`+id+`', 'access', '{}', now() + interval '1 hour')`)
	}
	relay := func(u store.User, devices ...link.Device) (stop func()) {
		id, key, err := link.Enroll(t.Context(), p.url, link.Network{}, p.code(t, u), "office")
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		ended := make(chan error, 1)
		r := &link.Relay{Server: p.url, ID: id, Key: key, Version: "v1.2.3", Tools: []link.Tool{{Name: "list", Access: link.ReadOnly}},
			Run: func(context.Context, link.Call) link.Result { return link.Result{} }, Devices: func(context.Context) []link.Device { return devices }}
		go func() { ended <- r.Connect(ctx) }()
		for end := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
			// The relay before can still be there for a moment, so the list has to be the one of this one.
			if list, told, here := hub.Devices(u.TenantID); here && !told.IsZero() && slices.EqualFunc(list, devices, func(a, b link.Device) bool { return a.Name == b.Name }) {
				return func() {
					cancel()
					<-ended
					// The server writes down a little later that it is gone, and when.
					for end := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
						if st, err := hub.Status(t.Context(), u.TenantID); err == nil && !st.Relay.Connected {
							return
						}
						if time.Now().After(end) {
							t.Fatal("the relay is still there")
						}
					}
				}
			}
			if time.Now().After(end) {
				t.Fatal("the relay did not connect")
			}
		}
	}
	device := func(name string, reads bool) link.Device {
		return link.Device{Name: name, Type: "FortiGate", Reachable: reads, Since: time.Now()}
	}

	if page := page(p.alice); strings.Contains(page, well) || strings.Contains(page, look) {
		t.Errorf("without a relay: %s", page)
	}
	// Refused calls and unused clients count also for somebody who has no relay now.
	client(p.carol, "6f1c2a53-3c1e-4c53-9f5e-0d8a1f0b7a24", "old one", "20 days", "NULL")
	for range manyRefused + 1 {
		p.add(t, p.carol, audit.Call{UserID: "u", Tool: "list", Decision: audit.Denied})
	}
	today := time.Now().UTC().Format(dayFormat)
	refused := "At least 6 calls were refused today (UTC).|/audit?day=" + today + "&amp;decision=denied|See the reasons"
	has("without a relay", p.carol, "Nobody has used the AI client old one for 14 days.|/clients|Keep or remove it", refused)
	p.past(t, p.carol, `DELETE FROM ai_connections; UPDATE audit_records SET time = time - interval '1 day'`)
	stop := relay(p.alice, device("fw1", true), device("fw2", true))
	if page := page(p.alice); strings.Contains(page, well) || strings.Contains(page, look) {
		t.Errorf("without an AI client: %s", page)
	}
	client(p.alice, "6f1c2a53-3c1e-4c53-9f5e-0d8a1f0b7a21", "laptop", "20 days", "now() - interval '13 days'")
	client(bob, "6f1c2a53-3c1e-4c53-9f5e-0d8a1f0b7a22", "new one", "13 days", "NULL")
	has("with a relay and clients", p.alice)
	has("with a relay and clients", bob)
	if page := page(p.alice); !strings.Contains(page, "The relay can read all 2 devices.") {
		t.Errorf("two devices: %s", page)
	}

	if status, _ := p.post(t, p.alice, "/relay/pause"); status != http.StatusSeeOther {
		t.Fatalf("pause: %d", status)
	}
	if page := page(p.alice); strings.Contains(page, well) || !strings.Contains(page, "All AI access is paused.") {
		t.Errorf("while AI access is paused: %s", page)
	}
	if status, _ := p.post(t, p.alice, "/relay/resume"); status != http.StatusSeeOther {
		t.Fatalf("resume: %d", status)
	}

	// Everybody sees the refused calls, as in the audit trail, but only an admin the clients of others.
	for range manyRefused {
		p.add(t, p.alice, audit.Call{UserID: "u", Tool: "list", Decision: audit.Denied})
	}
	has("after five refused calls", p.alice)
	p.add(t, p.alice, audit.Call{UserID: "u", Tool: "list", Decision: audit.Denied})
	has("after six refused calls", p.alice, refused)
	p.past(t, p.alice, `UPDATE ai_connections SET last_used_at = now() - interval '15 days' WHERE name = 'laptop'`)
	has("with an unused client", p.alice, "Nobody has used the AI client laptop for 14 days.|/clients|Keep or remove it", refused)
	has("with an unused client of somebody else", bob, refused)
	p.past(t, p.alice, `UPDATE ai_connections SET connected_at = now() - interval '15 days' WHERE name = 'new one'`)
	has("with two unused clients", p.alice, "Nobody has used 2 AI clients for 14 days.|/clients|Keep or remove them", refused)
	has("with an unused client of their own", bob, "Nobody has used the AI client new one for 14 days.|/clients|Keep or remove it", refused)
	p.past(t, p.alice, `UPDATE audit_records SET time = time - interval '1 day'; UPDATE ai_connections SET last_used_at = now()`)
	has("a day later", p.alice)

	// So many calls today that the page can't look through all of them: it doesn't know whether all is well.
	calls := func(n, before int) string {
		return fmt.Sprintf(`INSERT INTO audit_records SELECT tenant_id, seq + n, now(), user_id, user_name, client, relay, device, tool, args, 'allowed', reason, outcome, duration_ms, result_bytes,
			result_sha256, prev_hash, hash FROM (SELECT * FROM audit_records ORDER BY seq DESC LIMIT 1) r, generate_series(1, %d) n; UPDATE audit_records SET time = now() - interval '1 day' WHERE seq <= %d`, n, before)
	}
	many := "There were very many calls today (UTC). This page did not look through all of them for refused ones.|/audit?day=" + today + "&amp;decision=denied|See the refused ones"
	p.past(t, p.alice, calls(10_000, 0))
	has("after 10,000 calls today", p.alice)
	p.past(t, p.alice, calls(1, 0))
	has("after 10,001 calls today", p.alice, many)
	has("after 10,001 calls today", bob, many)
	// It stands beside other lines, too, and while AI access is paused.
	p.past(t, p.alice, `UPDATE ai_connections SET last_used_at = now() - interval '15 days' WHERE name = 'laptop'`)
	has("with an unused client and very many calls", p.alice, "Nobody has used the AI client laptop for 14 days.|/clients|Keep or remove it", many)
	p.past(t, p.alice, `INSERT INTO ai_pauses (tenant_id, user_name) VALUES ('`+p.alice.TenantID+`', 'alice')`)
	has("paused, with very many calls", bob, many)
	p.past(t, p.alice, `DELETE FROM ai_pauses`)
	p.past(t, p.alice, `UPDATE ai_connections SET last_used_at = now()`)
	p.past(t, p.alice, `UPDATE audit_records SET time = time - interval '1 day'`)
	has("the day after so many calls", p.alice)

	// A client of another organization, and no line about the devices of the first one.
	client(p.carol, "6f1c2a53-3c1e-4c53-9f5e-0d8a1f0b7a23", "other", "1 day", "NULL")
	for _, c := range []struct {
		devices []link.Device
		want    string
	}{
		{nil, "The relay has no devices yet.|/devices|See how to add one"},
		{[]link.Device{device("fw <b>1", false), device("fw2", true)}, "The relay can&#39;t read the device fw &lt;b&gt;1.|/devices|See why"},
		{[]link.Device{device("fw1", false), device("fw2", false), device("fw3", true)}, "The relay can&#39;t read 2 of its 3 devices.|/devices|See which ones"},
	} {
		end := relay(p.carol, c.devices...)
		has("with devices", p.carol, c.want)
		end()
	}
	has("another organization", p.alice)

	stop()
	p.past(t, p.alice, `UPDATE relays SET last_seen_at = '2026-12-03 04:05Z'`)
	if page := page(p.alice); !strings.Contains(page, "It was last seen on") || !strings.Contains(page, "3 December 2026 at 04:05") || strings.Contains(page, well) || strings.Contains(page, "devices.</p>") {
		t.Errorf("while the relay is away: %s", page)
	}
	p.past(t, p.alice, calls(10_001, 0))
	has("without the relay, with very many calls", p.alice, many)
}

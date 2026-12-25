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
	"github.com/jackc/pgx/v5"

	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/store"
)

// firstSteps reads the first steps of a page: how many are done, the next one with its link, and what is there.
func firstSteps(page string) (done, next string, is []string) {
	if m := regexp.MustCompile(`>(\d of \d done)<`).FindStringSubmatch(page); m != nil {
		done = m[1]
	}
	for _, m := range regexp.MustCompile(`(?s)<li class="flex items-start gap-3 py-4">(.*?)</li>`).FindAllStringSubmatch(page, -1) {
		title := strings.TrimSpace(regexp.MustCompile(`<h3[^>]*>([^<]*)`).FindStringSubmatch(m[1])[1])
		if strings.Contains(m[1], "(done)") {
			is = append(is, regexp.MustCompile(`<p[^>]*>([^<]*)</p>`).FindStringSubmatch(m[1])[1])
		} else if link := regexp.MustCompile(`<a href="(/[^"]*)"`).FindStringSubmatch(m[1]); link != nil {
			next += title + "|" + link[1]
		}
	}
	return done, next, is
}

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

	first := func(when string, u store.User, done, next string, is ...string) {
		t.Helper()
		page := page(u)
		gotDone, gotNext, gotIs := firstSteps(page)
		if gotDone != done || gotNext != next || !slices.Equal(gotIs, is) || strings.Contains(page, "As a viewer") || strings.Contains(page, well) || strings.Contains(page, look) {
			t.Errorf("%s, %s sees %q, next %q, done %q\n%s", when, u.Role, gotDone, gotNext, gotIs, page)
		}
	}
	first("without a relay", p.alice, "0 of 3 done", "Connect a relay|/relay")
	// A viewer sees no list of steps that others did. They see what it is for, and what they wait for or do.
	viewer := func(when string, u store.User, want, not string) {
		t.Helper()
		page := page(u)
		if done, _, _ := firstSteps(page); done != "" || !strings.Contains(page, "With Besfort, you ask your AI client about the devices of") || !strings.Contains(page, want) || strings.Contains(page, not) || strings.Contains(page, well) || strings.Contains(page, look) {
			t.Errorf("%s, %s doesn't see %q, or sees steps or %q\n%s", when, u.Role, want, not, page)
		}
	}
	const waits, connects = "Not ready yet", ">Connect an AI client</a>"
	viewer("without a relay", bob, "No relay is connected. An admin has to connect one first.", connects)
	client(bob, "6f1c2a53-3c1e-4c53-9f5e-0d8a1f0b7a26", "too early", "1 day", "NULL")
	viewer("with an AI client before the relay", bob, waits, connects)
	p.past(t, bob, `DELETE FROM ai_connections WHERE name = 'too early'`)
	client(p.alice, "6f1c2a53-3c1e-4c53-9f5e-0d8a1f0b7a25", "too early", "1 day", "NULL")
	first("with an AI client before the relay", p.alice, "1 of 3 done", "Connect a relay|/relay", "An AI client is connected.")
	p.past(t, p.alice, `DELETE FROM ai_connections WHERE name = 'too early'`)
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
	viewer("without an AI client", bob, connects, "resumes AI access")
	p.past(t, p.alice, `INSERT INTO ai_pauses (tenant_id, user_name) VALUES ('`+p.alice.TenantID+`', 'alice')`)
	viewer("without an AI client while AI access is paused", bob, "it gets answers when an admin resumes AI access.", waits)
	if page := page(p.alice); !strings.Contains(page, "it gets answers when an admin resumes AI access.") || strings.Contains(page, "ask it about your devices") {
		t.Errorf("the first steps while AI access is paused: %s", page)
	}
	p.past(t, p.alice, `DELETE FROM ai_pauses`)
	if page := page(p.alice); !strings.Contains(page, "ask it about your devices") || strings.Contains(page, "resumes AI access") {
		t.Errorf("the first steps: %s", page)
	}
	first("without an AI client", p.alice, "2 of 3 done", "Connect an AI client|/clients", "The relay office is connected.", "The relay knows 2 devices.")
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
	// A client in a loop. Nothing is refused, so only the number of its calls shows it.
	loop := func(n int, name string, u store.User) {
		t.Helper()
		p.past(t, u, fmt.Sprintf(`INSERT INTO audit_records SELECT tenant_id, seq + n, now(), '%s', user_name, '%s', relay, device, tool, args, 'allowed', reason, outcome, duration_ms, result_bytes,
			result_sha256, prev_hash, hash FROM (SELECT * FROM audit_records ORDER BY seq DESC LIMIT 1) r, generate_series(1, %d) n`, u.ID, name, n))
	}
	loop(599, "laptop", p.alice)
	has("with 599 calls of a client in an hour", p.alice)
	loop(1, "laptop", p.alice)
	loop(700, "new one", bob)
	loop(800, "removed", p.alice)
	loop(650, "laptop", bob) // Bob's own was removed, and Alice's with the same name is another one
	var laptop, newOne string
	if err := p.own.InTenant(t.Context(), p.alice.TenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(t.Context(), `SELECT (SELECT id FROM ai_connections WHERE name = 'laptop'), (SELECT id FROM ai_connections WHERE name = 'new one')`).Scan(&laptop, &newOne)
	}); err != nil {
		t.Fatal(err)
	}
	has("with two busy clients", p.alice, "The AI client new one of Bob made at least 700 calls in the last hour. It may be stuck in a loop.|/clients#client-"+newOne+"|Slow it down or remove it",
		"Your AI client laptop made at least 600 calls in the last hour. It may be stuck in a loop.|/clients#client-"+laptop+"|Slow it down or remove it")
	has("with a busy client of their own", bob, "Your AI client new one made at least 700 calls in the last hour. It may be stuck in a loop.|/clients#client-"+newOne+"|Keep or remove it")
	p.past(t, p.alice, `UPDATE audit_records SET time = time - interval '61 minutes'`)
	has("an hour later", p.alice)
	// A record has the name without what looks like a secret, and nothing that tells two with the same name apart.
	client(p.alice, "6f1c2a53-3c1e-4c53-9f5e-0d8a1f0b7a27", "password=abcdefgh", "1 day", "now()")
	client(p.alice, "6f1c2a53-3c1e-4c53-9f5e-0d8a1f0b7a28", "twin", "1 day", "now()")
	client(p.alice, "6f1c2a53-3c1e-4c53-9f5e-0d8a1f0b7a29", "twin", "1 day", "now()")
	hidden := audit.ClientName("password=abcdefgh")
	if strings.Contains(hidden, "abcdefgh") {
		t.Fatalf("the name in a record is %q", hidden)
	}
	loop(800, hidden, p.alice)
	loop(700, "twin", p.alice)
	has("with a hidden name and two with the same name", p.alice, "Your AI client "+hidden+" made at least 800 calls in the last hour. It may be stuck in a loop.|/clients#client-6f1c2a53-3c1e-4c53-9f5e-0d8a1f0b7a27|Slow it down or remove it",
		"Your AI client twin made at least 700 calls in the last hour. It may be stuck in a loop.|/clients|Slow it down or remove it")
	p.past(t, p.alice, `DELETE FROM ai_connections WHERE name IN ('twin', 'password=abcdefgh')`)
	p.past(t, p.alice, `UPDATE audit_records SET time = time - interval '1 day'`)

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
		{[]link.Device{device("fw <b>1", false), device("fw2", true)}, "The relay can&#39;t read the device fw &lt;b&gt;1.|/devices|See why"},
		{[]link.Device{device("fw1", false), device("fw2", false), device("fw3", true)}, "The relay can&#39;t read 2 of its 3 devices.|/devices|See which ones"},
	} {
		end := relay(p.carol, c.devices...)
		has("with devices", p.carol, c.want)
		p.past(t, p.carol, `UPDATE users SET role = 'viewer' WHERE id = '`+p.carol.ID+`'`)
		has("with devices, as a viewer", p.carol, strings.Replace(c.want, ".|", ". Tell an admin.|", 1))
		p.past(t, p.carol, `UPDATE users SET role = 'admin' WHERE id = '`+p.carol.ID+`'`)
		end()
	}
	// A relay without a device is a first step again, and nothing to look at.
	end := relay(p.carol)
	if done, next, _ := firstSteps(page(p.carol)); done != "2 of 3 done" || next != "Add a device|/devices" {
		t.Errorf("without a device: %s, %s", done, next)
	}
	p.past(t, p.carol, `UPDATE users SET role = 'viewer' WHERE id = '`+p.carol.ID+`'`)
	viewer("without a device", p.carol, "The relay office has no device yet.", ">See how to add one</a>")
	p.past(t, p.carol, `UPDATE users SET role = 'admin' WHERE id = '`+p.carol.ID+`'`)
	end()
	// An old relay does not tell its devices.
	id, key, err := link.Enroll(t.Context(), p.url, link.Network{}, p.code(t, p.carol), "old")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() {
		_ = (&link.Relay{Server: p.url, ID: id, Key: key, Version: "v0.1.0", Tools: []link.Tool{{Name: "list", Access: link.ReadOnly}},
			Run: func(context.Context, link.Call) link.Result { return link.Result{} }}).Connect(ctx)
	}()
	for end := time.Now().Add(10 * time.Second); hub.Open(p.carol.TenantID) == nil; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the old relay did not connect")
		}
	}
	if page := page(p.carol); strings.Contains(page, "First steps") || !strings.Contains(page, "Ask about your devices") {
		t.Errorf("with an old relay: %s", page)
	}
	// Without an AI client the list is there, and does not say what nobody knows.
	p.past(t, p.carol, `DELETE FROM ai_connections`)
	first("with a relay that has not told its devices", p.carol, "2 of 3 done", "Connect an AI client|/clients", "The relay old is connected.", "The relay has not said yet which devices it has.")
	has("another organization", p.alice)

	stop()
	// While the relay is away, nobody knows how many devices there are, so it takes as many calls as with the most.
	loop(2999, "laptop", p.alice)
	if page := page(p.alice); strings.Contains(page, "in the last hour") {
		t.Errorf("while the relay is away, a client is named that made fewer calls than somebody with many devices can make: %s", page)
	}
	loop(1, "laptop", p.alice)
	if page := page(p.alice); !strings.Contains(page, "Your AI client laptop made at least 3000 calls in the last hour.") {
		t.Errorf("while the relay is away, a busy client: %s", page)
	}
	p.past(t, p.alice, `UPDATE audit_records SET time = time - interval '1 day'`)
	p.past(t, p.alice, `DELETE FROM ai_connections`)
	if page := page(p.alice); strings.Contains(page, "First steps") || !strings.Contains(page, "The relay office is not connected") {
		t.Errorf("while the relay is away, without an AI client: %s", page)
	}
	p.past(t, bob, `DELETE FROM ai_connections`)
	viewer("while the relay is away, without an AI client", bob, "Tell an admin.", "Check that it runs")
	p.past(t, p.alice, `UPDATE relays SET last_seen_at = '2026-12-03 04:05Z'`)
	if page := page(p.alice); !strings.Contains(page, "It was last seen on") || !strings.Contains(page, "3 December 2026 at 04:05") || strings.Contains(page, well) || strings.Contains(page, "devices.</p>") {
		t.Errorf("while the relay is away: %s", page)
	}
	p.past(t, p.alice, calls(10_001, 0))
	has("without the relay, with very many calls", p.alice, many)
}

// Each page says at the top what it is for, and leads to the part of the guide about it.
func TestEachPageLeadsToTheGuide(t *testing.T) {
	p := newPortal(t)
	p.startRelays(t)
	bob := p.viewer(t)
	top := regexp.MustCompile(`(?s)</h1>\s*<p [^>]*>(.*?)</p>`)
	for path, want := range map[string]string{
		"/audit":                      "audit.md",
		"/clients":                    "ai-clients.md#what-a-client-can-do",
		"/devices":                    "setup.md#what-the-page-devices-shows",
		"/devices/findings?device=fw": "setup.md#accept-a-finding",
		"/users":                      "setup.md#who-may-do-what",
	} {
		for _, u := range []*store.User{&p.alice, &bob} {
			if path == "/users" && u.Role != store.Admin {
				continue // only for admins
			}
			_, page := p.get(t, u, path)
			if first := top.FindStringSubmatch(page); first == nil || !strings.Contains(first[1], `/docs/`+want+`"`) {
				t.Errorf("%s as %s: no way to %s in %q", path, u.Role, want, first)
			}
		}
	}
}

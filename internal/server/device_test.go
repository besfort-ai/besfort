package server

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/besfort-ai/relay/pkg/link"

	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/names"
	"github.com/besfort-ai/besfort/internal/store"
)

func TestDevicePage(t *testing.T) {
	const name = "Site 1/<b>fw</b>&x"
	const shown = "Site 1/&lt;b&gt;fw&lt;/b&gt;&amp;x"
	const likeAKey = "sk-bratislava-firewall-01"
	const away = "say how this device is right now"
	path := "/devices/device?name=" + url.QueryEscape(name)
	p := newPortal(t)
	p.startRelays(t)
	bob := p.viewer(t)
	unknown := func(when string, u store.User, path string) {
		t.Helper()
		if status, page := p.get(t, &u, path); status != http.StatusNotFound || !strings.Contains(page, "Besfort does not know this device") || !strings.Contains(page, ">See the devices</a>") || strings.Contains(page, "Back to the start") {
			t.Errorf("%s: %d %s", when, status, page)
		}
	}
	cantSay := func(when string, u store.User, name string) {
		t.Helper()
		status, page := p.get(t, &u, "/devices/device?name="+url.QueryEscape(name))
		if status != http.StatusNotFound || !strings.Contains(page, "say whether there is such a device") || strings.Contains(page, "does not know") || !strings.Contains(page, ">See the relay</a>") || strings.Contains(page, "Back to the start") {
			t.Errorf("%s: %d %s", when, status, page)
		}
	}
	shows := func(when string, u store.User, path string, want ...string) (page string) {
		t.Helper()
		status, page := p.get(t, &u, path)
		for _, s := range want {
			if status != http.StatusOK || !strings.Contains(page, s) {
				t.Errorf("%s: %d, without %q: %s", when, status, s, page)
			}
		}
		return page
	}
	if status, _ := p.get(t, nil, path); status != http.StatusSeeOther {
		t.Errorf("without a sign-in: %d", status)
	}
	cantSay("no relay yet", bob, name)

	since := time.Date(2026, 12, 3, 4, 5, 6, 0, time.UTC)
	relay := func(u store.User, devices func(context.Context) []link.Device) (stop func()) {
		id, key, err := link.Enroll(t.Context(), p.url, link.Network{}, p.code(t, u), "office")
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		r := &link.Relay{Server: p.url, ID: id, Key: key, Version: "v1", Tools: []link.Tool{{Name: "list", Access: link.ReadOnly}, {Name: "review_firewall", Access: link.ReadOnly}, {Name: "review_directory", Access: link.ReadOnly}},
			Run: func(context.Context, link.Call) link.Result { return link.Result{} }, Devices: devices}
		go func() { _ = r.Connect(ctx) }()
		return cancel
	}
	until := func(u store.User, path string, want string) {
		t.Helper()
		for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			if _, page := p.get(t, &u, path); strings.Contains(page, want) {
				return
			}
		}
		t.Fatalf("%s never shows %q", path, want)
	}
	devices := []link.Device{
		{Name: name, Type: "FortiGate", Address: "10.0.0.1", Version: "v8.0.1", Reachable: true, Since: since, Note: "it is <i>new</i>"},
		{Name: "silent", Type: "Active Directory", Since: since, Problem: "no <i>answer</i>"},
		{Name: likeAKey, Type: "FortiGate", Since: since},
		{Name: "quiet", Type: "FortiGate", Since: since},
		{Name: "core", Type: "Switch", Reachable: true, Since: since}, // the relay has no tool for it
		{Name: "corp", Type: "Active Directory", Reachable: true, Since: since},
		{Name: "wifi", Type: "UniFi", Reachable: true, Since: since},
		{Name: "wifi-off", Type: "UniFi", Since: since},
		{Name: "backup", Type: "Veeam", Reachable: true, Since: since},
	}
	devices = append(devices, link.Device{Name: "ahead", Type: "FortiGate", Reachable: true, Since: time.Now().Add(time.Hour)}, link.Device{Name: "just-now", Type: "FortiGate", Reachable: true, Since: time.Now().Add(time.Minute)})
	stop := relay(p.alice, func(context.Context) []link.Device { return devices })
	until(bob, "/devices", shown)
	shows("the list leads to it", bob, "/devices", `href="/devices/device?name=Site+1%2F%3Cb%3Efw%3C%2Fb%3E%26x"`, `href="/devices/device?name=silent"`)

	page := shows("a device that answers", bob, path, shown, ">Can be read<", ">FortiGate firewall<", "10.0.0.1", "Software version", "v8.0.1", "office", "3 December 2026 at 04:05",
		"Good to know:</strong> it is &lt;i&gt;new", "Review this firewall", `<a href="/questions" class="underline underline-offset-4">What can I ask?</a>`,
		`href="/devices/findings?device=Site+1%2F%3Cb%3Efw%3C%2Fb%3E%26x"`, "None of yours", "Nobody asked for this device")
	if strings.Contains(page, "hides it") || strings.Contains(page, "<b>fw") || strings.Contains(page, "Why it can't be read") || strings.Contains(page, "All calls about") {
		t.Errorf("a device that answers: %s", page)
	}
	page = shows("one that doesn't", bob, "/devices/device?name=silent", ">Can't be read<", "Functional level", "not known", "Why it can't be read:</strong> no &lt;i&gt;answer", "Tell an admin.", "What to do about it", "What can I ask?</a>",
		`href="/devices/findings?device=silent"`) // what was accepted is still there
	if strings.Contains(page, "Review this") || strings.Contains(page, ">Address<") {
		t.Errorf("a device that doesn't answer: %s", page)
	}
	if page = shows("one that doesn't, for an admin", p.alice, "/devices/device?name=silent", "What to do about it"); strings.Contains(page, "Tell an admin") {
		t.Errorf("an admin is sent to an admin: %s", page)
	}
	const clock = "Mostly it is the clock of the computer with the relay."
	shows("a time that has not come yet", bob, "/devices/device?name=ahead", clock)
	for _, name := range []string{"just-now", "silent"} {
		if page = shows("an ordinary time", bob, "/devices/device?name="+name, "since <time"); strings.Contains(page, clock) {
			t.Errorf("%s: a clock is wrong: %s", name, page)
		}
	}
	shows("a domain", bob, "/devices/device?name=corp", "Review this domain", "Accepted findings")
	page = shows("one without a review", bob, "/devices/device?name=core", ">Can be read<", "What can I ask?</a>")
	if strings.Contains(page, "Review this") || strings.Contains(page, "Accepted findings") {
		t.Errorf("a device without a review: %s", page)
	}
	// Where the button would be, the page says that there is no review for a kind.
	const none = "Besfort has no review for this kind of device. Ask your AI client about it instead."
	if strings.Contains(page, none) {
		t.Errorf("Besfort can review a switch, only this relay can't: %s", page)
	}
	page = shows("a UniFi console", bob, "/devices/device?name=wifi", none, ">UniFi console (WiFi and network)<", "Software version", "not known")
	if strings.Contains(page, "Review this") {
		t.Errorf("a UniFi console: %s", page)
	}
	if page = shows("a UniFi console that doesn't answer", bob, "/devices/device?name=wifi-off", ">Can't be read<"); strings.Contains(page, none) {
		t.Errorf("asking an AI client about a device that doesn't answer: %s", page)
	}
	// No relay says the version of a Veeam so far, so "not known" would look like a fault.
	if page = shows("a backup server", bob, "/devices/device?name=backup", none, ">Veeam backup server<", ">Relay<"); strings.Contains(page, "Software version") || strings.Contains(page, "not known") {
		t.Errorf("a backup server: %s", page)
	}

	if page = shows("a name that the audit trail hides", bob, "/devices/device?name="+likeAKey, "so the audit trail hides it", "If somebody asked for it"); strings.Contains(page, "Nobody asked") {
		t.Errorf("a name that the audit trail hides: %s", page)
	}

	// The AI clients: every device, this one, and another one.
	client := func(u store.User, id, name, devices string) {
		p.past(t, u, `INSERT INTO ai_connections (id, tenant_id, user_id, name, client_id, client_name, resource, connected_at, devices)
			VALUES ('`+id+`', '`+u.TenantID+`', '`+u.ID+`', '`+name+`', 'c', 'C', '`+publicAddress+`/mcp', now(), `+devices+`);
			INSERT INTO ai_tokens (token_hash, tenant_id, connection_id, kind, request, expires_at) VALUES ('`+id+`', '`+u.TenantID+`', '`+id+`', 'access', '{}', now() + interval '1 hour')`)
	}
	client(p.alice, "00000000-0000-4000-8000-000000000001", "alices laptop", "NULL")
	client(p.alice, "00000000-0000-4000-8000-000000000002", "alices other", "ARRAY['silent', 'quiet']")
	client(bob, "00000000-0000-4000-8000-000000000003", "bobs laptop", "ARRAY['"+name+"', 'silent']")
	client(p.carol, "00000000-0000-4000-8000-000000000004", "carols laptop", "NULL")
	page = shows("an admin", p.alice, path, "alices laptop", "yours, may read: Every device", "bobs laptop", "Bob (b@acme), may read: "+shown+", silent")
	if strings.Contains(page, "alices other") || strings.Contains(page, "carols") || strings.Contains(page, "your own") {
		t.Errorf("an admin sees the wrong clients: %s", page)
	}
	page = shows("a viewer", bob, path, "bobs laptop", "These are your own")
	if strings.Contains(page, "alices") || strings.Contains(page, "carols") {
		t.Errorf("a viewer sees the clients of others: %s", page)
	}

	// The newest ten calls, only of this device and organization.
	call := func(u store.User, tool, device string) {
		p.add(t, u, audit.Call{UserID: u.ID, User: "Somebody", Client: "C", Device: device, Tool: tool})
	}
	call(p.alice, "tool_oldest", name)
	for range 9 {
		call(p.alice, "tool_next", name)
	}
	call(p.alice, "tool_elsewhere", "silent")
	call(p.carol, "tool_of_carol", name)
	const all = "All calls about this device"
	if page = shows("ten calls", bob, path, "oldest", "Somebody, C, "); strings.Contains(page, all) || strings.Contains(page, "elsewhere") || strings.Contains(page, "carol") || strings.Count(page, `href="/audit/`) != 10 {
		t.Errorf("ten calls: %s", page)
	}
	call(p.alice, "tool_newest", name)
	page = shows("eleven calls", bob, path, "newest", `href="/audit?device=Site+1%2F%3Cb%3Efw%3C%2Fb%3E%26x"`, all)
	if strings.Contains(page, "oldest") || strings.Count(page, `href="/audit/`) != 10 || strings.Index(page, "newest") > strings.Index(page, "next</a>") {
		t.Errorf("eleven calls: %s", page)
	}

	call(p.alice, "tool_once", "gone") // somebody asked for it, and now the relay has no such device
	unknown("a device that is gone", bob, "/devices/device?name=gone")
	cantSay("another organization", p.carol, "silent")
	for when, query := range map[string]string{"another name": "?name=other", "no name": "", "an empty name": "?name=", "not UTF-8": "?name=%ff", "a zero": "?name=a%00", "too long": "?name=" + strings.Repeat("a", 401)} {
		unknown(when, bob, "/devices/device"+query)
	}

	// Without the list of the relay, a device is known when somebody asked for it, or when an AI client that this
	// person sees was given it by name.
	call(p.alice, "tool_wrong", audit.UnknownDevice)
	call(p.alice, "tool_hidden", audit.WithoutSecrets(likeAKey)) // as the gateway does it
	// What was accepted, for one device that somebody asked for, one that nobody did, and one without a review.
	for _, device := range []string{name, "corp", "core"} {
		p.past(t, p.alice, `INSERT INTO accepted_findings (tenant_id, device, check_id, severity, objects, reason, user_name) VALUES ('`+p.alice.TenantID+`', '`+device+`', 'c', 'high', '{"rule 1": "x"}', 'r', 'A')`)
	}
	shows("accepted findings of a device without a review", bob, "/devices/device?name=core", `href="/devices/findings?device=core"`)
	const nobody = "so nobody can review this device right now"
	if page = shows("the list while the relay is there", bob, "/devices/findings?device=corp", "Review this domain"); strings.Contains(page, nobody) {
		t.Errorf("the relay is there: %s", page)
	}
	if page = shows("the devices while the relay is there", bob, "/devices", ">corp<"); strings.Contains(page, "Accepted findings") {
		t.Errorf("the relay is there: %s", page)
	}
	p.past(t, p.alice, `ALTER TABLE accepted_findings RENAME TO away`)
	shows("when the accepted findings can't be read", bob, "/devices/device?name=core", ">Can be read<")
	p.past(t, p.alice, `ALTER TABLE away RENAME TO accepted_findings`)
	if err := p.srv.names.Set(t.Context(), p.alice, names.Name{Device: "wifi", Name: "Attic"}, nil); err != nil {
		t.Fatal(err)
	}
	stop()
	until(bob, path, away)
	shows("the relay is away, with accepted findings", bob, path, `href="/devices/findings?device=Site+1%2F%3Cb%3Efw%3C%2Fb%3E%26x"`)
	shows("a device that only has accepted findings", bob, "/devices/device?name=corp", away, `href="/devices/findings?device=corp"`)
	shows("the list while the relay is away", bob, "/devices/findings?device=corp", nobody, `href="/devices/device?name=corp"`, "Reason:</strong> r")
	page = shows("the devices while the relay is away", bob, "/devices", ">Accepted findings<", `href="/devices/findings?device=corp"`, "</a>: 1 accepted finding<")
	if strings.Contains(page, "any more") || strings.Contains(page, "Names without a device") {
		t.Errorf("the relay is away, so nobody knows that a device is gone: %s", page)
	}
	if page = shows("a device without them", p.alice, "/devices/device?name=quiet", away); strings.Contains(page, "Accepted findings") {
		t.Errorf("nothing was accepted for it: %s", page)
	}
	page = shows("the relay is away", bob, path, shown, "bobs laptop", "newest", "See the relay")
	if strings.Contains(page, ">Can be read<") || strings.Contains(page, "Review this") || strings.Contains(page, "What can I ask") {
		t.Errorf("the relay is away: %s", page)
	}
	shows("only given to an AI client", p.alice, "/devices/device?name=quiet", away, "alices other", "Nobody asked for this device")
	for _, name := range []string{"made-up", "quiet", likeAKey, audit.WithoutSecrets(likeAKey), audit.UnknownDevice} {
		cantSay("while the relay is away", bob, name)
	}

	// A relay that has just started has not told its devices yet.
	relay(p.carol, func(ctx context.Context) []link.Device { <-ctx.Done(); return nil })
	until(p.carol, "/devices", "Waiting for the relay")
	shows("the relay has just started", p.carol, path, away, "of_<wbr>carol")
	cantSay("the relay has just started", p.carol, "silent")
}

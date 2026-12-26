package server

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/besfort-ai/relay/pkg/link"

	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/names"
	"github.com/besfort-ai/besfort/internal/store"
)

type noNames struct{}

func (noNames) All(context.Context, string) (map[string]names.Name, error) {
	return nil, context.DeadlineExceeded
}
func (noNames) Set(context.Context, store.User, names.Name, []string) error {
	return context.DeadlineExceeded
}

func TestNameADevice(t *testing.T) {
	p := newPortal(t)
	p.startRelays(t)
	bob := p.viewer(t)
	id, key, err := link.Enroll(t.Context(), p.url, link.Network{}, p.code(t, p.alice), "office")
	if err != nil {
		t.Fatal(err)
	}
	var without atomic.Bool // the relay no longer has fw1
	relay := &link.Relay{Server: p.url, ID: id, Key: key, Version: "v1", Tools: []link.Tool{{Name: "review_firewall", Access: link.ReadOnly}},
		Run: func(context.Context, link.Call) link.Result { return link.Result{} },
		Devices: func(context.Context) (list []link.Device) {
			for i := range 12 { // so many that the page has a search
				list = append(list, link.Device{Name: fmt.Sprintf("fw%d", i), Type: "FortiGate", Reachable: true, Since: time.Now()})
			}
			if without.Load() {
				list = slices.Delete(list, 1, 2)
			}
			return list
		}}
	connected, stop := context.WithCancel(t.Context())
	defer stop()
	go func() { _ = relay.Connect(connected) }()
	shows := func(u store.User, want string) string { // waits until "Devices" shows it
		t.Helper()
		for end := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
			if _, body := p.get(t, &u, "/devices"); strings.Contains(body, want) {
				return body
			} else if time.Now().After(end) {
				t.Fatal(body)
			}
		}
	}
	shows(bob, "fw11")
	const page = "/devices/device?name=fw1"
	send := func(u store.User, part bool, form url.Values) (status int, to, body string) {
		t.Helper()
		r, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, p.url+"/devices/device/name", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		if part {
			r.Header.Set("HX-Request", "true")
		}
		r.AddCookie(p.cookies[u.ID])
		client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		res, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res.StatusCode, res.Header.Get("HX-Redirect") + res.Header.Get("Location"), string(b)
	}
	save := func(u store.User, part bool, device, name, note string) (status int, to, body string) {
		t.Helper()
		return send(u, part, url.Values{"device": {device}, "name": {name}, "note": {note}})
	}
	remove := func(u store.User, device string) (status int, to, body string) { // the button beside a name without a device
		t.Helper()
		return send(u, false, url.Values{"device": {device}, "gone": {"yes"}})
	}
	if _, body := p.get(t, &bob, page); strings.Contains(body, "name-device") {
		t.Error("a viewer gets the form")
	}
	if _, body := p.get(t, &p.alice, page); !strings.Contains(body, "Give it a name people know") {
		t.Errorf("an admin gets no form: %s", body)
	}
	if status, _, _ := save(bob, true, "fw1", "x", ""); status != http.StatusForbidden {
		t.Errorf("a viewer: %d", status)
	}
	for name, c := range map[string]struct{ device, name, want string }{
		"a device that isn't there": {"other", "x", "no longer has this device"},
		"the name of another one":   {"fw1", " fw2 ", "another device has this name"},
		"with other letters":        {"fw1", "FW2", "another device has this name"},
		"with a hidden character":   {"fw1", "fw2\ufe0f", "another device has this name"},
		"a hidden space":            {"fw1", "fw2\u3164", "Some emoji hold such a character"},
		"a long name":               {"fw1", strings.Repeat("a", 61), "up to 60 characters"},
	} {
		if status, to, body := save(p.alice, true, c.device, c.name, "keep <this>"); status != http.StatusOK || to != "" || !strings.Contains(body, c.want) || !strings.Contains(body, "keep &lt;this&gt;") {
			t.Errorf("%s: %d %q %s", name, status, to, body)
		}
		if status, _, body := save(p.alice, false, c.device, c.name, ""); status != http.StatusBadRequest || !strings.Contains(body, c.want) {
			t.Errorf("%s, without a script: %d %s", name, status, body)
		}
	}
	if status, to, _ := save(p.alice, true, "fw1", "Main <b>office</b>", "Ask Kim & Lee"); status != http.StatusNoContent || to != page {
		t.Fatalf("saved: %d %q", status, to)
	}
	if status, to, _ := save(p.alice, false, "fw2", "fw2", ""); status != http.StatusSeeOther || to != "/devices/device?name=fw2" {
		t.Errorf("its own name, without a script: %d %q", status, to)
	}
	const name, note = "Main &lt;b&gt;office&lt;/b&gt;", "Ask Kim &amp; Lee"
	p.add(t, p.alice, audit.Call{UserID: p.alice.ID, User: "Alice", Client: "c", Relay: "office", Device: "fw1", Tool: "list", Decision: audit.Allowed, Outcome: audit.OK})
	record := p.lastRecord(t, p.alice)
	for path, want := range map[string][]string{
		"/devices": {name, note}, "/devices?q=main": {name, "1 of 12 devices"}, "/devices?q=kim": {name}, page: {name, note},
		"/devices/findings?device=fw1": {name}, "/audit": {`>fw1 (` + name + `)</option>`, "fw1: now &#34;Main"}, fmt.Sprintf("/audit/%d", record.Seq): {name},
	} {
		status, body := p.get(t, &bob, path)
		for _, w := range want {
			if status != http.StatusOK || !strings.Contains(body, w) {
				t.Errorf("%s: %d, without %q: %s", path, status, w, body)
			}
		}
		if strings.Contains(body, "Main <b>") {
			t.Errorf("%s: the name is not escaped", path)
		}
	}
	// The relay loses the device. Its name can still be removed, but nothing else.
	const gone = "Names without a device"
	if _, body := p.get(t, &p.alice, "/devices"); strings.Contains(body, gone) {
		t.Error("the device is there, and its name stands under those without one")
	}
	if status, _, body := remove(p.alice, "fw1"); status != http.StatusBadRequest || !strings.Contains(body, "the relay has this device again") {
		t.Errorf("the device came back while the page was open: %d %s", status, body)
	}
	if _, body := p.get(t, &p.alice, page); !strings.Contains(body, name) || !strings.Contains(body, note) {
		t.Errorf("it lost its name: %s", body)
	}
	without.Store(true)
	stop()
	shows(p.alice, "has no connection")
	if status, _, body := remove(p.alice, "fw1"); status != http.StatusBadRequest || !strings.Contains(body, "not connected") {
		t.Errorf("nobody knows whether it is gone: %d %s", status, body)
	}
	go func() { _ = relay.Connect(t.Context()) }()
	body := shows(p.alice, gone)
	_, section, _ := strings.Cut(body, gone)
	if !strings.Contains(section, name) || !strings.Contains(section, note) || !strings.Contains(section, `aria-label="Remove name and note of fw1"`) || strings.Contains(section, "fw2") {
		t.Errorf("the part for names without a device: %s", section)
	}
	if body = shows(bob, gone); strings.Contains(body, "Remove name") || !strings.Contains(body, "An admin can remove them") {
		t.Errorf("a viewer gets the button: %s", body)
	}
	if status, _, _ := remove(bob, "fw1"); status != http.StatusForbidden {
		t.Errorf("a viewer removes it: %d", status)
	}
	if status, _, body := save(p.alice, false, "fw1", "", "a new note"); status != http.StatusBadRequest || !strings.Contains(body, "no longer has this device") {
		t.Errorf("a new note for a device that is gone: %d %s", status, body)
	}
	if status, _, body := save(p.alice, false, "fw1", "", ""); status != http.StatusBadRequest || !strings.Contains(body, "no longer has this device") {
		t.Errorf("the form of its own page, sent when it is gone: %d %s", status, body)
	}
	if !strings.Contains(section, `<input type="hidden" name="gone" value="yes">`) {
		t.Errorf("the button doesn't say that the device is gone: %s", section)
	}
	if status, to, _ := remove(p.alice, "fw1"); status != http.StatusSeeOther || to != "/devices" {
		t.Errorf("removed: %d %q", status, to)
	}
	if _, body := p.get(t, &p.alice, "/devices"); strings.Contains(body, gone) {
		t.Errorf("it is still there: %s", body)
	}
	if r := p.lastRecord(t, p.alice); r.Change != audit.DeviceNamed || r.Target != "fw1" || r.To != "no name" {
		t.Errorf("the record: %+v", r)
	}
	// The pages of the devices show also without the names.
	p.srv.names = noNames{}
	for _, path := range []string{"/devices", "/devices/device?name=fw2", "/audit"} {
		if status, _ := p.get(t, &bob, path); status != http.StatusOK {
			t.Errorf("%s without the names: %d", path, status)
		}
	}
	if status, _, body := save(p.alice, true, "fw2", "x", ""); status != http.StatusOK || !strings.Contains(body, "cannot store it at the moment") {
		t.Errorf("without a database: %d %s", status, body)
	}
}

// The name on the relay always stands first, and what people call it beside it. A question to copy has only the first.
func TestTheNameStandsBesideTheDevice(t *testing.T) {
	p := newPortal(t)
	p.startRelays(t)
	bob := p.viewer(t)
	id, key, err := link.Enroll(t.Context(), p.url, link.Network{}, p.code(t, p.alice), "office")
	if err != nil {
		t.Fatal(err)
	}
	relay := &link.Relay{Server: p.url, ID: id, Key: key, Version: "v1",
		Tools: []link.Tool{{Name: "review_firewall", Access: link.ReadOnly, InputSchema: []byte(`{"type":"object","properties":{"device":{"type":"string"},"offset":{"type":"integer"},"limit":{"type":"integer"}}}`)}},
		Run:   func(context.Context, link.Call) link.Result { return link.Result{Texts: []string{"nothing"}} },
		Devices: func(context.Context) []link.Device {
			return []link.Device{{Name: "fw1", Type: "FortiGate", Reachable: true, Since: time.Now()}, {Name: "fw2", Type: "FortiGate", Since: time.Now()}}
		}}
	go func() { _ = relay.Connect(t.Context()) }()
	ok := audit.Call{UserID: "id-ann", User: "Ann", Client: "c", Relay: "office", Tool: "list"}
	var calls []string // for fw1, for a device without a name, and without a device
	for _, device := range []string{"fw1", "fw3", ""} {
		ok.Device = device
		calls = append(calls, fmt.Sprint(p.add(t, p.alice, ok).Seq))
	}
	pages := func() map[string]string {
		t.Helper()
		all := map[string]string{}
		for _, path := range []string{"/", "/questions", "/audit", "/devices"} {
			status, page := p.get(t, &bob, path)
			if status != http.StatusOK {
				t.Fatalf("%s: %d", path, status)
			}
			all[path] = page
		}
		return all
	}
	for end := time.Now().Add(10 * time.Second); !strings.Contains(pages()["/devices"], "fw2"); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the relay does not tell its devices")
		}
	}
	p.past(t, p.alice, `INSERT INTO accepted_findings (tenant_id, device, check_id, severity, objects, reason, user_name)
		SELECT DISTINCT tenant_id, 'old', 'any-any', 'high', '{"rule 1": "x"}'::jsonb, 'x', 'x' FROM users`)
	const question = ">Review fw1. What should I look at first, and why?</span>"
	has := func(when string, want map[string]string) {
		t.Helper()
		all := pages()
		for path, text := range want {
			if !strings.Contains(all[path], text) {
				t.Errorf("%s, %s lacks %q: %s", when, path, text, all[path])
			}
		}
		if !strings.Contains(all["/questions"], question) {
			t.Errorf("%s, the question to copy: %s", when, all["/questions"])
		}
	}
	const today = "The names that people gave to devices are those of today. They are not a part of the records."
	if strings.Contains(pages()["/audit"], today) {
		t.Error("without names, the audit trail talks about them")
	}
	has("without names", map[string]string{"/": "The relay can&#39;t read the device fw2. Tell an admin.", "/questions": ">fw1, fw2</p>", "/devices": ">old</a>: 1 accepted finding<"})
	row := func(number string) []string {
		t.Helper()
		return cells(pages()["/audit"], number)
	}
	if got := row(calls[0]); got[1] != "list Allowed fw1, Ann, c" || got[2] != "fw1" {
		t.Errorf("a row without a name: %q", got)
	}

	for device, name := range map[string]string{"fw1": "x), Bob, <office>", "fw2": "Branch", "old": "Attic"} {
		if err := p.srv.names.Set(t.Context(), p.alice, names.Name{Device: device, Name: name, Note: "Ask Kim"}, nil); err != nil {
			t.Fatal(err)
		}
	}
	has("with names", map[string]string{"/": "The relay can&#39;t read the device fw2 (Branch). Tell an admin.",
		"/questions": ">fw1 (x), Bob, &lt;office&gt;), fw2 (Branch)</p>", "/devices": ">old</a> (Attic): 1 accepted finding<", "/audit": today})
	if got := row(calls[0]); got[1] != "list Allowed fw1, Ann, c Known as x), Bob, &lt;office&gt;" || got[2] != "fw1 x), Bob, &lt;office&gt;" {
		t.Errorf("a row with a name: %q", got)
	}
	for _, number := range calls[1:] {
		if got := row(number); strings.Contains(strings.Join(got, " "), "Bob") {
			t.Errorf("row %s has the name of another device: %q", number, got)
		}
	}
	if status, page := p.review(t, t.Context(), bob, "device=fw1"); status != http.StatusOK || !strings.Contains(page, "Review of fw1</h1>") || !strings.Contains(page, ">x), Bob, &lt;office&gt;</p>") {
		t.Errorf("the review: %d %s", status, page)
	}
	if err := p.srv.names.Set(t.Context(), p.carol, names.Name{Device: "fw1", Name: "Of somebody else"}, nil); err != nil {
		t.Fatal(err)
	}
	for path, page := range pages() {
		if strings.Contains(page, "Of somebody else") || strings.Contains(page, "<office>") {
			t.Errorf("%s shows the name of another organization, or markup: %s", path, page)
		}
	}
}

// The search of the audit trail goes by the names of today, and only by those of the own organization.
func TestTheSearchFindsTheNameThatPeopleKnow(t *testing.T) {
	p := newPortal(t)
	p.startRelays(t)
	call := audit.Call{UserID: "id-ann", User: "Ann", Client: "c", Relay: "office", Tool: "list"}
	add := func(u store.User, tool, device string) string {
		call.Tool, call.Device = tool, device
		return fmt.Sprint(p.add(t, u, call).Seq)
	}
	first, plain, second := add(p.alice, "list", "fw1"), add(p.alice, "list", "fw2"), add(p.alice, "status", "fw1")
	theirs := add(p.carol, "list", "fw1")
	add(p.alice, "list", "")
	name := func(u store.User, device, name, note string) {
		t.Helper()
		if err := p.srv.names.Set(t.Context(), u, names.Name{Device: device, Name: name, Note: note}, nil); err != nil {
			t.Fatal(err)
		}
	}
	finds := func(u store.User, query string, want ...string) {
		t.Helper()
		if status, page := p.get(t, &u, "/audit?"+query); status != http.StatusOK || !slices.Equal(calls(page), want) {
			t.Errorf("%s: %d, finds %v, want %v", query, status, calls(page), want)
		}
	}
	finds(p.alice, "q=main+office")
	name(p.alice, "fw1", "Firewall MAIN office", "Ask Kim")
	name(p.alice, "fw3", "Main office, spare", "") // without a call
	name(p.carol, "fw2", "Branch", "")
	for _, q := range []string{"q=main+office", "q=Firewall", "q=++WALL+m++", "q=main&device=fw1", "q=main&kind=calls"} {
		finds(p.alice, q, second, first)
	}
	finds(p.alice, "q=main&tool=status", second)
	finds(p.alice, "q=main&before="+second, first)
	finds(p.alice, "q=main&device=fw2")
	finds(p.alice, "q=fw", second, plain, first)
	for _, q := range []string{"q=kim", "q=%25", "q=main_office", "q=branch", "q=spare", "q=%27+OR+true+--"} { // a note, no pattern, of others, without a call, no SQL
		finds(p.alice, q)
	}
	finds(p.carol, "q=main")
	name(p.carol, "fw1", "Main entrance", "")
	finds(p.carol, "q=main", theirs)
	name(p.alice, "fw1", "Warehouse", "")
	finds(p.alice, "q=main")
	finds(p.alice, "q=ware", second, first)
	name(p.alice, "fw1", "", "Ask Kim")
	finds(p.alice, "q=ware")
}

func TestManyNamesWithoutDevice(t *testing.T) {
	called := map[string]names.Name{}
	for i := range 23 {
		d := fmt.Sprintf("fw%02d", i)
		called[d] = names.Name{Device: d, Name: "x"}
	}
	gone, more := namesWithoutDevice(called, []link.Device{{Name: "fw00"}, {Name: "other"}})
	if len(gone) != 20 || !more || gone[0].Device != "fw01" || len(called) != 23 {
		t.Errorf("%d, more: %t, of %d: %+v", len(gone), more, len(called), gone)
	}
	if gone, more = namesWithoutDevice(called, []link.Device{{Name: "fw00"}, {Name: "fw05"}, {Name: "fw09"}}); len(gone) != 20 || more {
		t.Errorf("exactly 20: %d, more: %t", len(gone), more)
	}
}

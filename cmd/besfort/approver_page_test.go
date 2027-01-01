//go:build !windows

// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/internal/change"
	"github.com/besfort-ai/besfort/internal/change/passkey/browser"
)

const approvePage = "https://approve.example.com"

func browserOn(t *testing.T, address string) *browser.Browser {
	t.Helper()
	b := newBrowser(t)
	b.Origin = address
	return b
}

func startOf(who string, b *browser.Browser) string {
	return approverCode(b.Origin, who, b.ID(), b.Public())[:4] + "\n"
}

func settingsOf(t *testing.T, cfg string) (file changesConfig) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(filepath.Dir(cfg), "changes.json"))
	if err != nil {
		t.Fatal(err)
	}
	if file, _, err = readChanges(b); err != nil {
		t.Fatal(err)
	}
	return file
}

// writeSettings puts these parts beside the device into changes.json.
func writeSettings(t *testing.T, cfg, more string) {
	t.Helper()
	text := `{"fortigate":[{"name":"edge","credential":"env:FGT_CHANGE"}],` + more + `}`
	if err := os.WriteFile(filepath.Join(filepath.Dir(cfg), "changes.json"), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func entry(person, page string, b *browser.Browser) string {
	if page != "" {
		page = fmt.Sprintf(`"page":%q,`, page)
	}
	return fmt.Sprintf(`{%s"person":%q,"id":%q,"public_key":%q}`, page, person, b.ID(), b.Public())
}

func setClock(t *testing.T, now time.Time) *time.Time {
	t.Helper()
	was := changeClock
	changeClock = func() time.Time { return now }
	t.Cleanup(func() { changeClock = was })
	return &now
}

// pageOf is the page that stands at this passkey, or nothing.
func pageOf(p passkeyConfig) string {
	if p.Page == nil {
		return ""
	}
	return *p.Page
}

// preparedPage prepares a change and opens its page.
func preparedPage(t *testing.T, ask func(who, tool, args string, only []string) (bool, string), comment string) (next string, p page) {
	t.Helper()
	failed, text := ask("ann", "prepare_change", strings.Replace(wishFor5, "new text", comment, 1), nil)
	var a changeAnswer
	if err := json.Unmarshal([]byte(text), &a); failed || err != nil {
		t.Fatalf("%v %s", err, text)
	}
	failed, text = ask("ann", "change_preview", fmt.Sprintf(`{"id":%q}`, a.Change), nil)
	if err := json.Unmarshal([]byte(text), &p); failed || err != nil {
		t.Fatalf("%v %s", err, text)
	}
	return a.Next, p
}

func signArgsOf(t *testing.T, p page, b *browser.Browser) string {
	t.Helper()
	sum, err := hex.DecodeString(p.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	s, err := json.Marshal(map[string]any{"id": p.Change, "signed": b.Sign(sum)})
	if err != nil {
		t.Fatal(err)
	}
	return string(s)
}

// A person has a passkey for the app and gets one for another page. From then on, only that page counts, and the link stays.
func TestApprovedOnAnotherPage(t *testing.T) {
	typedByPerson(t)
	cfg, fgt, _ := changeable(t)
	now := setClock(t, time.Now())
	old, b := newBrowser(t), browserOn(t, approvePage)
	writeSettings(t, cfg, fmt.Sprintf(`"app":%q,"passkeys":[%s]`, app, entry("ann", "", old)))
	ask := serverAsks(t, cfg)
	if next, p := preparedPage(t, ask, "new text"); !slices.Equal(p.On, []string{app}) || !strings.Contains(next, app+"/changes/") || !strings.Contains(next, "approve it with their passkey. You") {
		t.Errorf("a file from before: %q %s", p.On, next)
	}
	offer := func(b *browser.Browser) bool {
		failed, _ := ask("ann", "approver_offer", offerOf(b.Origin, b), nil)
		return !failed
	}
	if offer(b) {
		t.Error("a page that nobody named")
	}
	before := settingsOf(t, cfg)
	ended, out := addApprover(cfg, "", "add", "--page", "https://Approve.Example.com:443")
	if ended != 0 || !strings.Contains(out, "on the page Changes of the Besfort server, which leads to this address: "+approvePage+"\n") || strings.Contains(out, "Open ") || len(settingsOf(t, cfg).Passkeys) != len(before.Passkeys) {
		t.Fatalf("%d %s", ended, out)
	}
	for _, other := range []string{"https://example.com", approvePage + ":8443", "https://x.approve.example.com"} {
		if offer(browserOn(t, other)) {
			t.Errorf("%s was not named", other)
		}
	}
	*now = now.Add(time.Hour + time.Second)
	if offer(b) {
		t.Error("the page is still open after an hour")
	}
	if ended, out := addApprover(cfg, "", "add", "--page", approvePage); ended != 0 || !offer(b) {
		t.Fatal(out)
	}
	if ended, out := addApprover(cfg, startOf("ann", b), "add"); ended == 0 || !strings.Contains(out, "no new passkey waits") {
		t.Errorf("without the address: %d %s", ended, out)
	}
	if ended, out := addApprover(cfg, startOf("ann", b), "add", "--page", approvePage); ended != 0 || !strings.Contains(out, "Page:    "+approvePage+"\n") {
		t.Fatalf("%d %s", ended, out)
	}
	file := settingsOf(t, cfg)
	if want := []passkeyConfig{{Person: "ann", ID: b.ID(), PublicKey: b.Public(), Page: new(approvePage)}}; !reflect.DeepEqual(file.Passkeys, want) || file.App != app || len(file.FortiGate) != 1 {
		t.Fatalf("%+v", file)
	}

	ask = serverAsks(t, cfg) // started again
	next, p := preparedPage(t, ask, "new text")
	if !slices.Equal(p.On, []string{approvePage}) || !strings.Contains(next, app+"/changes/"+p.Change+" ") || !strings.Contains(next, "with their passkey on "+approvePage+".") {
		t.Errorf("%q %s", p.On, next)
	}
	for _, wrong := range []*browser.Browser{old, {Key: b.Key, Origin: app}, {Key: b.Key, Origin: "https://example.com"}, {Key: b.Key, Origin: approvePage, Site: "example.com"}} {
		if failed, text := ask("ann", "change_sign", signArgsOf(t, p, wrong), nil); !failed {
			t.Errorf("%s: %s", wrong.Origin, text)
		}
	}
	if len(fgt.Changes()) != 0 {
		t.Fatal("something was changed")
	}
	if failed, text := ask("ann", "change_sign", signArgsOf(t, p, b), nil); failed || fgt.Rule(5)["comments"] != "new text" || strings.Contains(text, `"approve_on"`) || !strings.Contains(text, `"can_go_back_here":true`) {
		t.Fatal(text)
	}
	// The next person needs no address: the page is known from the first key.
	c := browserOn(t, approvePage)
	if failed, text := ask("bob", "approver_offer", offerOf(approvePage, c), nil); failed {
		t.Fatal(text)
	}
	if ended, out := addApprover(cfg, startOf("bob", c), "add"); ended != 0 {
		t.Fatal(out)
	}
	if file := settingsOf(t, cfg); len(file.Passkeys) != 2 || file.Passkeys[1].Person != "bob" || pageOf(file.Passkeys[1]) != approvePage {
		t.Errorf("%+v", file.Passkeys)
	}
}

// A new passkey takes the place of the old ones of this person in one step. Only a yes keeps them.
func TestANewPasskeyReplacesTheOldOne(t *testing.T) {
	typedByPerson(t)
	for typed, want := range map[string]int{"": 1, "\n": 1, "no\n": 1, "y\n": 1, "yes\n": 3, " YES \n": 3} {
		cfg, _, _ := changeable(t)
		first, second, bobs, b := newBrowser(t), browserOn(t, approvePage), newBrowser(t), newBrowser(t)
		writeSettings(t, cfg, fmt.Sprintf(`"app":%q,"passkeys":[%s,%s,%s]`, app, entry("ann", "", first), entry("bob", "", bobs), entry("ann", approvePage, second)))
		if failed, text := serverAsks(t, cfg)("ann", "approver_offer", offerOf(app, b), nil); failed {
			t.Fatal(text)
		}
		ended, out := addApprover(cfg, startOf("ann", b)+typed, "add")
		if ended != 0 || !strings.Contains(out, `"ann" has 2 already`) {
			t.Fatalf("%q: %d %s", typed, ended, out)
		}
		var anns, bobsLeft []passkeyConfig
		for _, p := range settingsOf(t, cfg).Passkeys {
			if p.Person == "ann" {
				anns = append(anns, p)
			} else {
				bobsLeft = append(bobsLeft, p)
			}
		}
		if len(anns) != want || anns[want-1].ID != b.ID() || anns[want-1].Page != nil || len(bobsLeft) != 1 || bobsLeft[0].ID != bobs.ID() {
			t.Errorf("%q: %+v", typed, anns)
		}
		if got := strings.Contains(out, "takes the place"); got != (want == 1) {
			t.Errorf("%q: %s", typed, out)
		}
	}
}

// Ctrl+C at the question about the old passkey ends it, and neither adds nor replaces one.
func TestStopBeforeAPasskeyIsReplaced(t *testing.T) {
	typedByPerson(t)
	cfg, _, _ := changeable(t)
	old, b := newBrowser(t), newBrowser(t)
	writeSettings(t, cfg, fmt.Sprintf(`"app":%q,"passkeys":[%s]`, app, entry("ann", "", old)))
	if failed, text := serverAsks(t, cfg)("ann", "approver_offer", offerOf(app, b), nil); failed {
		t.Fatal(text)
	}
	ctx, stop := context.WithTimeout(t.Context(), 20*time.Second)
	defer stop()
	stdin, writer := io.Pipe()
	defer writer.Close()
	go func() {
		_, _ = io.WriteString(writer, startOf("ann", b))
		_, _ = io.WriteString(writer, "y") // it asks the second question now, and the line has no end
		stop()
	}()
	var out bytes.Buffer
	if err := cmdApprover(ctx, cfg, []string{"add"}, stdin, &out); err != nil || !strings.Contains(out.String(), "Keep them, too?") || !strings.HasSuffix(out.String(), "\nNothing was done.\n") {
		t.Errorf("%v %s", err, &out)
	}
	if file := settingsOf(t, cfg); len(file.Passkeys) != 1 || file.Passkeys[0].ID != old.ID() {
		t.Errorf("%+v", file.Passkeys)
	}
}

// The last day counts until its end in UTC. After it, a key without a page is none, and none can be added.
func TestLastDayInTheSettings(t *testing.T) {
	typedByPerson(t)
	cfg, fgt, _ := changeable(t)
	now := setClock(t, time.Date(2027, 1, 31, 23, 59, 0, 0, time.UTC))
	old, b := newBrowser(t), browserOn(t, approvePage)
	both := `"app":%q,"app_passkeys_until":"2027-01-31","passkeys":[` + entry("ann", "", old) + "," + entry("ann", "https://Approve.example.com", b) + "]"
	writeSettings(t, cfg, fmt.Sprintf(both, app))
	ask := serverAsks(t, cfg)
	next, p := preparedPage(t, ask, "new text")
	if !slices.Equal(p.On, []string{app, approvePage}) || !strings.Contains(next, "approve it with their passkey. You") {
		t.Errorf("on the last day: %q %s", p.On, next)
	}
	fresh := newBrowser(t)
	if failed, text := ask("ann", "approver_offer", offerOf(app, fresh), nil); failed {
		t.Fatal(text)
	}
	*now = now.Add(time.Minute)
	if failed, text := ask("ann", "change_sign", signArgsOf(t, p, old), nil); !failed || !strings.Contains(text, "last day of this passkey is over") {
		t.Errorf("after the last day: %s", text)
	}
	if _, text := ask("ann", "change_preview", fmt.Sprintf(`{"id":%q}`, p.Change), nil); !strings.Contains(text, `"approve_on":["`+approvePage+`"]`) {
		t.Error(text)
	}
	path := filepath.Join(filepath.Dir(cfg), "changes.json")
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	ended, out := addApprover(cfg, startOf("ann", fresh), "add")
	if after, err := os.ReadFile(path); ended == 0 || !strings.Contains(out, "--page") || err != nil || !bytes.Equal(before, after) {
		t.Errorf("%d %s", ended, out)
	}
	if failed, text := ask("ann", "change_sign", signArgsOf(t, p, b), nil); failed || fgt.Rule(5)["comments"] != "new text" {
		t.Error(text)
	}
	// With the address of the app at the key, it is one with an address of its own. The last day stays in the file.
	if ended, out := addApprover(cfg, startOf("ann", fresh), "add", "--page", app); ended != 0 {
		t.Fatal(out)
	}
	if file := settingsOf(t, cfg); len(file.Passkeys) != 1 || pageOf(file.Passkeys[0]) != app || file.AppUntil == nil || *file.AppUntil != "2027-01-31" {
		t.Errorf("%+v", file)
	}
	// Nobody has a key any more: the user hears of the command at the relay's computer.
	writeSettings(t, cfg, fmt.Sprintf(`"app":%q,"app_passkeys_until":"2027-01-31","passkeys":[%s]`, app, entry("ann", "", old)))
	if next, p := preparedPage(t, serverAsks(t, cfg), "another text"); p.On != nil || !strings.Contains(next, "besfort approve "+p.Change) {
		t.Errorf("%q %s", p.On, next)
	}
}

// Without "app", a new passkey would be one without a page of its own. After the last day, none of those is added.
func TestNoPasskeyWithoutAPageAfterTheLastDay(t *testing.T) {
	typedByPerson(t)
	cfg, _, _ := changeable(t)
	setClock(t, time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC))
	b := newBrowser(t)
	writeSettings(t, cfg, `"app_passkeys_until":"2027-01-31"`)
	if failed, text := serverAsks(t, cfg)("ann", "approver_offer", offerOf(app, b), nil); failed {
		t.Fatal(text)
	}
	path := filepath.Join(filepath.Dir(cfg), "changes.json")
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	ended, out := addApprover(cfg, startOf("ann", b), "add")
	if after, err := os.ReadFile(path); ended == 0 || !strings.Contains(out, `"app"`) || !strings.Contains(out, "--page") || err != nil || !bytes.Equal(before, after) {
		t.Errorf("%d %s", ended, out)
	}
}

// What can't be right opens no page and changes no file. A mistake in the new parts turns changes off, and reading goes on.
func TestPageRefused(t *testing.T) {
	cfg, _, _ := changeable(t)
	named := filepath.Join(filepath.Dir(cfg), pageFile)
	if ended, out := addApprover(cfg, "", "add", "--page", approvePage); ended == 0 || !strings.Contains(out, `"app"`) {
		t.Errorf("without the address of the app: %d %s", ended, out)
	}
	writeSettings(t, cfg, fmt.Sprintf(`"app":%q`, app))
	if ended, out := addApprover(cfg, "", "add", "--page", approvePage); ended == 0 || !strings.Contains(out, "in a terminal") {
		t.Errorf("%d %s", ended, out)
	}
	typedByPerson(t)
	for _, args := range [][]string{{"--page", ""}, {"--page", "http://approve.example.com"}, {"--page", approvePage + "/changes"}, {"--page"}, {"--page", approvePage, "ann"}, {approvePage}} {
		if ended, out := addApprover(cfg, "", append([]string{"add"}, args...)...); ended == 0 {
			t.Errorf("%q: %s", args, out)
		}
	}
	if _, err := os.Stat(named); !os.IsNotExist(err) {
		t.Errorf("a page was opened: %v", err)
	}
	for _, text := range []string{"", "{", `{"page":"http://approve.example.com","until":"2099-01-01T00:00:00Z"}`, `{"page":"https://approve.example.com"}`} {
		if err := os.WriteFile(named, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := expectedPage(filepath.Dir(cfg)); got != "" {
			t.Errorf("%s: %q", text, got)
		}
	}
	for _, more := range []string{`"app_passkeys_until":"soon"`, `"app":"` + app + `","passkeys":[` + entry("ann", "https://approve.example.com/x", newBrowser(t)) + `]`,
		`"app":"` + app + `","passkeys":[` + strings.Replace(entry("ann", "", newBrowser(t)), "{", `{"page":"",`, 1) + `]`} {
		writeSettings(t, cfg, more)
		ask := serverAsks(t, cfg)
		if failed, out := ask("ann", "prepare_change", wishFor5, nil); !failed {
			t.Errorf("%s: %s", more, out)
		}
		if failed, out := ask("ann", "list_devices", `{}`, nil); failed || !strings.Contains(out, "edge") {
			t.Errorf("%s: reading doesn't go on: %s", more, out)
		}
	}
}

// newPages is what approver_page says to this person.
func newPages(t *testing.T, ask func(who, tool, args string, only []string) (bool, string), who string) (a change.Takes) {
	t.Helper()
	failed, text := ask(who, "approver_page", `{}`, nil)
	if err := json.Unmarshal([]byte(text), &a); failed || err != nil || !strings.Contains(text, `"pages":[`) {
		t.Fatalf("%v %s", err, text)
	}
	return a
}

// The page gets the ID of each passkey of the person who looks, with the address where it counts, and only while it can sign.
func TestThePageKnowsThePasskeys(t *testing.T) {
	cfg, _, _ := changeable(t)
	now := setClock(t, time.Date(2027, 1, 31, 23, 59, 0, 0, time.UTC))
	const second = "https://second.example.com"
	old, b, c, bobs := newBrowser(t), browserOn(t, approvePage), browserOn(t, second), browserOn(t, "https://bob.example.com")
	keys := entry("ann", "", old) + "," + entry("bob", bobs.Origin, bobs) + "," + entry("ann", approvePage, b) + "," + entry("ann", second, c)
	settings := fmt.Sprintf(`"app":%q,"app_passkeys_until":"2027-01-31","passkeys":[%s]`, app, keys)
	writeSettings(t, cfg, settings)
	ask := serverAsks(t, cfg)
	_, p := preparedPage(t, ask, "new text")
	if want := []signer{{app, old.ID()}, {approvePage, b.ID()}, {second, c.ID()}}; !slices.Equal(p.With, want) || !slices.Equal(p.On, []string{app, approvePage, second}) {
		t.Errorf("on the last day: %+v %q", p.With, p.On)
	}
	id := fmt.Sprintf(`{"id":%q}`, p.Change)
	if failed, text := ask("bob", "change_preview", id, nil); !failed || strings.Contains(text, "approve_with") || strings.Contains(text, b.ID()) {
		t.Errorf("another person: %s", text)
	}
	if failed, text := ask("", "change_preview", id, nil); !failed || strings.Contains(text, "approve_with") {
		t.Errorf("no person: %s", text)
	}
	*now = now.Add(time.Minute)
	failed, text := ask("ann", "change_preview", id, nil)
	var after page
	if err := json.Unmarshal([]byte(text), &after); failed || err != nil {
		t.Fatalf("%v %s", err, text)
	}
	if want := []signer{{approvePage, b.ID()}, {second, c.ID()}}; !slices.Equal(after.With, want) || after.SHA256 != p.SHA256 {
		t.Errorf("after the last day: %+v", after.With)
	}
	failed, text = ask("ann", "change_sign", signArgsOf(t, p, c), nil)
	if failed || strings.Contains(text, `"approve_with"`) {
		t.Errorf("a change that is done: %s", text)
	}
	failed, text = ask("ann", "change_back", id, nil)
	if err := json.Unmarshal([]byte(text), &after); failed || err != nil || len(after.With) != 2 {
		t.Errorf("the way back: %v %s", err, text)
	}
	writeSettings(t, cfg, `"only_at_the_relay":true,`+settings)
	if _, p := preparedPage(t, serverAsks(t, cfg), "another text"); !p.Here || p.With != nil || p.On != nil {
		t.Errorf("only at the relay: %+v %q", p.With, p.On)
	}
}

// The server hears from which pages a new passkey is taken now. An offer from each of them waits, and from no other one.
func TestWhereANewPasskeyIsMade(t *testing.T) {
	typedByPerson(t)
	cfg, _, _ := changeable(t)
	now := setClock(t, time.Date(2027, 1, 31, 22, 0, 0, 0, time.UTC))
	const second, other = "https://second.example.com", "https://other.example.com"
	bobs := browserOn(t, second)
	keys := entry("bob", second, bobs) + "," + entry("eve", approvePage, browserOn(t, approvePage)) + "," + entry("eve", second, browserOn(t, second)) + "," + entry("eve", "", newBrowser(t))
	writeSettings(t, cfg, fmt.Sprintf(`"app":%q,"app_passkeys_until":"2027-01-31","passkeys":[%s]`, app, keys))
	ask := serverAsks(t, cfg)
	is := func(when string, want ...string) {
		t.Helper()
		if got := newPages(t, ask, "ann"); !slices.Equal(got.Pages, want) || got.Any || got.Why != "" {
			t.Errorf("%s: %+v", when, got)
		}
		offer := serverAsks(t, cfg) // one of its own, because a relay lets only so many calls through in a minute
		for _, address := range []string{app, approvePage, second, other, "https://example.com"} {
			if failed, text := offer("ann", "approver_offer", offerOf(address, newBrowser(t)), nil); failed == slices.Contains(want, address) {
				t.Errorf("%s: %s: %s", when, address, text)
			}
		}
	}
	is("nobody named a page", approvePage, second, app)
	if ended, out := addApprover(cfg, "", "add", "--page", other); ended != 0 {
		t.Fatal(out)
	}
	is("in the hour", other, approvePage, second, app)
	if ended, out := addApprover(cfg, "", "add", "--page", second); ended != 0 {
		t.Fatal(out)
	}
	is("a page that is known already", second, approvePage, app)
	*now = now.Add(time.Hour)
	is("after the hour", approvePage, second, app)
	*now = now.Add(time.Hour)
	is("after the last day", approvePage, second)
	if ended, out := addApprover(cfg, "", "add", "--page", app); ended != 0 {
		t.Fatal(out)
	}
	is("the app, named after the last day", app, approvePage, second)

	if _, text := ask("ann", "approver_page", `{}`, nil); strings.Contains(text, "bob") || strings.Contains(text, "eve") || strings.Contains(text, bobs.ID()) {
		t.Errorf("it says who else has a passkey: %s", text)
	}
	if failed, text := ask("", "approver_page", `{}`, nil); !failed || strings.Contains(text, second) {
		t.Errorf("no person: %s", text)
	}
}

// After the last day, a relay that knows no other page takes no new passkey. It says why, also to who makes one anyway.
func TestNoPageForANewPasskey(t *testing.T) {
	cfg, _, _ := changeable(t)
	setClock(t, time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC))
	writeSettings(t, cfg, fmt.Sprintf(`"app":%q,"app_passkeys_until":"2027-01-31","passkeys":[%s]`, app, entry("ann", "", newBrowser(t))))
	ask := serverAsks(t, cfg)
	const why = "the last day of the passkeys without a page of their own is over"
	if got := newPages(t, ask, "ann"); len(got.Pages) != 0 || got.Any || !strings.Contains(got.Why, why) {
		t.Errorf("%+v", got)
	}
	if failed, text := ask("ann", "approver_offer", offerOf(app, newBrowser(t)), nil); !failed || !strings.Contains(text, why) {
		t.Error(text)
	}
}

// Without "app", the first passkey decides which address that is. So the relay takes it from every page, and names none.
func TestTheFirstPasskeyWithoutAnApp(t *testing.T) {
	typedByPerson(t)
	cfg, _, _ := changeable(t)
	ask := serverAsks(t, cfg)
	if got := newPages(t, ask, "ann"); len(got.Pages) != 0 || !got.Any || !strings.Contains(got.Why, "the page of the Besfort server") {
		t.Errorf("%+v", got)
	}
	b := newBrowser(t)
	if failed, text := ask("ann", "approver_offer", offerOf(app, b), nil); failed {
		t.Fatal(text)
	}
	if ended, out := addApprover(cfg, startOf("ann", b), "add"); ended != 0 {
		t.Fatal(out)
	}
	ask = serverAsks(t, cfg)
	if got := newPages(t, ask, "ann"); !slices.Equal(got.Pages, []string{app}) || got.Any || got.Why != "" {
		t.Errorf("%+v", got)
	}
	if _, p := preparedPage(t, ask, "new text"); !slices.Equal(p.With, []signer{{app, b.ID()}}) {
		t.Errorf("%+v", p.With)
	}
}

// Without changes.json, no passkey is of any use, and the relay has none of these calls.
func TestNoPageWithoutChanges(t *testing.T) {
	cfg, _, _ := changeable(t)
	if err := os.Remove(filepath.Join(filepath.Dir(cfg), "changes.json")); err != nil {
		t.Fatal(err)
	}
	if failed, text := serverAsks(t, cfg)("ann", "approver_page", `{}`, nil); !failed || !strings.Contains(text, "no such tool") {
		t.Error(text)
	}
}

// The side of the server makes the first passkey where approver_page says, and signs with the one that approve_with names.
func TestOnlyWithWhatTheRelaySays(t *testing.T) {
	typedByPerson(t)
	cfg, fgt, _ := changeable(t)
	old := newBrowser(t)
	writeSettings(t, cfg, fmt.Sprintf(`"app":%q,"passkeys":[%s]`, app, entry("ann", "", old)))
	ask := serverAsks(t, cfg)
	if ended, out := addApprover(cfg, "", "add", "--page", approvePage); ended != 0 {
		t.Fatal(out)
	}
	made := browserOn(t, newPages(t, ask, "ann").Pages[0])
	if failed, text := ask("ann", "approver_offer", offerOf(made.Origin, made), nil); failed {
		t.Fatal(text)
	}
	if ended, out := addApprover(cfg, startOf("ann", made)+"yes\n", "add", "--page", approvePage); ended != 0 {
		t.Fatal(out)
	}
	ask = serverAsks(t, cfg)
	has := map[string]*browser.Browser{old.ID(): old, made.ID(): made}
	for i, comment := range []string{"first text", "second text"} {
		_, p := preparedPage(t, ask, comment)
		if len(p.With) != 2 || has[p.With[i].ID] == nil {
			t.Fatalf("%+v", p.With)
		}
		with := *has[p.With[i].ID]
		with.Origin = p.With[i].Page
		if failed, text := ask("ann", "change_sign", signArgsOf(t, p, &with), nil); failed || fgt.Rule(5)["comments"] != comment {
			t.Errorf("%s: %s", with.Origin, text)
		}
	}
}

const otherID = "AAAAAAAAAAAAAAAAAAAAAA"

func entryAs(person, id, public string) string {
	return fmt.Sprintf(`{"person":%q,"id":%q,"public_key":%q}`, person, id, public)
}

// A key that another person has is not added, whatever its ID is and however it is written. A key of their own is.
func TestThePasskeyOfAnotherPersonIsNotAdded(t *testing.T) {
	typedByPerson(t)
	b := newBrowser(t)
	split := b.Public()[:9] + "\n" + b.Public()[9:]
	for name, c := range map[string]struct{ known, id, public string }{
		"the same":                      {b.Public(), b.ID(), b.Public()},
		"another ID":                    {b.Public(), otherID, b.Public()},
		"offered in another form":       {b.Public(), otherID, browser.Rewritten(b.Public())},
		"in the file in another form":   {browser.Rewritten(b.Public()), otherID, b.Public()},
		"in the file with a line break": {split, otherID, b.Public()},
	} {
		cfg, _, _ := changeable(t)
		bobs, own := newBrowser(t), newBrowser(t)
		writeSettings(t, cfg, fmt.Sprintf(`"app":%q,"passkeys":[%s,%s]`, app, entry("bob", "", bobs), entryAs("ann", b.ID(), c.known)))
		before := settingsOf(t, cfg)
		ask := serverAsks(t, cfg)
		if failed, text := ask("bob", "approver_offer", fmt.Sprintf(`{"app":%q,"id":%q,"public":%q}`, app, c.id, c.public), nil); failed {
			t.Fatalf("%s: %s", name, text)
		}
		ended, out := addApprover(cfg, approverCode(app, "bob", c.id, c.public)[:4]+"\nyes\n", "add")
		if ended == 0 || !strings.Contains(out, "another person already has this passkey: it is passkey 2 in changes.json") || !strings.Contains(out, "Nothing was added") || strings.Contains(out, "Keep them, too?") {
			t.Errorf("%s: %d %s", name, ended, out)
		}
		if after := settingsOf(t, cfg); !reflect.DeepEqual(before, after) {
			t.Errorf("%s: %+v", name, after)
		}
		if failed, text := ask("bob", "approver_offer", offerOf(app, own), nil); failed {
			t.Fatalf("%s: %s", name, text)
		}
		if ended, out := addApprover(cfg, startOf("bob", own), "add"); ended != 0 || len(settingsOf(t, cfg).Passkeys) != 2 {
			t.Errorf("%s: a key of their own: %d %s", name, ended, out)
		}
	}
}

// One key under two people in the file: nobody approves anything, the error names both entries, and reading goes on.
func TestOneKeyUnderTwoPeople(t *testing.T) {
	typedByPerson(t)
	cfg, fgt, _ := changeable(t)
	b, bobs := newBrowser(t), newBrowser(t)
	split := b.Public()[:9] + "\n" + b.Public()[9:]
	writeSettings(t, cfg, fmt.Sprintf(`"app":%q,"passkeys":[%s]`, app, entry("ann", "", b)))
	ask := serverAsks(t, cfg)
	_, p := preparedPage(t, ask, "new text")
	for _, second := range []string{entryAs("bob", b.ID(), b.Public()), entryAs("bob", otherID, b.Public()), entryAs("bob", otherID, browser.Rewritten(b.Public())), entryAs("bob", otherID, split), entry("bob", approvePage, b)} {
		for _, keys := range []string{entry("ann", "", b) + "," + entry("bob", "", bobs) + "," + second, second + "," + entry("bob", "", bobs) + "," + entry("ann", "", b)} {
			writeSettings(t, cfg, fmt.Sprintf(`"app":%q,"passkeys":[%s]`, app, keys))
			if failed, text := ask("ann", "change_sign", signArgsOf(t, p, b), nil); !failed {
				t.Errorf("%s: it was approved: %s", keys, text)
			}
			const why = "changes.json: passkey 1 and passkey 3 are the same key under two people"
			if ended, out := approve(cfg, "5\n", p.Change); ended == 0 || !strings.Contains(out, why) {
				t.Errorf("%s: %d %s", keys, ended, out)
			}
		}
	}
	again := serverAsks(t, cfg) // started with this file
	if failed, text := again("ann", "prepare_change", wishFor5, nil); !failed {
		t.Errorf("changes are on: %s", text)
	}
	if failed, text := again("ann", "list_devices", `{}`, nil); failed || !strings.Contains(text, "edge") {
		t.Errorf("reading doesn't go on: %s", text)
	}
	if len(fgt.Changes()) != 0 {
		t.Fatal("something was changed")
	}
	writeSettings(t, cfg, fmt.Sprintf(`"app":%q,"passkeys":[%s,%s]`, app, entry("ann", "", b), entry("bob", "", bobs)))
	if failed, text := ask("ann", "change_sign", signArgsOf(t, p, b), nil); failed || fgt.Rule(5)["comments"] != "new text" {
		t.Errorf("after the repair: %s", text)
	}
}

// The same key twice for one person is one key: the page names it once, and one signature approves one change, once.
func TestOneKeyTwiceForOnePerson(t *testing.T) {
	cfg, fgt, _ := changeable(t)
	b := newBrowser(t)
	same := entry("ann", "", b) + "," + entry("ann", "", b) + "," + entryAs("ann", b.ID(), browser.Rewritten(b.Public()))
	for comment, keys := range map[string]string{"first text": same, "second text": entryAs("ann", otherID, b.Public()) + "," + same} {
		writeSettings(t, cfg, fmt.Sprintf(`"app":%q,"passkeys":[%s]`, app, keys))
		ask := serverAsks(t, cfg)
		_, p := preparedPage(t, ask, comment)
		if n := len(slices.DeleteFunc(slices.Clone(p.With), func(s signer) bool { return s != signer{app, b.ID()} })); n != 1 {
			t.Errorf("%s: %+v", comment, p.With)
		}
		sign := signArgsOf(t, p, b)
		if failed, text := ask("ann", "change_sign", sign, nil); failed || fgt.Rule(5)["comments"] != comment {
			t.Errorf("%s: %s", comment, text)
		}
		if failed, text := ask("ann", "change_sign", sign, nil); !failed {
			t.Errorf("%s: the same signature again: %s", comment, text)
		}
	}
}

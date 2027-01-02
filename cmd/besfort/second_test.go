//go:build !windows

// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/internal/change"
	"github.com/besfort-ai/besfort/internal/change/passkey/browser"
)

// two are people who sign the same change, each with their own passkey.
type two struct {
	t      *testing.T
	cfg    string
	ask    func(who, tool, args string, only []string) (bool, string)
	keys   map[string]*browser.Browser
	change string
	sum    [32]byte
	sent   map[string]string // the last signature of each
}

// people adds a passkey for each of them, and then the line that asks for two signatures.
func people(t *testing.T, cfg string, names ...string) *two {
	t.Helper()
	typedByPerson(t)
	w := &two{t: t, cfg: cfg, keys: map[string]*browser.Browser{}}
	for _, name := range names {
		b := newBrowser(t)
		w.keys[name] = b
		if failed, out := serverAsks(t, cfg)(name, "approver_offer", offerOf(app, b), nil); failed {
			t.Fatal(out)
		}
		if ended, out := addApprover(cfg, approverCode(app, name, b.ID(), b.Public())[:4]+"\n", "add"); ended != 0 {
			t.Fatal(out)
		}
	}
	w.setting("2")
	return w
}

func (w *two) setting(n string) {
	w.t.Helper()
	path := filepath.Join(filepath.Dir(w.cfg), "changes.json")
	text, err := os.ReadFile(path)
	if err != nil {
		w.t.Fatal(err)
	}
	var file map[string]json.RawMessage
	if err := json.Unmarshal(text, &file); err != nil {
		w.t.Fatal(err)
	}
	file["signatures"] = json.RawMessage(n)
	if text, err = json.Marshal(file); err != nil {
		w.t.Fatal(err)
	}
	if err := os.WriteFile(path, text, 0o600); err != nil {
		w.t.Fatal(err)
	}
	w.ask = serverAsks(w.t, w.cfg)
}

func (w *two) show(who, id string) (page, bool, string) {
	w.t.Helper()
	failed, text := w.ask(who, "change_preview", fmt.Sprintf(`{"id":%q}`, id), nil)
	var p page
	if !failed {
		if err := json.Unmarshal([]byte(text), &p); err != nil {
			w.t.Fatal(err)
		}
	}
	return p, failed, text
}

func (w *two) prepare(who string) page {
	w.t.Helper()
	failed, text := w.ask(who, "prepare_change", wishFor5, nil)
	var a changeAnswer
	if err := json.Unmarshal([]byte(text), &a); failed || err != nil {
		w.t.Fatalf("%v %s", err, text)
	}
	return w.waits(who, a.Change)
}

func (w *two) waits(who, id string) page {
	w.t.Helper()
	p, failed, text := w.show(who, id)
	if failed {
		w.t.Fatal(text)
	}
	w.change, w.sum = id, sha256.Sum256([]byte(p.Text))
	return p
}

func (w *two) sign(who string) (bool, string) {
	w.t.Helper()
	b, err := json.Marshal(map[string]any{"id": w.change, "signed": w.keys[who].Sign(w.sum[:])})
	if err != nil {
		w.t.Fatal(err)
	}
	if w.sent == nil {
		w.sent = map[string]string{}
	}
	w.sent[who] = string(b)
	return w.ask(who, "change_sign", string(b), nil)
}

// replay sends the last signature of this person once more, as somebody who kept it could.
func (w *two) replay(who string) (bool, string) {
	w.t.Helper()
	return w.ask(who, "change_sign", w.sent[who], nil)
}

func TestTwoPeopleSign(t *testing.T) {
	cfg, fgt, _ := changeable(t)
	w := people(t, cfg, "ann", "bob")
	old := fgt.Rule(5)["comments"]
	p := w.prepare("ann")
	made, err := time.Parse(time.RFC3339, p.Made)
	until, err2 := time.Parse(time.RFC3339, p.Until)
	if !strings.Contains(p.Text, "Two people have to sign this") || err != nil || err2 != nil || until.Sub(made) != 10*24*time.Hour {
		t.Errorf("%s to %s: %s", p.Made, p.Until, p.Text)
	}
	if failed, text := w.sign("ann"); failed || !regexp.MustCompile(`"added":\{"asked":"ann","needs":2,"signed":\[\{"at":"[^"]+","person":"ann"\}\]\}`).MatchString(text) || !strings.Contains(text, `"state":"`+change.Prepared+`"`) {
		t.Fatalf("the first one: %s", text)
	}
	if fgt.Rule(5)["comments"] != old {
		t.Fatal("one signature was enough")
	}
	if failed, text := w.sign("ann"); !failed || fgt.Rule(5)["comments"] != old {
		t.Errorf("the same person again: %s", text)
	}
	if _, failed, _ := w.show("eve", w.change); !failed {
		t.Error("somebody without a passkey sees it")
	}
	// The relay starts again between the two.
	w.ask = serverAsks(t, cfg)
	if b, failed, text := w.show("bob", w.change); failed || b.Text != p.Text {
		t.Errorf("bob sees another text: %s", text)
	}
	if failed, text := w.sign("bob"); failed || fgt.Rule(5)["comments"] != "new text" {
		t.Fatalf("the second one: %s", text)
	}

	// Taking it back needs both, too. Here the other one asks.
	failed, text := w.ask("bob", "change_back", fmt.Sprintf(`{"id":%q}`, w.change), nil)
	var back page
	if err := json.Unmarshal([]byte(text), &back); failed || err != nil {
		t.Fatalf("%v %s", err, text)
	}
	w.waits("bob", back.Change)
	if failed, text := w.sign("bob"); failed || fgt.Rule(5)["comments"] != "new text" {
		t.Fatalf("one signature took it back: %s", text)
	}
	if failed, text := w.sign("ann"); failed || fgt.Rule(5)["comments"] != old {
		t.Fatalf("both, and it isn't back: %s", text)
	}
}

// stuck lets both sign while another change of the device has no end yet, so both signatures are there and nothing starts. free
// gives that other change its end.
func (w *two) stuck(asks, other string) (free func()) {
	w.t.Helper()
	w.prepare(asks)
	dir := ""
	if err := filepath.WalkDir(filepath.Dir(w.cfg), func(path string, _ os.DirEntry, err error) error {
		if filepath.Base(path) == w.change+".json" {
			dir = filepath.Dir(path)
		}
		return err
	}); err != nil || dir == "" {
		w.t.Fatal("no file of the change", err)
	}
	b, err := os.ReadFile(filepath.Join(dir, w.change+".json"))
	var s map[string]any
	if err = errors.Join(err, json.Unmarshal(b, &s)); err != nil {
		w.t.Fatal(err)
	}
	const id = "ZZZZZZZZZZZZZZZZZZZZZZZZZZ"
	s["id"], s["where"], s["at"], s["sent"] = id, change.Started, time.Now().UTC(), time.Now().UTC()
	if b, err = json.Marshal(s); err != nil {
		w.t.Fatal(err)
	}
	b = bytes.ReplaceAll(b, []byte(w.change), []byte(id))
	busy := filepath.Join(dir, id+".json")
	if err := os.WriteFile(busy, b, 0o600); err != nil {
		w.t.Fatal(err)
	}
	if failed, text := w.sign(asks); failed {
		w.t.Fatal(text)
	}
	if failed, text := w.sign(other); !failed || !strings.Contains(text, "nobody knows yet how change "+id) {
		w.t.Fatalf("it doesn't wait for the other change: %s", text)
	}
	return func() {
		if err := os.Remove(busy); err != nil {
			w.t.Fatal(err)
		}
	}
}

// Both signed while another change of the device had no end. Later one of them signs again, and that starts it.
func TestBothSignedAndTheDeviceWasBusy(t *testing.T) {
	for _, again := range []string{"ann", "bob"} {
		cfg, fgt, _ := changeable(t)
		w := people(t, cfg, "ann", "bob")
		n := len(fgt.Changes())
		w.stuck("ann", "bob")()
		if len(fgt.Changes()) != n {
			t.Fatal("something was sent")
		}
		if failed, text := w.replay(again); !failed || !strings.Contains(text, "signed something else") || len(fgt.Changes()) != n {
			t.Errorf("%s did not sign again, and it started: %s", again, text)
		}
		if p := w.waits(again, w.change); !strings.Contains(p.Text, "Attempt:  2") {
			t.Errorf("the text doesn't say that this is another attempt: %s", p.Text)
		}
		if failed, text := w.sign(again); failed || fgt.Rule(5)["comments"] != "new text" {
			t.Errorf("%s again: %s", again, text)
		}
	}
}

// The relay stops between the second signature and the start.
func TestBothSignedAndTheRelayStartsAgain(t *testing.T) {
	for _, again := range []string{"ann", "bob"} {
		cfg, fgt, _ := changeable(t)
		w := people(t, cfg, "ann", "bob")
		free := w.stuck("ann", "bob")
		w.ask = serverAsks(t, cfg)
		free()
		p, failed, text := w.show(again, w.change)
		if added, err := json.Marshal(p.Added); failed || err != nil || p.State != change.Prepared || strings.Count(string(added), `"person"`) != 2 {
			t.Errorf("after the start: %s", text)
		}
		if failed, text := w.replay(again); !failed || fgt.Rule(5)["comments"] == "new text" {
			t.Errorf("%s did not sign again, and it started: %s", again, text)
		}
		w.waits(again, w.change)
		if failed, text := w.sign(again); failed || fgt.Rule(5)["comments"] != "new text" {
			t.Errorf("%s again: %s", again, text)
		}
	}
}

// The end of the ten days is the relay's own. Whoever is second comes too late then.
func TestTheSecondOneIsTooLate(t *testing.T) {
	cfg, fgt, _ := changeable(t)
	w := people(t, cfg, "ann", "bob")
	n, was := len(fgt.Changes()), changeClock
	t.Cleanup(func() { changeClock = was })
	w.prepare("ann")
	if failed, text := w.sign("ann"); failed {
		t.Fatal(text)
	}
	changeClock = func() time.Time { return was().Add(10*24*time.Hour + time.Minute) }
	if failed, text := w.sign("bob"); !failed || len(fgt.Changes()) != n {
		t.Errorf("after ten days: %s", text)
	}
}

func TestTheAdministratorApprovesAlone(t *testing.T) {
	cfg, fgt, _ := changeable(t)
	w := people(t, cfg, "ann", "bob")
	if p := w.prepare("ann"); !strings.Contains(p.Text, "at the relay's own computer can approve it alone") {
		t.Errorf("the text doesn't say it: %s", p.Text)
	}
	if ended, out := approve(cfg, testApprovalCode+"\n", w.change); ended != 0 || fgt.Rule(5)["comments"] != "new text" {
		t.Errorf("%d %s", ended, out)
	}
}

func TestEitherEndsIt(t *testing.T) {
	cfg, fgt, _ := changeable(t)
	w := people(t, cfg, "ann", "bob")
	n := len(fgt.Changes())
	w.prepare("ann")
	if failed, text := w.sign("ann"); failed {
		t.Fatal(text)
	}
	if failed, text := w.ask("bob", "change_decline", fmt.Sprintf(`{"id":%q}`, w.change), nil); failed {
		t.Fatal(text)
	}
	if failed, _ := w.sign("bob"); !failed || len(fgt.Changes()) != n {
		t.Error("a change that was ended went on")
	}
}

// Whoever takes the line out of the settings doesn't make one signature enough for what waits already. Such a change goes on waiting,
// and with the line back, the first signature still counts.
func TestAnotherSettingHoldsWhatWaits(t *testing.T) {
	cfg, fgt, _ := changeable(t)
	w := people(t, cfg, "ann", "bob")
	n := len(fgt.Changes())
	w.prepare("ann")
	if failed, text := w.sign("ann"); failed {
		t.Fatal(text)
	}
	w.setting("1")
	if failed, text := w.sign("ann"); !failed || !strings.Contains(text, "settings of the relay changed") || len(fgt.Changes()) != n {
		t.Errorf("%s", text)
	}
	if ended, out := approve(cfg, testApprovalCode+"\n", w.change); ended == 0 || !strings.Contains(out, "settings of the relay changed") || len(fgt.Changes()) != n {
		t.Errorf("at the relay's own computer: %s", out)
	}
	if a := w.status("ann"); a.State != change.Prepared || !strings.Contains(a.Next, "nobody can approve it now") || !strings.Contains(a.Next, "settings of the relay changed") || strings.Contains(a.Next, app) {
		t.Errorf("with another setting: %s, %s", a.State, a.Next)
	}
	if a := w.list("ann"); len(a.Waiting) != 1 || a.Waiting[0].Signs != "nobody now" {
		t.Errorf("with another setting: %+v", a)
	}
	w.setting("7")
	if failed, text := w.ask("ann", "prepare_change", wishFor5, nil); !failed {
		t.Errorf("a setting that nobody knows: %s", text)
	}
	if failed, text := w.ask("ann", "list_devices", `{}`, nil); failed {
		t.Errorf("reading doesn't go on: %s", text)
	}
	w.setting("2")
	if failed, text := w.sign("bob"); failed || fgt.Rule(5)["comments"] != "new text" {
		t.Errorf("with the line as it was: %s", text)
	}
}

func (w *two) status(who string) (a changeAnswer) {
	w.t.Helper()
	failed, text := w.ask(who, "change_status", fmt.Sprintf(`{"change":%q}`, w.change), nil)
	if err := json.Unmarshal([]byte(text), &a); failed || err != nil {
		w.t.Fatalf("%v %s", err, text)
	}
	return a
}

func (w *two) list(who string) (a changeList) {
	w.t.Helper()
	failed, text := w.ask(who, "change_status", `{}`, nil)
	if err := json.Unmarshal([]byte(text), &a); failed || err != nil {
		w.t.Fatalf("%v %s", err, text)
	}
	return a
}

// The AI client gets to know whose signature is missing, so it sends nobody to sign twice.
func TestWhoStillHasToSign(t *testing.T) {
	const both, another, asker, again = "the user and another person", "another person", "the user", "one of the two again"
	says := map[string]string{
		both:    "Two people have to sign it",
		another: "signed it already, so don't send them to sign again. Now another person has to sign it",
		asker:   "Another person signed it already. Now the user who asked for it has to sign it",
		again:   "Two people signed it, and it did not start",
	}
	cfg, fgt, _ := changeable(t)
	w := people(t, cfg, "ann", "bob")
	look := func(want string) {
		t.Helper()
		next := w.status("ann").Next
		if !strings.Contains(next, app+"/changes/"+w.change) {
			t.Errorf("%s: no link: %s", want, next)
		}
		for who, text := range says {
			if strings.Contains(next, text) != (who == want) {
				t.Errorf("not %q: %s", want, next)
			}
		}
		a := w.list("ann")
		if len(a.Waiting) != 1 || a.Waiting[0].Signs != want || !strings.Contains(a.Next, "has_to_sign") || strings.Contains(a.Next, "by themselves") {
			t.Errorf("not %q in the list: %+v", want, a)
		}
	}
	sign := func(who string) {
		t.Helper()
		if failed, text := w.sign(who); failed {
			t.Fatal(text)
		}
	}
	w.prepare("ann")
	look(both)
	sign("ann")
	look(another)
	// Asking for the same change again gives the one that waits, with its signature.
	failed, text := w.ask("ann", "prepare_change", wishFor5, nil)
	if failed || !strings.Contains(text, w.change) || !strings.Contains(text, "Now another person has to sign it") {
		t.Errorf("the same change again: %s", text)
	}
	// A passkey that was taken away since doesn't count any more.
	path := filepath.Join(filepath.Dir(cfg), "changes.json")
	with, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	c := newBrowser(t)
	if err := os.WriteFile(path, bytes.Replace(bytes.Replace(with, []byte(w.keys["ann"].ID()), []byte(c.ID()), 1), []byte(w.keys["ann"].Public()), []byte(c.Public()), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	look(both)
	signers := func() string {
		t.Helper()
		p, failed, text := w.show("bob", w.change)
		if failed {
			t.Fatal(text)
		}
		added, err := json.Marshal(p.Added)
		if err != nil {
			t.Fatal(err)
		}
		return string(added)
	}
	if got := signers(); !strings.Contains(got, `"signed":[]`) {
		t.Errorf("a signature that doesn't count stands on the page: %s", got)
	}
	if err := os.WriteFile(path, with, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := signers(); !strings.Contains(got, `"person":"ann"`) {
		t.Errorf("a signature that counts is missing on the page: %s", got)
	}
	sign("bob")
	if a := w.status("ann"); a.State != change.Done || fgt.Rule(5)["comments"] != "new text" {
		t.Errorf("both signed: %+v", a)
	}

	cfg, _, _ = changeable(t)
	w = people(t, cfg, "ann", "bob")
	w.prepare("ann")
	sign("bob")
	look(asker)

	cfg, _, _ = changeable(t)
	w = people(t, cfg, "ann", "bob")
	w.stuck("ann", "bob")()
	look(again)

	// Where no passkey is enough, an administrator approves, and nobody is sent to the page.
	w.only(true)
	if a, all := w.status("ann"), w.list("ann"); !strings.Contains(a.Next, "besfort approve "+w.change) || strings.Contains(a.Next, app) || all.Waiting[0].Signs != "an administrator at the relay's computer" {
		t.Errorf("%s %+v", a.Next, all)
	}
}

// only writes "only_at_the_relay" next to the two signatures, and starts the relay again.
func (w *two) only(here bool) {
	w.t.Helper()
	path := filepath.Join(filepath.Dir(w.cfg), "changes.json")
	text, err := os.ReadFile(path)
	if err != nil {
		w.t.Fatal(err)
	}
	if err := os.WriteFile(path, bytes.Replace(text, []byte("{"), fmt.Appendf(nil, `{"only_at_the_relay":%v,`, here), 1), 0o600); err != nil {
		w.t.Fatal(err)
	}
	w.ask = serverAsks(w.t, w.cfg)
}

// With both lines, every passkey is refused, and one administrator is enough.
func TestTwoSignaturesOnlyAtTheRelay(t *testing.T) {
	cfg, fgt, _ := changeable(t)
	w := people(t, cfg, "ann", "bob")
	w.only(true)
	n := len(fgt.Changes())
	w.prepare("ann")
	for _, who := range []string{"ann", "bob"} {
		if failed, text := w.sign(who); !failed || !strings.Contains(text, "only be approved at the relay's own computer") || len(fgt.Changes()) != n {
			t.Errorf("%s: %s", who, text)
		}
	}
	if ended, out := approve(cfg, testApprovalCode+"\n", w.change); ended != 0 || fgt.Rule(5)["comments"] != "new text" {
		t.Errorf("%d %s", ended, out)
	}
}

// When the changes that wait can't be ended, they stay valid for their own time. The command names no other one.
func TestOffDoesNotEndWhatWaits(t *testing.T) {
	cfg, fgt, _ := changeable(t)
	w := people(t, cfg, "ann", "bob")
	l := newLab(t, cfg)
	l.runs()
	w.ask = l.ask
	w.prepare("ann")
	settings := l.read("changes.json")
	const broken = "changes/YYYYYYYYYYYYYYYYYYYYYYYYYY.json"
	l.write(broken, "{")
	code, out := l.changes("", "off")
	if code != 0 || !strings.Contains(out, "could not be ended") || strings.Contains(out, "24 hours") || !strings.Contains(out, `"Valid to"`) {
		t.Errorf("%d %s", code, out)
	}
	if err := os.Remove(l.path(broken)); err != nil {
		t.Fatal(err)
	}
	// Two days later somebody turns changes on again.
	was := changeClock
	t.Cleanup(func() { changeClock = was })
	changeClock = func() time.Time { return was().Add(2 * 24 * time.Hour) }
	l.write("changes.json", settings)
	w.ask = serverAsks(t, cfg)
	for _, who := range []string{"ann", "bob"} {
		if failed, text := w.sign(who); failed {
			t.Errorf("%s: %s", who, text)
		}
	}
	if fgt.Rule(5)["comments"] != "new text" {
		t.Error("the warning is right only when the change can still be approved")
	}
}

// A relay without this check doesn't know the line, such as v0.12.0. It changes nothing, and reading goes on.
func TestARelayWithoutTheCheck(t *testing.T) {
	cfg, fgt, _ := changeable(t)
	w := people(t, cfg, "ann", "bob")
	n := len(fgt.Changes())
	with := change.Extra
	t.Cleanup(func() { change.Extra = with })
	change.Extra = nil
	w.ask = serverAsks(t, cfg)
	if failed, text := w.ask("ann", "prepare_change", wishFor5, nil); !failed || len(fgt.Changes()) != n {
		t.Errorf("%s", text)
	}
	if failed, text := w.ask("ann", "list_devices", `{}`, nil); failed {
		t.Errorf("reading doesn't go on: %s", text)
	}
}

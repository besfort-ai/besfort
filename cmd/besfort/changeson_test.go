// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

//go:build !windows

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/internal/change"
	"github.com/besfort-ai/besfort/internal/config"
	"github.com/besfort-ai/besfort/mock/fortios"
)

const typedKey = "change-key" // what the simulated FortiGate knows as the key for changes

var (
	rulesOnly = []string{fortios.Policies}
	enough    = []string{fortios.Policies, fortios.Addresses, fortios.Services}
)

// lab is a relay's computer with a service that isn't there: a restart makes the tools anew, as the relay does at its start.
type lab struct {
	t     *testing.T
	cfg   string
	keys  string // folder
	calls []string
	ask   func(who, tool, args string, only []string) (failed bool, text string) // what a Besfort server gets, after the last restart
	old   bool                                                                   // the relay that runs is one that reads changes.json only at its start
}

func newLab(t *testing.T, cfg string) *lab {
	t.Helper()
	typedByPerson(t)
	l := &lab{t: t, cfg: cfg, keys: t.TempDir()}
	stores, lines, control, within, wait := openStores, unitLines, systemctl, startsWithin, beat
	t.Cleanup(func() { openStores, unitLines, systemctl, startsWithin, beat = stores, lines, control, within, wait })
	useFolder(l.keys)
	beat = time.Minute // the state that runs writes stays fresh for the whole test
	unitLines, startsWithin = filepath.Join(t.TempDir(), "besfort.service.d", "besfort-changes.conf"), 300*time.Millisecond
	systemctl = func(_ context.Context, args ...string) (string, error) {
		l.calls = append(l.calls, args[0])
		if args[0] == "restart" {
			l.runs()
		}
		return "loaded", nil
	}
	l.write("server.json", `{"server":"https://besfort.example.com","relay":"r1","name":"office","key":"systemd:besfort-relay"}`)
	return l
}

func (l *lab) runs() {
	l.t.Helper()
	was := myUser
	myUser = func() int { return 4711 } // the relay's own user, also when root restarts it
	l.ask = serverAsks(l.t, l.cfg)
	myUser = was
	c, err := config.Load(l.cfg)
	if err != nil {
		l.t.Fatal(err)
	}
	_, there := os.Stat(l.path("changes.json"))
	path := statePath(c, "r1")
	l.t.Cleanup(func() { _ = os.Remove(path) })
	if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0o700), replaceFile(path, state{Since: time.Now(), Written: time.Now(), Changes: there == nil && !l.old})); err != nil {
		l.t.Fatal(err)
	}
}

func (l *lab) path(name string) string { return filepath.Join(filepath.Dir(l.cfg), name) }

func (l *lab) write(name, text string) {
	l.t.Helper()
	if err := os.WriteFile(l.path(name), []byte(text), 0o600); err != nil {
		l.t.Fatal(err)
	}
}

func (l *lab) read(name string) string {
	b, err := os.ReadFile(l.path(name))
	if err != nil {
		return "no file"
	}
	return string(b)
}

// changes is the command, started by root.
func (l *lab) changes(typed string, args ...string) (code int, out string) {
	was := myUser
	myUser = func() int { return 0 }
	defer func() { myUser = was }()
	var b bytes.Buffer
	code = run(append([]string{"--config", l.cfg, "changes"}, args...), strings.NewReader(typed), &b, &b)
	return code, b.String()
}

// untouched says that a command left nothing behind.
func (l *lab) untouched(before string) {
	l.t.Helper()
	keys, _ := os.ReadDir(l.keys)
	if _, err := os.Stat(unitLines); err == nil || len(keys) != 0 || l.read("changes.json") != before || slices.Contains(l.calls, "restart") {
		l.t.Errorf("something was done: %v %v %v %s", err, keys, l.calls, l.read("changes.json"))
	}
}

// prepared asks for a change as an AI client does, and gives its number.
func (l *lab) prepared() string {
	l.t.Helper()
	failed, text := l.ask("ann", "prepare_change", wishFor5, nil)
	var a changeAnswer
	if err := json.Unmarshal([]byte(text), &a); failed || err != nil {
		l.t.Fatal(text)
	}
	return a.Change
}

// From nothing to the first change: the command, one restart, a passkey without a restart, a change, and off again.
func TestTurnChangesOn(t *testing.T) {
	cfg, fgt, _ := changeable(t)
	l := newLab(t, cfg)
	fgt.Reads = enough
	if err := errors.Join(os.Remove(l.path("changes.json")), os.Chmod(cfg, 0o640)); err != nil {
		t.Fatal(err)
	}
	l.runs()
	code, out := l.changes("edge\n2\n"+typedKey+"\nyes\nyes\n", "on")
	if code != 0 || strings.Contains(out, typedKey) || strings.Contains(out, "TOO MANY") || !strings.Contains(out, "The relay runs again. Changes are on for: edge.") {
		t.Fatalf("%d %s", code, out)
	}
	if want := "{\n  \"fortigate\": [\n    {\n      \"name\": \"edge\",\n      \"credential\": \"systemd:edge-change\"\n    }\n  ]\n}\n"; l.read("changes.json") != want || !strings.Contains(out, want) {
		t.Errorf("%s", l.read("changes.json"))
	}
	if st, err := os.Stat(l.path("changes.json")); err != nil || st.Mode().Perm() != 0o640 {
		t.Errorf("the file has other rights than the config: %v %v", st, err)
	}
	if b, err := os.ReadFile(filepath.Join(l.keys, "edge-change")); err != nil || string(b) != typedKey {
		t.Errorf("the key is not stored: %v", err)
	}
	if b, err := os.ReadFile(unitLines); err != nil || !strings.HasSuffix(string(b), "[Service]\nLoadCredentialEncrypted=edge-change\n") {
		t.Errorf("systemd doesn't know the key: %v %s", err, b)
	}
	if want := []string{"show", "daemon-reload", "restart"}; !slices.Equal(l.calls, want) || len(fgt.Puts) != 0 {
		t.Errorf("%v, and sent: %v", l.calls, fgt.Puts)
	}

	b := newBrowser(t)
	if failed, text := l.ask("ann", "approver_offer", offerOf(app, b), nil); failed {
		t.Fatal(text)
	}
	if code, out := addApprover(cfg, approverCode(app, "ann", b.ID(), b.Public())[:4]+"\n", "add"); code != 0 || !strings.Contains(out, "The relay knows it now, without a restart.") {
		t.Fatalf("%d %s", code, out)
	}
	sign := func(id string) (bool, string) {
		_, text := l.ask("ann", "change_preview", fmt.Sprintf(`{"id":%q}`, id), nil)
		var p page
		if err := json.Unmarshal([]byte(text), &p); err != nil {
			t.Fatal(text)
		}
		sum := sha256.Sum256([]byte(p.Text))
		s, _ := json.Marshal(map[string]any{"id": id, "signed": b.Sign(sum[:])})
		return l.ask("ann", "change_sign", string(s), nil)
	}
	if failed, text := sign(l.prepared()); failed || fgt.Rules[5]["comments"] != "new text" {
		t.Fatalf("not done: %s", text)
	}

	// Off while a change waits: at once, and also when changes are on again.
	fgt.Rules[5]["comments"] = "old text"
	waits := l.prepared()
	l.calls = nil
	code, out = l.changes("", "off", "edge")
	if code != 0 || !strings.Contains(out, "This counts at once. Changes that waited there can't be approved any more.") || !strings.Contains(out, "ended now: 1.") || len(l.calls) != 0 {
		t.Errorf("%d %v %s", code, l.calls, out)
	}
	if !strings.Contains(l.read("changes.json"), b.ID()) || strings.Contains(l.read("changes.json"), "edge") {
		t.Errorf("more or less went than the device: %s", l.read("changes.json"))
	}
	for name, ask := range map[string]func() (bool, string){
		"approve":     func() (bool, string) { return sign(waits) },
		"prepare":     func() (bool, string) { return l.ask("ann", "prepare_change", wishFor5, nil) },
		"the options": func() (bool, string) { return l.ask("ann", "change_options", `{"device":"edge"}`, nil) },
	} {
		if failed, text := ask(); !failed || !strings.Contains(text, "changes are off on this device now") {
			t.Errorf("%s after it was turned off: %s", name, text)
		}
	}
	if code, out := l.changes("1\n"+typedKey+"\nyes\nyes\n", "on", "edge"); code != 0 || !strings.Contains(out, "There is a key under this name already") || !strings.Contains(l.read("changes.json"), b.ID()) {
		t.Fatalf("%d %s", code, out)
	}
	if failed, text := sign(waits); !failed || fgt.Rules[5]["comments"] != "old text" {
		t.Errorf("a change from before counts again: %s", text)
	}
	if code, out := l.changes("", "off"); code != 0 || strings.Contains(l.read("changes.json"), `"edge"`) {
		t.Errorf("all off: %d %s", code, out)
	}
	if code, out := l.changes("", "off"); code != 0 || !strings.Contains(out, "off there already") {
		t.Errorf("off twice: %d %s", code, out)
	}
}

// Whatever is wrong, nothing is stored and written.
func TestChangesStayOff(t *testing.T) {
	const broken = `{"fortigate": [{"name": "edge" "credential": "env:FGT_CHANGE"}]}`
	const other = `{"fortigate":[{"name":"other","credential":"env:FGT_CHANGE"}],"only_at_the_relay":true}`
	for name, c := range map[string]struct {
		file, typed, want string
		reads             []string
	}{
		"the key for reading twice":     {"", "edge\n1\nread-key\nyes\n", "this is the key for reading", enough},
		"with a blank behind it":        {"", "edge\n1\nread-key \nyes\n", "this is the key for reading", enough},
		"too few rights":                {"", "edge\n2\n" + typedKey + "\nyes\n", "It is missing: Firewall: Address, Firewall: Service.", rulesOnly},
		"no rights":                     {"", "edge\n1\n" + typedKey + "\nyes\n", "It is missing: Firewall: Policy.", []string{}},
		"a key that nobody knows":       {"", "edge\n1\nwrong-key\nyes\n", "the device refused this key (HTTP 401)", enough},
		"too many rights, then no":      {"", "edge\n1\n" + typedKey + "\nno\n", "THIS KEY HAS TOO MANY RIGHTS. It may also read: Firewall: Address, Firewall: Service, System: Administrator Users.", append([]string{"/api/v2/cmdb/system/admin"}, enough...)},
		"no such device":                {"", "core\n", "no FortiGate with this name", enough},
		"no such choice":                {"", "edge\n3\n", "neither 1 nor 2", enough},
		"a broken file":                 {broken, "edge\n1\n" + typedKey + "\nyes\n", "line 1, column 32: this is no JSON", enough},
		"a device that isn't there":     {strings.Replace(other, "other", "gone", 1), "edge\n", `changes.json names "gone"`, enough},
		"stopped at the device":         {other, "", "stopped before there was an answer", enough},
		"stopped at the choice":         {other, "edge\n", "stopped before there was an answer", enough},
		"stopped at the key":            {other, "edge\n1\n", "stopped before there was an answer", enough},
		"stopped before it was written": {other, "edge\n1\n" + typedKey + "\n", "stopped before there was an answer", rulesOnly},
	} {
		t.Run(name, func(t *testing.T) {
			cfg, fgt, _ := changeable(t)
			l := newLab(t, cfg)
			fgt.Reads = c.reads
			before := "no file"
			if c.file == "" {
				_ = os.Remove(l.path("changes.json"))
			} else {
				before = c.file
				l.write("changes.json", c.file)
			}
			code, out := l.changes(c.typed, "on")
			if (code == 0) != strings.HasSuffix(c.typed, "no\n") || !strings.Contains(out, c.want) || strings.Contains(out, "read-key") || strings.Contains(out, typedKey) {
				t.Errorf("%d %s", code, out)
			}
			l.untouched(before)
			if len(fgt.Puts) != 0 {
				t.Errorf("something was sent: %v", fgt.Puts)
			}
		})
	}
}

// What stands in the file stays there, and somebody who changes it meanwhile keeps their text.
func TestTheRestOfTheFileStays(t *testing.T) {
	cfg, fgt, _ := changeable(t)
	l := newLab(t, cfg)
	fgt.Reads = rulesOnly
	const text = `{"fortigate":[{"name":"other","credential":"env:FGT_CHANGE"}],"app":"https://besfort.example.com","only_at_the_relay":true,"app_passkeys_until":"2099-01-31"}`
	l.write("changes.json", text)
	code, out := l.changes("1\n"+typedKey+"\nyes\nno\n", "on", "edge")
	var got bytes.Buffer
	if err := json.Compact(&got, []byte(l.read("changes.json"))); err != nil || got.String() != strings.Replace(text, `}],`, `},{"name":"edge","credential":"systemd:edge-change"}],`, 1) {
		t.Errorf("%v %s", err, &got)
	}
	if code != 0 || !strings.Contains(out, "goes on as before until it restarts: sudo systemctl restart besfort") || slices.Contains(l.calls, "restart") {
		t.Errorf("%d %v %s", code, l.calls, out)
	}
	if err := writeChanges(cfg, []byte(text), []byte("{}")); err == nil || !strings.Contains(l.read("changes.json"), "edge") {
		t.Errorf("written over what somebody else wrote: %v", err)
	}
}

// Who stores a new key for a device needs any_setting again, and the command says so. Another device keeps it.
func TestANewKeyTakesAnySettingOut(t *testing.T) {
	cfg, fgt, _ := changeable(t)
	l := newLab(t, cfg)
	fgt.Reads = rulesOnly
	const other = `{"name":"other","credential":"env:FGT_CHANGE","any_setting":true}`
	l.write("changes.json", `{"fortigate":[{"name":"edge","credential":"env:FGT_CHANGE","any_setting":true},`+other+`]}`)
	code, out := l.changes("1\n"+typedKey+"\nyes\nno\n", "on", "edge")
	var got bytes.Buffer
	if err := json.Compact(&got, []byte(l.read("changes.json"))); err != nil || got.String() != `{"fortigate":[`+other+`,{"name":"edge","credential":"systemd:edge-change"}]}` {
		t.Errorf("%v %s", err, &got)
	}
	if code != 0 || !strings.Contains(out, "any_setting goes out of changes.json for edge") {
		t.Errorf("%d %s", code, out)
	}
}

// Only root turns changes on, in a terminal. A broken file stays when somebody turns them off.
func TestWhoTurnsChangesOn(t *testing.T) {
	cfg, _, _ := changeable(t)
	l := newLab(t, cfg)
	before := l.read("changes.json")
	var b bytes.Buffer
	for _, way := range []string{"on", "off"} {
		if code := run([]string{"--config", cfg, "changes", way}, strings.NewReader(""), &b, &b); code == 0 || !strings.Contains(b.String(), "only root can turn changes on or off") {
			t.Errorf("%s: %s", way, &b)
		}
		b.Reset()
	}
	terminal := atTerminal
	atTerminal = func(r io.Reader) bool { return false }
	if code, out := l.changes("edge\n", "on"); code == 0 || !strings.Contains(out, "only be turned on in a terminal") {
		t.Errorf("%s", out)
	}
	atTerminal = terminal
	if code, out := l.changes("", "maybe"); code == 0 || !strings.Contains(out, "usage: ") {
		t.Errorf("%s", out)
	}
	l.untouched(before)
	l.write("changes.json", "{")
	if code, out := l.changes("", "off"); code == 0 || !strings.Contains(out, "it stays as it is") || l.read("changes.json") != "{" {
		t.Errorf("%s", out)
	}
}

// A relay that read the file only at its start goes on with changes. The command says so, and restarts it after a question.
func TestOffNeedsARestart(t *testing.T) {
	cfg, _, _ := changeable(t)
	l := newLab(t, cfg)
	l.old = true
	l.runs()
	before := l.read("changes.json")
	if code, out := l.changes("no\n", "off"); code == 0 || !strings.Contains(out, "changes are not off yet") || strings.Contains(out, "counts at once") {
		t.Errorf("%d %s", code, out)
	}
	l.write("changes.json", before)
	if code, out := l.changes("yes\n", "off"); code != 0 || !slices.Contains(l.calls, "restart") {
		t.Errorf("%d %s", code, out)
	}
}

// A relay that runs believes only a file that it can use.
func TestTheFileChangesWhileTheRelayRuns(t *testing.T) {
	cfg, fgt, _ := changeable(t)
	l := newLab(t, cfg)
	l.runs()
	id, good := l.prepared(), l.read("changes.json")
	path := l.path("changes.json")
	put := func(text string) error { return os.WriteFile(path, []byte(text), 0o600) }
	for want, do := range map[string]func() error{
		"changes are off now. ":                   func() error { return os.Remove(path) },
		"can't use its file changes.json":         func() error { return put("{") },
		"can't use its file changes.json. At":     func() error { return os.Chmod(path, 0o666) },
		"names another key for this device since": func() error { return put(strings.Replace(good, "FGT_CHANGE", "OTHER", 1)) },
	} {
		if err := do(); err != nil {
			t.Fatal(err)
		}
		if failed, text := l.ask("ann", "prepare_change", wishFor5, nil); !failed || !strings.Contains(text, want) {
			t.Errorf("not %q: %s", want, text)
		}
		if err := errors.Join(os.RemoveAll(path), put(good)); err != nil {
			t.Fatal(err)
		}
	}
	if code, out := approve(cfg, testApprovalCode+"\n", id); code != 0 || fgt.Rules[5]["comments"] != "new text" {
		t.Errorf("with the file as it was: %d %s", code, out)
	}
}

// An OPNsense is turned on by hand, and off with the command.
func TestChangesOffOnAnOPNsense(t *testing.T) {
	asService(t)
	t.Setenv("OPN_READ", "read-secret")
	t.Setenv("OPN_CHANGE", "change-secret")
	l := newLab(t, filepath.Join(t.TempDir(), "config.json"))
	l.write("config.json", `{"opnsense":[{"name":"fw","url":"https://192.0.2.9","user":"k","credential":"env:OPN_READ"}]}`)
	if code, out := l.changes("", "on", "fw"); code == 0 || !strings.Contains(out, "For an OPNsense, do it by hand") {
		t.Errorf("%d %s", code, out)
	}
	l.untouched("no file")
	l.write("changes.json", `{"opnsense":[{"name":"fw","user":"change-key","credential":"env:OPN_CHANGE"}]}`)
	l.runs()
	if code, out := l.changes("", "off", "fw"); code != 0 || !strings.Contains(out, "This counts at once.") || l.read("changes.json") != "{}\n" {
		t.Errorf("%d %s", code, out)
	}
	if failed, text := l.ask("ann", "change_options", `{"device":"fw"}`, nil); !failed || !strings.Contains(text, "changes are off on this device now") {
		t.Errorf("%s", text)
	}
}

// A change that has begun goes on to its end.
func TestOffDuringAChange(t *testing.T) {
	cfg, _, prepare := changeable(t)
	l := newLab(t, cfg)
	id := prepare("new text").ID
	file := filepath.Join("changes", id+".json")
	var s change.State
	if err := json.Unmarshal([]byte(l.read(file)), &s); err != nil {
		t.Fatal(err)
	}
	s.Where = change.Started
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	l.write(file, string(b))
	if code, out := l.changes("", "off"); code != 0 || !strings.Contains(out, "Change "+id+" has begun already") || strings.Contains(out, "ended now") {
		t.Errorf("%d %s", code, out)
	}
}

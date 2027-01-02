//go:build !windows

// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/change"
	"github.com/besfort-ai/besfort/internal/change/passkey"
	"github.com/besfort-ai/besfort/internal/change/passkey/browser"
	"github.com/besfort-ai/besfort/internal/mcpserver"
	"github.com/besfort-ai/besfort/pkg/link"
)

const app = "https://besfort.example.com"

func newBrowser(t *testing.T) *browser.Browser {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &browser.Browser{Key: key, Origin: app}
}

func addApprover(cfg, typed string, args ...string) (code int, out string) {
	var b bytes.Buffer
	code = run(append([]string{"--config", cfg, "approver"}, args...), strings.NewReader(typed), &b, &b)
	return code, b.String()
}

func offerOf(app string, b *browser.Browser) string {
	return fmt.Sprintf(`{"app":%q,"id":%q,"public":%q}`, app, b.ID(), b.Public())
}

// Ctrl+C at the question ends it at once, and adds nothing.
func TestStopBeforeThePasskeyIsAdded(t *testing.T) {
	typedByPerson(t)
	cfg, _, _ := changeable(t)
	if failed, text := serverAsks(t, cfg)("ann", "approver_offer", offerOf(app, newBrowser(t)), nil); failed {
		t.Fatal(text)
	}
	file := filepath.Join(filepath.Dir(cfg), "changes.json")
	before, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	never, writer := io.Pipe()
	defer writer.Close()
	ctx, stop := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer stop()
	var out bytes.Buffer
	ended := make(chan error, 1)
	go func() { ended <- cmdApprover(ctx, cfg, []string{"add"}, never, &out) }()
	select {
	case err = <-ended:
	case <-time.After(20 * time.Second):
		t.Fatal("it still waits for an answer")
	}
	after, readErr := os.ReadFile(file)
	if err != nil || readErr != nil || !strings.HasSuffix(out.String(), "\nNothing was done.\n") || !bytes.Equal(before, after) {
		t.Errorf("%v %v %s", err, readErr, &out)
	}
}

// A person gets a passkey, reads their change on the page and signs it.
func TestApprovedOnThePage(t *testing.T) {
	typedByPerson(t)
	cfg, fgt, _ := changeable(t)
	b := newBrowser(t)
	code := approverCode(app, "ann", b.ID(), b.Public())
	if failed, text := serverAsks(t, cfg)("ann", "approver_offer", offerOf(app, b), nil); failed || !strings.Contains(text, code) {
		t.Fatal(text)
	}
	if ended, out := addApprover(cfg, code[:4]+"\n", "add"); ended != 0 || !strings.Contains(out, code) || !strings.Contains(out, "goes for every kind of change") || !strings.Contains(out, "a passkey is not enough") {
		t.Fatalf("%d %s", ended, out)
	}
	ask := serverAsks(t, cfg)
	failed, text := ask("ann", "prepare_change", wishFor5, nil)
	var a changeAnswer
	if err := json.Unmarshal([]byte(text), &a); failed || err != nil {
		t.Fatalf("%v %s", err, text)
	}
	if !strings.Contains(a.Next, app+"/changes/"+a.Change) || strings.Contains(a.Next, "terminal") || !strings.Contains(a.Next, "It is waiting for the user in Besfort") {
		t.Errorf("the user is not told about the page: %s", a.Next)
	}
	id := fmt.Sprintf(`{"id":%q}`, a.Change)
	failed, text = ask("ann", "change_preview", id, nil)
	var p page
	if err := json.Unmarshal([]byte(text), &p); failed || err != nil {
		t.Fatalf("%v %s", err, text)
	}
	sum := sha256.Sum256([]byte(p.Text))
	if p.SHA256 != hex.EncodeToString(sum[:]) || !strings.Contains(p.Text, `After:    "new text"`) || p.State != change.Prepared || p.Here {
		t.Fatalf("%+v", p)
	}
	signed := func(b *browser.Browser) string {
		s, err := json.Marshal(map[string]any{"id": a.Change, "signed": b.Sign(sum[:])})
		if err != nil {
			t.Fatal(err)
		}
		return string(s)
	}
	for name, c := range map[string][3]string{
		"another person looks":      {"bob", "change_preview", id},
		"another person ends it":    {"bob", "change_decline", id},
		"another person signs":      {"bob", "change_sign", signed(b)},
		"with a passkey of nobody":  {"ann", "change_sign", signed(newBrowser(t))},
		"without a signature":       {"ann", "change_sign", id},
		"with nothing in it":        {"ann", "change_sign", strings.TrimSuffix(id, "}") + `,"signed":{"id":"","client_data":"","authenticator_data":"","signature":""}}`},
		"another number":            {"ann", "change_preview", `{"id":"../changes"}`},
		"no number":                 {"ann", "change_preview", `{}`},
		"the tool under other name": {"ann", "approve", id},
	} {
		if failed, text := ask(c[0], c[1], c[2], nil); !failed {
			t.Errorf("%s: %s", name, text)
		}
	}
	if failed, text := ask("ann", "change_preview", id, []string{"other"}); !failed {
		t.Errorf("a client that may not read this device: %s", text)
	}
	if len(fgt.Changes()) != 0 {
		t.Fatal("something was changed")
	}
	failed, text = ask("ann", "change_sign", signed(b), nil)
	if err := json.Unmarshal([]byte(text), &p); failed || err != nil || p.State != change.Done || fgt.Rule(5)["comments"] != "new text" {
		t.Fatalf("%v %s", err, text)
	}
	if failed, text := ask("ann", "change_sign", signed(b), nil); !failed {
		t.Errorf("the same signature again: %s", text)
	}
	record, err := os.ReadFile(filepath.Join(filepath.Dir(cfg), "audit.jsonl"))
	if err != nil || !strings.Contains(string(record), `"approver":"passkey:ann"`) {
		t.Errorf("%v: the record doesn't say who approved", err)
	}
	// The way back is a change of its own, prepared from the page and signed there.
	if !p.Back {
		t.Error("the page doesn't learn that it can offer the way back")
	}
	if failed, text := ask("bob", "change_back", id, nil); !failed {
		t.Errorf("another person takes it back: %s", text)
	}
	was := p.Change
	failed, text = ask("ann", "change_back", id, nil)
	p = page{}
	if err := json.Unmarshal([]byte(text), &p); failed || err != nil || p.Change == was || p.State != change.Prepared || p.Back || !strings.Contains(p.Text, "Undoes:   "+was) || fgt.Rule(5)["comments"] != "new text" {
		t.Fatalf("%v %s", err, text)
	}
	sum = sha256.Sum256([]byte(p.Text))
	a.Change = p.Change
	if failed, text = ask("ann", "change_sign", signed(b), nil); failed || fgt.Rule(5)["comments"] != "old text" {
		t.Fatalf("%s", text)
	}
	if _, text = ask("ann", "change_preview", id, nil); !strings.Contains(text, `"state":"taken back"`) || !strings.Contains(text, `"undone_by":"`+p.Change+`"`) || !strings.Contains(text, `"can_go_back_here":false`) {
		t.Error(text)
	}
	if failed, text := ask("ann", "change_back", id, nil); !failed {
		t.Errorf("it goes back twice: %s", text)
	}
	if _, text := ask("ann", "prepare_change", `{"device":"edge","steps":[{"action":"edit","object":"rule","id":"5","fields":{"status":["disable"]}}]}`, nil); strings.Contains(text, "in a terminal") || !strings.Contains(text, "/changes/") {
		t.Error(text)
	}
}

// Two changes wait, one of them takes the place of a third. The person ends one on the page, and the AI client hears it.
func TestEndedOnThePage(t *testing.T) {
	cfg, fgt, _ := changeable(t)
	ask := serverAsks(t, cfg)
	prepared := func(text, more string) (a changeAnswer) {
		t.Helper()
		failed, got := ask("ann", "prepare_change", strings.Replace(strings.Replace(wishFor5, "new text", text, 1), `{"device"`, `{`+more+`"device"`, 1), nil)
		if err := json.Unmarshal([]byte(got), &a); failed || err != nil {
			t.Fatalf("%v %s", err, got)
		}
		return a
	}
	state := func(id string) string {
		t.Helper()
		_, got := ask("ann", "change_status", fmt.Sprintf(`{"device":"edge","change":%q}`, id), nil)
		return got
	}
	first, second := prepared("one", ""), prepared("two", "")
	third := prepared("three", fmt.Sprintf(`"instead_of":%q,`, first.Change))
	if got := state(first.Change); !strings.Contains(got, `"state":"not done"`) || !strings.Contains(got, "A newer change took its place.") {
		t.Error(got)
	}
	for range 2 {
		failed, got := ask("ann", "change_decline", fmt.Sprintf(`{"id":%q}`, second.Change), nil)
		var p page
		if err := json.Unmarshal([]byte(got), &p); failed || err != nil || p.State != change.NotDone || p.Why != "Skipped. The person decided against it." || p.Change != second.Change || p.Text == "" {
			t.Errorf("%v %s", err, got)
		}
	}
	if got := state(second.Change); !strings.Contains(got, "The person decided against it.") {
		t.Error(got)
	}
	if got := state(third.Change); !strings.Contains(got, `"state":"prepared"`) || len(fgt.Changes()) != 0 {
		t.Errorf("%s, and %q was sent", got, fgt.Changes())
	}
	if failed, got := ask("ann", "prepare_change", fmt.Sprintf(`{"device":"edge","take_back":%q,"instead_of":%q}`, first.Change, third.Change), nil); !failed {
		t.Error(got)
	}
}

// A new chat asks without a number. It gets the changes of this person only, on the devices that it may read, also after the relay
// started again and with a second kind of firewall.
func TestAllMyChanges(t *testing.T) {
	typedByPerson(t)
	cfg, fgt, _ := changeable(t)
	clock := time.Now()
	changeClock = func() time.Time { return clock }
	t.Cleanup(func() { changeClock = time.Now })
	t.Setenv("OPN_READ", "opn-read-key")
	t.Setenv("OPN_CHANGE", "opn-change-key")
	for file, with := range map[string]string{"config.json": `{"name":"second","url":"https://192.0.2.9","user":"r","credential":"env:OPN_READ","pin_sha256":"` + strings.Repeat("ab", 32) + `"}`, "changes.json": `{"name":"second","user":"c","credential":"env:OPN_CHANGE"}`} {
		file = filepath.Join(filepath.Dir(cfg), file)
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(strings.TrimSuffix(string(b), "}")+`,"opnsense":[`+with+`]}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ask := serverAsks(t, cfg)
	list := func(who, args string, only []string) (a changeList) {
		t.Helper()
		failed, text := ask(who, "change_status", args, only)
		if err := json.Unmarshal([]byte(text), &a); failed || err != nil {
			t.Fatalf("%v %s", err, text)
		}
		return a
	}
	if a := list("ann", `{}`, nil); len(a.Waiting)+len(a.Others) != 0 || a.Next != "Nothing waits for an approval." {
		t.Errorf("%+v", a)
	}
	var ids []string
	for _, text := range []string{"one", "two", "three"} {
		failed, got := ask("ann", "prepare_change", strings.Replace(wishFor5, "new text", text, 1), nil)
		var a changeAnswer
		if err := json.Unmarshal([]byte(got), &a); failed || err != nil {
			t.Fatalf("%v %s", err, got)
		}
		ids = append(ids, a.Change)
		clock = clock.Add(time.Second)
	}
	if failed, got := ask("ann", "prepare_change", fmt.Sprintf(`{"device":"edge","skip":%q}`, ids[1]), nil); failed || !strings.Contains(got, "Skipped.") {
		t.Error(got)
	}
	for name, wish := range map[string][2]string{
		"of another person":       {"bob", fmt.Sprintf(`{"device":"edge","skip":%q}`, ids[0])},
		"of another device":       {"ann", fmt.Sprintf(`{"device":"second","skip":%q}`, ids[0])},
		"together with something": {"ann", fmt.Sprintf(`{"skip":%q,`, ids[0]) + wishFor5[1:]},
	} {
		if failed, got := ask(wish[0], "prepare_change", wish[1], nil); !failed {
			t.Errorf("skip %s: %s", name, got)
		}
	}
	if code, out := approve(cfg, testApprovalCode+"\n", ids[0]); code != 0 || fgt.Rule(5)["comments"] != "one" {
		t.Fatalf("%d %s", code, out)
	}
	ask = serverAsks(t, cfg)
	a := list("ann", `{}`, nil)
	if len(a.Waiting) != 1 || a.Waiting[0].Change != ids[2] || !strings.Contains(a.Waiting[0].Text, `After:    "three"`) || a.Waiting[0].Until == "" || a.Waiting[0].Made == "" {
		t.Errorf("waiting: %+v", a.Waiting)
	}
	if len(a.Others) != 2 || a.Others[0].State+a.Others[1].State != change.Done+change.NotDone && a.Others[0].State+a.Others[1].State != change.NotDone+change.Done || a.Others[0].Ended == "" {
		t.Errorf("others: %+v", a.Others)
	}
	// A finished change takes one line: what, which device, how it ended.
	for _, one := range a.Others {
		if one.Text != "" || one.Made != "" || one.Device == "" || !strings.HasPrefix(one.What, "edit rule ") || strings.Contains(one.What, "\n") {
			t.Errorf("a finished change: %+v", one)
		}
	}
	if !strings.Contains(a.Next, "change_status with its number also gives its text, its steps and when it was prepared") {
		t.Errorf("nothing says where the rest of a finished change is: %q", a.Next)
	}
	// The number gives what the short form leaves out.
	for id, after := range map[string]string{ids[0]: `After:    "one"`, ids[1]: `After:    "two"`} {
		var whole struct {
			State, Text string
			Made        string `json:"prepared_at"`
			Steps       []step
		}
		failed, got := ask("ann", "change_status", fmt.Sprintf(`{"change":%q}`, id), nil)
		if err := json.Unmarshal([]byte(got), &whole); failed || err != nil || whole.State == change.Prepared || !strings.Contains(whole.Text, after) || whole.Made == "" || len(whole.Steps) != 1 || len(whole.Steps[0].Values) == 0 {
			t.Errorf("a finished change by its number: %v %s", err, got)
		}
	}
	for name, a := range map[string]changeList{"another person": list("bob", `{}`, nil), "a client without this device": list("ann", `{}`, []string{"second"}), "another device": list("ann", `{"device":"second"}`, nil)} {
		if len(a.Waiting)+len(a.Others) != 0 {
			t.Errorf("%s: %+v", name, a)
		}
	}
	if a := list("ann", `{"device":"edge"}`, []string{"edge"}); len(a.Waiting) != 1 {
		t.Errorf("%+v", a)
	}
	if failed, got := ask("ann", "change_status", fmt.Sprintf(`{"change":%q}`, ids[0]), nil); failed || !strings.Contains(got, `"state":"done"`) {
		t.Errorf("a number without a device: %s", got)
	}
	if failed, got := ask("ann", "change_status", fmt.Sprintf(`{"change":%q}`, ids[0]), []string{"second"}); !failed || strings.Contains(got, "Office") {
		t.Errorf("a client without this device: %s", got)
	}
	clock = clock.Add(6 * 24 * time.Hour)
	if a := list("ann", `{}`, nil); len(a.Waiting) != 0 || len(a.Others) != 3 {
		t.Errorf("after 6 days: %d and %d", len(a.Waiting), len(a.Others))
	}
	clock = clock.Add(2 * 24 * time.Hour)
	if a := list("ann", `{}`, nil); len(a.Others) != 0 {
		t.Errorf("after 8 days: %+v", a.Others)
	}
}

// The relay runs these calls only when the server names one of its pages as the caller.
func TestPageCallsAreOnlyForPages(t *testing.T) {
	cfg, _, _ := changeable(t)
	cs := overStdio(t, cfg)
	page := []string{"approver_offer", "approver_page", "change_back", "change_decline", "change_preview", "change_sign"}
	for _, name := range append([]string{"prepare_change"}, page...) {
		if _, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: name, Arguments: map[string]any{"id": "x"}}); err == nil || !strings.Contains(err.Error(), "unknown tool") {
			t.Errorf("%s: %v", name, err)
		}
	}
	tools := serverTools(t, cfg)
	conn := overLink(t, tools)
	for _, tool := range conn.Tools {
		if tool.WritesDown != (tool.Name == "prepare_change") || tool.Access != link.ReadOnly {
			t.Errorf("%s: writes down %v, access %q", tool.Name, tool.WritesDown, tool.Access)
		}
	}
	ask := func(from, tool string) string {
		t.Helper()
		res, err := conn.Call(t.Context(), link.Call{Tool: tool, Args: json.RawMessage(`{"id":"7"}`), Person: link.Party{ID: "ann", Name: "Ann"}, Connection: link.Party{ID: from, Name: "x"}})
		if err != nil || !res.Failed {
			t.Errorf("%s from %s: %v %+v", tool, from, err, res)
		}
		return strings.Join(res.Texts, " ")
	}
	for _, name := range page {
		i := slices.IndexFunc(conn.Tools, func(tool link.Tool) bool { return tool.Name == name })
		if i < 0 {
			t.Fatalf("the server doesn't get %s", name)
		}
		if schema := string(conn.Tools[i].InputSchema); strings.Contains(schema, `"writeOnly":true`) != (name == "change_sign") {
			t.Errorf("%s: %s", name, schema)
		}
		if got := ask("0b7c9e1a", name); !strings.Contains(got, "no such tool") {
			t.Errorf("an AI client asks for %s: %s", name, got)
		}
	}
	if got := ask("besfort-page", "change_preview"); !strings.Contains(got, "you have no change with this number") {
		t.Errorf("the page: %s", got)
	}
}

// overLink connects the tools to a simulated Besfort server, as besfort run does.
func overLink(t *testing.T, tools *mcpserver.Tools) *link.Conn {
	t.Helper()
	list, err := tools.Link()
	if err != nil {
		t.Fatal(err)
	}
	conns := make(chan *link.Conn, 1)
	server := &link.Server{Directory: &besfortServer{t: t, code: "code"}, Connected: func(ctx context.Context, c *link.Conn) { conns <- c; <-ctx.Done() }}
	ts := httptest.NewUnstartedServer(nil)
	server.Address = "https://" + ts.Listener.Addr().String()
	if ts.Config.Handler, err = server.Handler(); err != nil {
		t.Fatal(err)
	}
	ts.StartTLS()
	t.Cleanup(ts.Close)
	network := link.Network{RootCAs: x509.NewCertPool()}
	network.RootCAs.AddCert(ts.Certificate())
	id, key, err := link.Enroll(t.Context(), server.Address, network, "code", "office")
	if err != nil {
		t.Fatal(err)
	}
	relay := &link.Relay{Server: server.Address, Network: network, ID: id, Key: key, Version: "test", Tools: list, Run: tools.RunLink, Limits: true, Refused: tools.RefusedLink, Devices: tools.Devices}
	go func() { _ = relay.Connect(t.Context()) }()
	select {
	case c := <-conns:
		return c
	case <-time.After(30 * time.Second):
		t.Fatal("the relay did not connect")
		return nil
	}
}

// A passkey is enough for every kind, unless changes.json says that all is approved at the relay's own computer.
func TestOnlyAtTheRelay(t *testing.T) {
	for _, here := range []bool{false, true} {
		cfg, _, _ := changeable(t)
		if here {
			path := filepath.Join(filepath.Dir(cfg), "changes.json")
			b, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, bytes.Replace(b, []byte("{"), []byte(`{"only_at_the_relay":true,`), 1), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		ask := serverAsks(t, cfg)
		for kind, to := range map[string]string{"status": "disable", "logging": "all"} {
			_, text := ask("ann", "prepare_change", fmt.Sprintf(`{"device":"edge","steps":[{"action":"edit","object":"rule","id":"5","fields":{%q:[%q]}}]}`, kind, to), nil)
			var a changeAnswer
			if err := json.Unmarshal([]byte(text), &a); err != nil {
				t.Fatalf("%v %s", err, text)
			}
			_, text = ask("ann", "change_preview", fmt.Sprintf(`{"id":%q}`, a.Change), nil)
			var p page
			if err := json.Unmarshal([]byte(text), &p); err != nil || p.Here != here || p.Text == "" {
				t.Errorf("%s: %v %s", kind, err, text)
			}
		}
	}
}

func TestApproverRefused(t *testing.T) {
	cfg, _, _ := changeable(t)
	path := filepath.Join(filepath.Dir(cfg), "changes.json")
	b, other := newBrowser(t), newBrowser(t)
	code := func(who string, b *browser.Browser) string { return approverCode(app, who, b.ID(), b.Public()) }
	typedByPerson(t)
	if ended, out := addApprover(cfg, code("ann", b)[:4]+"\n", "add"); ended == 0 || !strings.Contains(out, "no new passkey waits") {
		t.Errorf("%d %s", ended, out)
	}
	ask := serverAsks(t, cfg)
	offer := func(who, args string) bool { failed, _ := ask(who, "approver_offer", args, nil); return !failed }
	for name, c := range map[string][2]string{
		"http": {"ann", offerOf("http://besfort.example.com", b)}, "no person": {"", offerOf(app, b)}, "a person with a line end": {"ann\nbob", offerOf(app, b)},
		"no key": {"ann", fmt.Sprintf(`{"app":%q,"id":%q,"public":"AAAA"}`, app, b.ID())}, "no ID": {"ann", fmt.Sprintf(`{"app":%q,"id":"x","public":%q}`, app, b.Public())},
	} {
		if offer(c[0], c[1]) {
			t.Errorf("%s: taken", name)
		}
	}
	if !offer("ann", offerOf(app, newBrowser(t))) || !offer("ann", offerOf(app, b)) || !offer("bob", offerOf(app, other)) {
		t.Fatal("a right one was refused")
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		typed string
		args  []string
	}{
		"yes": {"yes\n", []string{"add"}}, "only a line end": {"\n", []string{"add"}}, "nothing typed": {"", []string{"add"}}, "the whole code": {code("ann", b) + "\n", []string{"add"}}, "nothing": {code("ann", b)[:4] + "\n", nil},
		"with values": {code("ann", b)[:4] + "\n", []string{"add", app, "ann", b.ID(), b.Public()}}, "another word": {code("ann", b)[:4] + "\n", []string{"remove"}},
	} {
		_, out := addApprover(cfg, c.typed, c.args...)
		if after, err := os.ReadFile(path); err != nil || !bytes.Equal(before, after) {
			t.Errorf("%s: the file changed: %s", name, out)
		}
	}
	atTerminal = func(io.Reader) bool { return false }
	if ended, out := addApprover(cfg, code("ann", b)[:4]+"\n", "add"); ended == 0 || !strings.Contains(out, "can only be added in a terminal") {
		t.Errorf("%d %s", ended, out)
	}
	atTerminal = func(io.Reader) bool { return true }
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
	if ended, out := addApprover(cfg, strings.ToLower(code("ann", b)[:4])+"\n", "add"); ended != 0 || strings.Count(out, "Code:") != 2 {
		t.Fatal(out)
	}
	if ended, out := addApprover(cfg, code("ann", b)[:4]+"\n", "add"); ended != 0 || strings.Contains(out, code("ann", b)) || !strings.Contains(out, "Nothing was done") {
		t.Errorf("twice: %s", out)
	}
	if ended, out := addApprover(cfg, code("bob", other)[:4]+"\n", "add"); ended != 0 {
		t.Error(out)
	}
	ask = serverAsks(t, cfg) // started again
	if offer("eve", offerOf("https://besfort.example.org", newBrowser(t))) {
		t.Error("another app")
	}
	var file changesConfig
	after, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(after, &file) != nil || len(file.Passkeys) != 2 || file.Passkeys[0].Person != "ann" || file.Passkeys[0].ID != b.ID() || len(file.FortiGate) != 1 || file.App != app {
		t.Errorf("%v %s", err, after)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o640 {
		t.Errorf("%v %v", info.Mode(), err)
	}
	if left, _ := filepath.Glob(filepath.Join(filepath.Dir(cfg), ".changes-*")); len(left) != 0 {
		t.Errorf("left behind: %q", left)
	}
	// The code is about all four parts.
	seen := map[string]bool{}
	for _, c := range []string{code("ann", b), approverCode(app+"x", "ann", b.ID(), b.Public()), code("bob", b), approverCode(app, "ann", other.ID(), b.Public()), approverCode(app, "ann", b.ID(), other.Public())} {
		seen[c] = true
	}
	if len(seen) != 5 {
		t.Error(seen)
	}
}

// A passkey is only added to a file that the relay takes at its next start. Root can add one, too, as the guide says.
func TestApproverChecksTheRights(t *testing.T) {
	for _, user := range []int{4711, 0} {
		for mode, want := range map[os.FileMode]string{0o666: "others on this computer have too many rights on ", 0o640: ""} {
			t.Run(fmt.Sprintf("user %d, mode %o", user, mode), func(t *testing.T) {
				typedByPerson(t)
				cfg, _, _ := changeable(t)
				path := filepath.Join(filepath.Dir(cfg), "changes.json")
				b := newBrowser(t)
				if failed, text := serverAsks(t, cfg)("ann", "approver_offer", offerOf(app, b), nil); failed {
					t.Fatal(text)
				}
				before, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(path, mode); err != nil {
					t.Fatal(err)
				}
				myUser = func() int { return user } // changeable puts the real one back
				ended, out := addApprover(cfg, approverCode(app, "ann", b.ID(), b.Public())[:4]+"\n", "add")
				after, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				if want == "" {
					if ended != 0 || !strings.Contains(out, `Added for "ann"`) || !bytes.Contains(after, []byte(b.ID())) {
						t.Errorf("not added: %d %s", ended, out)
					}
					return
				}
				if ended == 0 || !strings.Contains(out, want) || strings.Contains(out, "Code:") {
					t.Errorf("%d %s", ended, out)
				}
				if !bytes.Equal(before, after) {
					t.Errorf("the file changed: %s", after)
				}
			})
		}
	}
}

// A passkey waits for an hour, only so many wait, and what isn't a file of ours doesn't hold up an administrator.
func TestOffersWait(t *testing.T) {
	now := time.Now()
	r := &change.Relay{Dir: t.TempDir(), Now: func() time.Time { return now }}
	b := newBrowser(t)
	give := func(who string) error {
		_, err := r.Offer(change.Offer{App: app, ID: b.ID(), Public: b.Public(), For: audit.Party{ID: who, Name: who}})
		return err
	}
	for i := range 20 {
		if err := give(fmt.Sprint("p", i)); err != nil {
			t.Fatal(err)
		}
	}
	if give("more") == nil || give("p7") != nil {
		t.Error("the most is wrong")
	}
	if err := syscall.Mkfifo(filepath.Join(r.Dir, "offers", "pipe.json"), 0o600); err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob(filepath.Join(r.Dir, "offers", "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(files[0], filepath.Join(r.Dir, "offers", "link.json")); err != nil {
		t.Fatal(err)
	}
	if all, err := r.Offers(); err != nil || len(all) != 20 {
		t.Error(len(all), err)
	}
	now = now.Add(61 * time.Minute)
	if all, err := r.Offers(); err != nil || len(all) != 0 {
		t.Error(len(all), err)
	}
	if err := give("more"); err != nil {
		t.Error(err)
	}
}

// A part of changes.json that this relay doesn't know could say when a change is not allowed. So nothing is changed, and reading goes on.
func TestAnUnknownPartOfTheSettings(t *testing.T) {
	typedByPerson(t)
	cfg, fgt, _ := changeable(t)
	path := filepath.Join(filepath.Dir(cfg), "changes.json")
	const text = `{"fortigate":[{"name":"edge","credential":"env:FGT_CHANGE"}],"own_part":{"a":[1,2]}}`
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	ask := serverAsks(t, cfg)
	if failed, out := ask("ann", "prepare_change", wishFor5, nil); !failed {
		t.Error(out)
	}
	if failed, out := ask("ann", "list_devices", `{}`, nil); failed || !strings.Contains(out, "edge") {
		t.Errorf("reading doesn't go on: %s", out)
	}
	if ended, out := addApprover(cfg, "", "add"); ended == 0 || !strings.Contains(out, "can't be read, so nothing was added") {
		t.Errorf("%d %s", ended, out)
	}
	if len(fgt.Changes()) != 0 {
		t.Error("something was changed")
	}

	// With an added check that has this part, the check gets its settings, and adding a passkey keeps them.
	var got string
	refuse := true
	was := change.Extra
	t.Cleanup(func() { change.Extra = was })
	change.Extra = &change.Addition{Setting: "own_part", New: func(b json.RawMessage) (*change.Added, error) {
		if got = string(b); refuse {
			return nil, errors.New("not like this")
		}
		return &change.Added{Page: func(change.State, func(string, passkey.Signed) error) any { return "from the check" }, Shows: func(change.Preview, string) bool { return true }}, nil
	}}
	ask = serverAsks(t, cfg)
	if failed, out := ask("ann", "prepare_change", wishFor5, nil); !failed {
		t.Errorf("the check refuses its settings: %s", out)
	}
	if failed, out := ask("ann", "list_devices", `{}`, nil); failed {
		t.Errorf("reading doesn't go on: %s", out)
	}
	refuse = false
	for _, person := range []string{"ann", "bob"} {
		b := newBrowser(t)
		ask = serverAsks(t, cfg)
		if failed, out := ask(person, "approver_offer", offerOf(app, b), nil); failed || !strings.Contains(strings.Join(strings.Fields(got), ""), `{"a":[1,2]}`) {
			t.Fatalf("%s %s", out, got)
		}
		if ended, out := addApprover(cfg, approverCode(app, person, b.ID(), b.Public())[:4]+"\n", "add"); ended != 0 {
			t.Fatal(out)
		}
	}
	got = ""
	ask = serverAsks(t, cfg)
	var a changeAnswer
	failed, out := ask("ann", "prepare_change", wishFor5, nil)
	if err := json.Unmarshal([]byte(out), &a); failed || err != nil || len(strings.Fields(got)) == 0 || !strings.Contains(got, "2") {
		t.Fatalf("%v %s %s", err, out, got)
	}
	id := fmt.Sprintf(`{"id":%q}`, a.Change)
	if failed, out := ask("bob", "change_preview", id, nil); failed || !strings.Contains(out, `"added":"from the check"`) {
		t.Errorf("the page with a known passkey: %s", out)
	}
	if failed, out := ask("eve", "change_preview", id, nil); !failed {
		t.Errorf("the page without a known passkey: %s", out)
	}
	if failed, out := ask("bob", "change_status", fmt.Sprintf(`{"change":%q}`, a.Change), nil); !failed {
		t.Errorf("an AI client sees it: %s", out)
	}
	if ended, out := approve(cfg, testApprovalCode+"\n", a.Change); ended == 0 || !strings.Contains(out, "only on the page") || len(fgt.Changes()) != 0 {
		t.Errorf("the right number at the relay's own computer: %d %s", ended, out)
	}

	// A part without a value, or one with which no change can be approved: nothing is changed, and reading goes on.
	for _, more := range []string{`"own_part":null`, `"own_part":1,"only_at_the_relay":true`} {
		if err := os.WriteFile(path, []byte(`{"fortigate":[{"name":"edge","credential":"env:FGT_CHANGE"}],`+more+`}`), 0o600); err != nil {
			t.Fatal(err)
		}
		ask = serverAsks(t, cfg)
		if failed, out := ask("ann", "prepare_change", wishFor5, nil); !failed {
			t.Errorf("%s: %s", more, out)
		}
		if failed, out := ask("ann", "list_devices", `{}`, nil); failed {
			t.Errorf("%s: reading doesn't go on: %s", more, out)
		}
	}
}

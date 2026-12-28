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

	"github.com/besfort-ai/relay/internal/audit"
	"github.com/besfort-ai/relay/internal/change"
	"github.com/besfort-ai/relay/internal/change/passkey/browser"
	"github.com/besfort-ai/relay/internal/mcpserver"
	"github.com/besfort-ai/relay/pkg/link"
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
	if !strings.Contains(a.Next, app+"/changes/"+a.Change) || strings.Contains(a.Next, "terminal") {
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

// The relay runs these calls only when the server names one of its pages as the caller.
func TestPageCallsAreOnlyForPages(t *testing.T) {
	cfg, _, _ := changeable(t)
	cs := overStdio(t, cfg)
	page := []string{"approver_offer", "change_back", "change_preview", "change_sign"}
	for _, name := range append([]string{"prepare_change"}, page...) {
		if _, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: name, Arguments: map[string]any{"id": "x"}}); err == nil || !strings.Contains(err.Error(), "unknown tool") {
			t.Errorf("%s: %v", name, err)
		}
	}
	tools := serverTools(t, cfg)
	conn := overLink(t, tools)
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

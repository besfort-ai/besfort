//go:build !windows

// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/connectors/fortigate"
	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/change"
	"github.com/besfort-ai/besfort/internal/config"
	"github.com/besfort-ai/besfort/internal/devicetls"
	"github.com/besfort-ai/besfort/internal/mcpserver"
	"github.com/besfort-ai/besfort/mock/fortios"
	"github.com/besfort-ai/besfort/pkg/link"
)

// changeable is a config with a FortiGate whose rule 5 may be changed. prepare makes a preview, as an AI client would.
func changeable(t *testing.T) (cfg string, fgt *fortios.Changeable, prepare func(after string) change.Preview) {
	t.Helper()
	asService(t)
	reads, err := fortios.New("read-key")
	if err != nil {
		t.Fatal(err)
	}
	reads.Version = "v7.4.14"
	fgt = &fortios.Changeable{Server: reads, Key: "change-key", Rules: map[int]map[string]any{5: fortios.Policy(map[string]any{"policyid": 5, "name": "Office to web", "comments": "old text", "status": "enable", "logtraffic": "utm"})}}
	ts := httptest.NewTLSServer(fgt)
	t.Cleanup(ts.Close)
	sum := sha256.Sum256(ts.Certificate().Raw)
	t.Setenv("FGT_READ", "read-key")
	t.Setenv("FGT_CHANGE", "change-key")
	dir := t.TempDir()
	cfg = filepath.Join(dir, "config.json")
	text := fmt.Sprintf(`{"fortigate":[{"name":"edge","url":%[1]q,"vdom":"root","credential":"env:FGT_READ","pin_sha256":%[2]q},
		{"name":"other","url":%[1]q,"vdom":"root","credential":"env:FGT_READ","pin_sha256":%[2]q}]}`, ts.URL, devicetls.FormatPin(sum[:]))
	for name, s := range map[string]string{"config.json": text, "changes.json": `{"fortigate":[{"name":"edge","credential":"env:FGT_CHANGE"}]}`} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return cfg, fgt, func(after string) change.Preview {
		t.Helper()
		c, err := config.Load(cfg)
		if err != nil {
			t.Fatal(err)
		}
		log, err := audit.Open(c.AuditFile)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = log.Close() }()
		r, err := loadChanges(t.Context(), cfg, c, log)
		if err != nil {
			t.Fatal(err)
		}
		p, err := r.Prepare(t.Context(), change.Wish{Device: "edge", Kind: change.Comment, Rule: "5", After: after, For: audit.Party{ID: "u1", Name: "Ann"}})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
}

func approve(cfg, typed string, args ...string) (code int, out string) {
	var b bytes.Buffer
	code = run(append([]string{"--config", cfg, "approve"}, args...), strings.NewReader(typed), &b, &b)
	return code, b.String()
}

const testApprovalCode = "k4m9x2p7"

func typedByPerson(t *testing.T) {
	t.Helper()
	was := atTerminal
	atTerminal = func(io.Reader) bool { return true }
	wasCode := approvalCode
	approvalCode = func() string { return testApprovalCode }
	t.Cleanup(func() {
		atTerminal = was
		approvalCode = wasCode
	})
}

func TestApproveCommand(t *testing.T) {
	typedByPerson(t)
	cfg, fgt, prepare := changeable(t)
	if code, out := approve(cfg, ""); code != 0 || !strings.Contains(out, "Nothing waits") {
		t.Fatalf("%d %s", code, out)
	}
	p := prepare("new text")
	if code, out := approve(cfg, ""); code != 0 || !strings.Contains(out, p.Text()) {
		t.Errorf("%d %s", code, out)
	}
	for _, typed := range []string{"", "\n", "y\n", "yes\n", "5\n", "55\n", "05\n", p.ID[:8] + "\n"} {
		if code, out := approve(cfg, typed, p.ID); code != 0 || !strings.Contains(out, "Nothing was done.") || !strings.Contains(out, p.Text()) || !strings.Contains(out, "type "+testApprovalCode) {
			t.Errorf("%q: %d %s", typed, code, out)
		}
	}
	if n := len(fgt.Changes()); n != 0 {
		t.Fatalf("%d changes", n)
	}
	if code, out := approve(cfg, testApprovalCode+"\n", p.ID); code != 0 || !strings.Contains(out, "Done. To take it back") || fgt.Rule(5)["comments"] != "new text" {
		t.Errorf("%d %s", code, out)
	}
	if code, out := approve(cfg, testApprovalCode+"\n", p.ID); code != 0 || !strings.Contains(out, ": done.") || len(fgt.Changes()) != 1 {
		t.Errorf("%d %s", code, out)
	}
	if code, out := approve(cfg, testApprovalCode+"\n", "--back", p.ID); code != 0 || !strings.Contains(out, "Undoes:   "+p.ID) || fgt.Rule(5)["comments"] != "old text" {
		t.Errorf("%d %s", code, out)
	}
	b, err := os.ReadFile(filepath.Join(filepath.Dir(cfg), "audit.jsonl"))
	if err != nil || strings.Count(string(b), `"tool":"change_rule"`) != 6 || strings.Count(string(b), `"state":"backup removed"`) != 2 || strings.Contains(string(b), "change-key") {
		t.Errorf("%v %s", err, b)
	}
}

// Text from a pipe approves nothing, whatever it says.
func TestApproveNeedsATerminal(t *testing.T) {
	cfg, fgt, prepare := changeable(t)
	p := prepare("new text")
	if code, out := approve(cfg, "5\n", p.ID); code != 1 || !strings.Contains(out, "can only be approved in a terminal") || len(fgt.Changes()) != 0 {
		t.Errorf("%d %s", code, out)
	}
	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if atTerminal(f) {
		t.Error("this is no terminal")
	}
}

const aPasskey = `{"person":"u1","id":"YlMB442-u8JXDOPprhmKG8I__4bOfxQht36BobDJaBw","public_key":"MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEFqBLq9BSk6aoZL8C4cE3twj2UmicLkYlIDtOEG7T_BZy1IG_bcInP58RN9pTg6LhCZml_sAXNgG9CX_rFteFtA"}`

func withPage(address string) string {
	return strings.TrimSuffix(aPasskey, "}") + fmt.Sprintf(`,"page":%q}`, address)
}

// The same key under two names is no second key. The relay goes on reading, has no tools for changes, and says why.
func TestTheSameKeyUnderTwoNames(t *testing.T) {
	typedByPerson(t)
	cfg, fgt, prepare := changeable(t)
	p := prepare("new text")
	c, conn, err := loadDevices(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	log, err := audit.Open(c.AuditFile)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	const why = "changes.json: edge has the same key for reading and for changes. Changes are off until it has a second one."
	for _, key := range []string{"read-key", "read-key ", "read-key\n"} {
		t.Setenv("FGT_CHANGE", key)
		var logged bytes.Buffer
		all, err := changeTools(t.Context(), cfg, c, log, slog.New(slog.NewJSONHandler(&logged, nil)), conn.all())
		if err != nil || !reflect.DeepEqual(all, conn.all()) {
			t.Errorf("%q: not the same connectors as without changes: %v", key, err)
		}
		var line struct{ Level, Msg, Error string }
		if err := json.Unmarshal(logged.Bytes(), &line); err != nil || line.Level != "ERROR" || line.Msg != "changes are off, and the relay only reads" || line.Error != why {
			t.Errorf("%q: %v %s", key, err, logged.String())
		}
		code, out := approve(cfg, "5\n", p.ID)
		if code != 1 || !strings.Contains(out, why) {
			t.Errorf("%q: %d %s", key, code, out)
		}
		if strings.Contains(logged.String()+out, "read-key") {
			t.Errorf("the key is shown: %s %s", logged.String(), out)
		}
		ask := serverAsks(t, cfg)
		if failed, text := ask("ann", "list_firewall_rules", `{"device":"edge"}`, nil); failed || !strings.Contains(text, "Office to web") {
			t.Errorf("%q: reading doesn't go on: %s", key, text)
		}
		for _, tool := range []string{"prepare_change", "change_options", "change_status", "change_sign"} {
			if failed, text := ask("ann", tool, wishFor5, nil); !failed || !strings.Contains(text, "no such tool") {
				t.Errorf("%q: %s is there: %s", key, tool, text)
			}
		}
	}
	if len(fgt.Changes()) != 0 || fgt.Rule(5)["comments"] != "old text" {
		t.Error("something was changed")
	}

	// Each FortiGate is named, and one mistake doesn't hide that the other has the same name twice.
	path := filepath.Join(filepath.Dir(cfg), "changes.json")
	for text, want := range map[string]string{
		`{"fortigate":[{"name":"edge","credential":"env:FGT_CHANGE"},{"name":"other","credential":"env:FGT_CHANGE"}]}`: why + " " + strings.Replace(why, "edge", "other", 1),
		`{"fortigate":[{"name":"edge","credential":"env:FGT_CHANGE"},{"name":"other","credential":"env:FGT_READ"}]}`:   "other needs a second key for changes",
	} {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if code, out := approve(cfg, ""); code != 1 || !strings.Contains(out, want) {
			t.Errorf("%s: %d %s", text, code, out)
		}
	}
}

func TestChangesConfig(t *testing.T) {
	typedByPerson(t)
	cfg, _, _ := changeable(t)
	file := filepath.Join(filepath.Dir(cfg), "changes.json")
	for text, want := range map[string]string{
		`{"fortigate":[{"name":"edge","credential":"env:FGT_READ"}]}`:                                                                               "needs a second key",
		`{"fortigate":[{"name":"core","credential":"env:FGT_CHANGE"}]}`:                                                                             "no FortiGate in the config",
		`{"fortigate":[{"name":"edge","credential":"env:FGT_CHANGE","all":true}]}`:                                                                  "can't be read",
		`{"fortigate":[{"name":"edge","credential":"env:NOT_THERE"}]}`:                                                                              "there is no secret under this name",
		`{"app":"https://besfort.example.com","passkeys":[` + aPasskey + `]}`:                                                                       "",
		`{"app":"http://besfort.example.com","passkeys":[` + aPasskey + `]}`:                                                                        "has to look like https",
		`{"passkeys":[` + aPasskey + `]}`:                                                                                                           "has to look like https",
		`{"app":"https://besfort.example.com","passkeys":[` + strings.Replace(aPasskey, `"u1"`, `""`, 1) + `]}`:                                     "passkey 1: it names no person",
		`{"app":"https://besfort.example.com","passkeys":[` + aPasskey + `,{"person":"u1","id":"x","public_key":"x"}]}`:                             "passkey 2: this is no ID",
		`{"app":"https://besfort.example.com","app_passkeys_until":"2027-01-31","passkeys":[` + withPage("https://Approve.example.com:8443") + `]}`: "",
		`{"app":"https://besfort.example.com","passkeys":[` + withPage("http://approve.example.com") + `]}`:                                         "passkey 1: the address of the page has to look like https",
		`{"app":"https://besfort.example.com","passkeys":[` + withPage("https://approve.example.com/x") + `]}`:                                      "passkey 1: the address of the page has to look like https",
		`{"passkeys":[` + withPage("https://approve.example.com") + `]}`:                                                                            "the address of the app has to look like https",
		`{"app_passkeys_until":"2027-02-30"}`:                                                                                                       "app_passkeys_until has to be a day such as",
		`{"app_passkeys_until":""}`:                                                                                                                 "app_passkeys_until has to be a day such as",
		`{"app_passkeys_until":20270131}`:                                                                                                           "app_passkeys_until needs a text in quotation marks",
		`{"passkeys":[{"page":1}]}`:                                                                                                                 "passkeys number 1: page needs a text in quotation marks",
		`{}`:                                                                                                                                        "",
	} {
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if code, out := approve(cfg, ""); (code == 0) != (want == "") || !strings.Contains(out, want) {
			t.Errorf("%s: %d %s", text, code, out)
		}
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if code, out := approve(cfg, ""); code != 1 || !strings.Contains(out, "changes are off") {
		t.Errorf("%d %s", code, out)
	}
}

// The whole way: an AI client prepares, a person approves in a terminal, the client sees the end.
func TestPrepareAndApprove(t *testing.T) {
	typedByPerson(t)
	cfg, fgt, _ := changeable(t)
	asks := serverAsks(t, cfg)
	ask := func(tool, args string) (a changeAnswer, text string) {
		t.Helper()
		failed, text := asks("ann", tool, args, nil)
		if !failed {
			if err := json.Unmarshal([]byte(text), &a); err != nil {
				t.Fatalf("%v %s", err, text)
			}
		}
		return a, text
	}
	a, text := ask("prepare_change", wishFor5)
	if a.State != change.Prepared || len(a.Steps) != 1 || a.Steps[0].ID != "5" || a.Steps[0].Values[0].Before[0] != "old text" || a.Steps[0].Values[0].After[0] != "new text" || !strings.Contains(a.Next, "besfort approve "+a.Change) || len(fgt.Changes()) != 0 {
		t.Fatalf("%s", text)
	}
	mine := fmt.Sprintf(`{"device":"edge","change":%q}`, a.Change)
	if b, text := ask("change_status", mine); b.State != change.Prepared {
		t.Errorf("%s", text)
	}
	if code, out := approve(cfg, testApprovalCode+"\n", a.Change); code != 0 {
		t.Fatalf("%d %s", code, out)
	}
	if b, text := ask("change_status", mine); b.State != change.Done || fgt.Rule(5)["comments"] != "new text" {
		t.Errorf("%s", text)
	}
	for _, v := range []string{"[removed by relay: secret]", "[removed by relay: looks like a key]", "Uplink [Removed by relay: secret] old", "removed by relay: secret", "[removed: secret]", "(name not shown)", "(secret, not shown)", "Uplink (not shown)", "ENC XXXX", "********"} {
		if _, text := ask("prepare_change", strings.Replace(wishFor5, "new text", v, 1)); !strings.Contains(text, "stands in the place of something") {
			t.Errorf("%s: %s", v, text)
		}
	}
	if _, text := ask("prepare_change", strings.Replace(wishFor5, "new text", "password: Tr0ub4dor-and-3", 1)); !strings.Contains(text, "does not show") || strings.Contains(text, "Tr0ub") {
		t.Errorf("%s", text)
	}
	b, err := os.ReadFile(filepath.Join(filepath.Dir(cfg), "audit.jsonl"))
	if err != nil || strings.Contains(string(b), "Tr0ub") {
		t.Errorf("%v: the record holds the password", err)
	}
	if _, text := ask("approve", mine); !strings.Contains(text, "no such tool") {
		t.Errorf("an AI client can approve: %s", text)
	}
}

// An address and the rule that uses it are one change with one approval, and one way back.
func TestARuleWithItsAddress(t *testing.T) {
	typedByPerson(t)
	cfg, fgt, _ := changeable(t)
	fgt.Edit(5, map[string]any{"dstaddr": []any{map[string]any{"name": "all"}}})
	ask := serverAsks(t, cfg)
	if failed, text := ask("ann", "change_options", `{"device":"edge"}`, nil); failed || !strings.Contains(text, `"address_group"`) || !strings.Contains(text, `"service_group"`) {
		t.Error(text)
	}
	numbers := fgt.Numbers()
	prepared := func(wish string) (a changeAnswer) {
		t.Helper()
		failed, text := ask("ann", "prepare_change", wish, nil)
		if err := json.Unmarshal([]byte(text), &a); failed || err != nil || a.State != change.Prepared || len(a.Steps) != 2 {
			t.Fatalf("%v %s", err, text)
		}
		return a
	}
	a := prepared(`{"device":"edge","steps":[{"action":"add","object":"address","name":"Printer 3","fields":{"network":["192.0.2.61"]}},
		{"action":"edit","object":"rule","id":"5","fields":{"destination":["Printer 3"]}}]}`)
	if code, out := approve(cfg, testApprovalCode+"\n", a.Change); code != 0 || fgt.Object(fortios.Addresses, "Printer 3")["subnet"] != "192.0.2.61 255.255.255.255" || !strings.Contains(fmt.Sprint(fgt.Rule(5)["dstaddr"]), "Printer 3") {
		t.Fatalf("%d %s\n%v", code, out, fgt.Rule(5)["dstaddr"])
	}
	back := prepared(fmt.Sprintf(`{"device":"edge","take_back":%q}`, a.Change))
	if code, out := approve(cfg, testApprovalCode+"\n", back.Change); code != 0 || fgt.Object(fortios.Addresses, "Printer 3") != nil || strings.Contains(fmt.Sprint(fgt.Rule(5)["dstaddr"]), "Printer 3") || !slices.Equal(fgt.Numbers(), numbers) {
		t.Errorf("%d %s", code, out)
	}
}

// Between the preview and the approval, somebody puts more into an address that the rule uses. Then nothing is sent.
func TestAnotherAddressBehindTheName(t *testing.T) {
	typedByPerson(t)
	cfg, fgt, _ := changeable(t)
	list := func(names ...string) (all []any) {
		for _, n := range names {
			all = append(all, map[string]any{"name": n})
		}
		return all
	}
	fgt.Edit(5, map[string]any{"srcintf": list("port1"), "dstintf": list("port2"), "srcaddr": list("Staff"), "dstaddr": list("all"), "service": list("HTTPS"), "schedule": "always"})
	set := func(subnet string) {
		t.Helper()
		for path, all := range map[string][]map[string]any{
			fortigate.PathAddresses:     {{"name": "all", "type": "ipmask", "subnet": "0.0.0.0 0.0.0.0"}, {"name": "Office", "type": "ipmask", "subnet": subnet}},
			fortigate.PathAddrGroups:    {{"name": "Staff", "member": list("Office")}},
			fortigate.PathServices:      {{"name": "HTTPS", "protocol": "TCP/UDP/SCTP", "tcp-portrange": "443"}, {"name": "SSH", "protocol": "TCP/UDP/SCTP", "tcp-portrange": "22"}},
			fortigate.PathServiceGroups: {},
		} {
			if err := fgt.SetResults(path, all); err != nil {
				t.Fatal(err)
			}
		}
	}
	set("192.0.2.0 255.255.255.0")
	ask := serverAsks(t, cfg)
	for _, c := range []struct{ port, subnet, state string }{{"SSH", "0.0.0.0 0.0.0.0", "not done"}, {"SSH", "0.0.0.0 0.0.0.0", "done"}} {
		failed, text := ask("ann", "prepare_change", `{"device":"edge","steps":[{"action":"edit","object":"rule","id":"5","fields":{"service":["`+c.port+`"]}}]}`, nil)
		var a changeAnswer
		if err := json.Unmarshal([]byte(text), &a); failed || err != nil {
			t.Fatalf("%v %s", err, text)
		}
		set(c.subnet)
		sent := len(fgt.Changes())
		code, out := approve(cfg, testApprovalCode+"\n", a.Change)
		_, text = ask("ann", "change_status", fmt.Sprintf(`{"change":%q}`, a.Change), nil)
		if !strings.Contains(text, `"state":"`+c.state+`"`) || (code == 0) != (c.state == "done") || (len(fgt.Changes()) == sent) != (c.state == "not done") {
			t.Errorf("%d %s\n%s", code, out, text)
		}
		if c.state == "not done" && !strings.Contains(text, `The address \"Staff\" changed since the preview.`) {
			t.Error(text)
		}
	}
}

// An AI client that starts the relay itself has the rights of the relay. It gets no tool for changes, whatever the files say.
func TestNoChangesOverMCP(t *testing.T) {
	cfg, _, _ := changeable(t)
	cs := overStdio(t, cfg)
	if says := cs.InitializeResult().Instructions; !strings.Contains(says, "let them make it themselves") {
		t.Errorf("the AI client is told: %s", says)
	}
	tools, err := cs.ListTools(t.Context(), nil)
	if err != nil || len(tools.Tools) < 10 {
		t.Fatal(err)
	}
	for _, tool := range tools.Tools {
		if strings.Contains(tool.Name, "change_status") || strings.Contains(tool.Name, "prepare") {
			t.Errorf("%s is there", tool.Name)
		}
	}
}

// Without a name, nobody could say later who asked.
func TestNobodyAsks(t *testing.T) {
	if who, err := asker(t.Context()); err == nil {
		t.Error(who)
	}
}

// Through a Besfort server, each person sees only their own changes, and a client only its devices.
func TestChangesOfOthers(t *testing.T) {
	cfg, fgt, _ := changeable(t)
	ask := serverAsks(t, cfg)
	if failed, text := ask("ann", "prepare_change", wishFor5, []string{"core"}); !failed {
		t.Errorf("a client that may not read this device: %s", text)
	}
	if files, _ := filepath.Glob(filepath.Join(filepath.Dir(cfg), "changes", "*.json")); len(files) != 0 {
		t.Errorf("%d files after it", len(files))
	}
	failed, text := ask("ann", "prepare_change", wishFor5, []string{"edge"})
	var a changeAnswer
	if err := json.Unmarshal([]byte(text), &a); failed || err != nil {
		t.Fatalf("%v %s", err, text)
	}
	status := fmt.Sprintf(`{"device":"edge","change":%q}`, a.Change)
	if failed, text := ask("ann", "change_status", status, []string{"edge"}); failed || !strings.Contains(text, "prepared") {
		t.Errorf("%s", text)
	}
	if failed, text := ask("bob", "change_status", status, nil); !failed || !strings.Contains(text, "no change with this number") {
		t.Errorf("%s", text)
	}
	if failed, text := ask("ann", "change_status", strings.Replace(status, "edge", "other", 1), nil); !failed || !strings.Contains(text, "no change with this number") {
		t.Errorf("%s", text)
	}
	if failed, text := ask("ann", "prepare_change", strings.Replace(wishFor5, "edge", "other", 1), nil); !failed || !strings.Contains(text, "no change is allowed") {
		t.Errorf("%s", text)
	}
	if failed, text := ask("ann", "change_status", status, []string{"core"}); !failed {
		t.Errorf("%s", text)
	}
	if len(fgt.Changes()) != 0 {
		t.Error("something was changed")
	}
	b, err := os.ReadFile(filepath.Join(filepath.Dir(cfg), "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.Lines(string(b)) {
		if strings.Contains(line, `"outcome":"ok"`) && !strings.Contains(line, `"device":"edge","decision"`) {
			t.Errorf("the record doesn't name the device: %s", line)
		}
	}
}

// serverAsks starts the tools of the relay, and calls them as a Besfort server does for a person.
func serverAsks(t *testing.T, cfg string) func(who, tool, args string, only []string) (failed bool, text string) {
	t.Helper()
	tools := serverTools(t, cfg)
	return func(who, tool, args string, only []string) (bool, string) {
		res := tools.RunLink(context.Background(), link.Call{Tool: tool, Args: json.RawMessage(args), Person: link.Party{ID: who, Name: who}, Connection: link.Party{ID: "besfort-page", Name: "Besfort in the browser"}, Only: only})
		return res.Failed, strings.Join(res.Texts, " ")
	}
}

func serverTools(t *testing.T, cfg string) *mcpserver.Tools {
	t.Helper()
	c, conn, err := loadDevices(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	log, err := audit.Open(c.AuditFile)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	all, err := changeTools(t.Context(), cfg, c, log, slog.New(slog.DiscardHandler), conn.all())
	if err != nil {
		t.Fatal(err)
	}
	tools, err := mcpserver.NewTools(mcpserver.Options{Version: "test", Audit: log}, all...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tools.Flush)
	return tools
}

const wishFor5 = `{"device":"edge","steps":[{"action":"edit","object":"rule","id":"5","fields":{"comment":["new text"]}}]}`

// Nobody knows how the change ended. The command says so, and later the status looks at the rule, and so do the page and the next start.
func TestNotKnownYet(t *testing.T) {
	typedByPerson(t)
	clock := time.Now()
	changeClock = func() time.Time { return clock }
	t.Cleanup(func() { changeClock = time.Now })
	for _, by := range []string{"status", "page", "start"} {
		cfg, fgt, prepare := changeable(t)
		ask := serverAsks(t, cfg)
		p := prepare("new text")
		fgt.Before = func(r *http.Request) bool { return r.Method != http.MethodPut }
		if code, out := approve(cfg, testApprovalCode+"\n", p.ID); code != 1 || !strings.Contains(out, "not known yet") || !strings.Contains(out, "Look at the device before you try again") {
			t.Errorf("%s: %d %s", by, code, out)
		}
		status := fmt.Sprintf(`{"device":"edge","change":%q}`, p.ID)
		if failed, text := ask("u1", "change_status", status, nil); failed || !strings.Contains(text, `"state":"started"`) || !strings.Contains(text, "Tell the user to look at the device before anybody tries it again") {
			t.Errorf("%s: %s", by, text)
		}
		clock = clock.Add(3 * time.Minute)
		if by == "start" {
			serverAsks(t, cfg)
			if b, err := os.ReadFile(filepath.Join(filepath.Dir(cfg), "changes", p.ID+".json")); err != nil || !strings.Contains(string(b), `"where":"not done"`) {
				t.Errorf("%v %s", err, b)
			}
			continue
		}
		later, with := "change_status", status
		if by == "page" {
			later, with = "change_preview", fmt.Sprintf(`{"id":%q}`, p.ID)
		}
		if failed, text := ask("u1", later, with, nil); failed || !strings.Contains(text, `"state":"not done"`) {
			t.Errorf("%s: %s", by, text)
		}
	}
}

// The page of the server waits only some seconds. It shows the change also when the device says nothing now.
func TestThePageDoesNotWaitLong(t *testing.T) {
	typedByPerson(t)
	clock := time.Now()
	changeClock = func() time.Time { return clock }
	t.Cleanup(func() { changeClock = time.Now })
	cfg, fgt, prepare := changeable(t)
	ask := serverAsks(t, cfg)
	id := prepare("new text").ID
	fgt.Before = func(r *http.Request) bool { return r.Method != http.MethodPut }
	if code, out := approve(cfg, testApprovalCode+"\n", id); code != 1 || !strings.Contains(out, "not known yet") {
		t.Errorf("%d %s", code, out)
	}
	clock = clock.Add(3 * time.Minute)
	fgt.Before = func(r *http.Request) bool { <-r.Context().Done(); return false }
	began := time.Now()
	failed, text := ask("u1", "change_preview", fmt.Sprintf(`{"id":%q}`, id), nil)
	if took := time.Since(began); failed || !strings.Contains(text, `"state":"started"`) || took > 10*time.Second {
		t.Errorf("after %s: %s", took, text)
	}
}

func TestRefusedByTheDevice(t *testing.T) {
	typedByPerson(t)
	cfg, fgt, prepare := changeable(t)
	ask := serverAsks(t, cfg)
	p := prepare("new text")
	fgt.Refuse = http.StatusForbidden
	const advice = "read and write access"
	if code, out := approve(cfg, testApprovalCode+"\n", p.ID); code != 1 || !strings.Contains(out, "not done. The device refused it") || !strings.Contains(out, advice) {
		t.Errorf("%d %s", code, out)
	}
	// Whoever looks later reads the advice too.
	for _, args := range [][]string{{p.ID}, {"--show", p.ID}} {
		if code, out := approve(cfg, "", args...); code != 0 || !strings.Contains(out, advice) {
			t.Errorf("%v: %d %s", args, code, out)
		}
	}
	// "u1" asked for this change.
	for _, args := range []string{"{}", fmt.Sprintf(`{"change":%q}`, p.ID)} {
		if failed, text := ask("u1", "change_status", args, nil); failed || !strings.Contains(text, advice) {
			t.Errorf("%s: %s", args, text)
		}
	}
}

// The device refuses the second step and then the taking back of the first. Whoever approved reads at once what to do.
func TestRefusedHalfway(t *testing.T) {
	typedByPerson(t)
	for end, lineBreaks := range map[string]bool{"looks different": false, "not known yet": true} {
		refusedHalfway(t, end, lineBreaks)
	}
}

// refusedHalfway wants this end. lineBreaks means that nobody can look at the device after the taking back.
func refusedHalfway(t *testing.T, end string, lineBreaks bool) {
	t.Helper()
	cfg, fgt, _ := changeable(t)
	failed, text := serverAsks(t, cfg)("ann", "prepare_change", `{"device":"edge","steps":[
		{"action":"add","object":"address","name":"Office 2","fields":{"network":["192.0.2.0/28"]}},
		{"action":"add","object":"address_group","name":"Staff 2","fields":{"members":["Office 2"]}}]}`, nil)
	var a changeAnswer
	if err := json.Unmarshal([]byte(text), &a); failed || err != nil || a.State != change.Prepared {
		t.Fatalf("%v %s", err, text)
	}
	writes := 0
	fgt.Before = func(r *http.Request) bool {
		if r.Method != http.MethodGet {
			if writes++; writes > 1 {
				fgt.Refuse = http.StatusForbidden
			}
		}
		return !lineBreaks || writes < 3 || r.Method != http.MethodGet
	}
	code, out := approve(cfg, testApprovalCode+"\n", a.Change)
	if code != 1 || !strings.Contains(out, end) || !strings.Contains(out, "read and write access") {
		t.Errorf("%s: %d %s", end, code, out)
	}
}

// The comments of this device stay in the relay, so nobody can change them here.
func TestHiddenComments(t *testing.T) {
	cfg, _, _ := changeable(t)
	b, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg, bytes.Replace(b, []byte(`"vdom":`), []byte(`"hide_users_and_public_addresses":true,"vdom":`), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	if failed, text := serverAsks(t, cfg)("ann", "prepare_change", wishFor5, nil); !failed || !strings.Contains(text, "keeps the comments") || strings.Contains(text, "old text") {
		t.Errorf("%s", text)
	}
}

// The text of a change calls the relay as the page of the server does.
func TestNameOfTheRelayInAChange(t *testing.T) {
	cfg, _, prepare := changeable(t)
	if err := os.WriteFile(connectionPath(cfg), []byte(`{"name":"office"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if text := prepare("new text").Text(); !strings.HasPrefix(text, "Relay:    \"office\"\n") {
		t.Error(text)
	}
}

// Somebody approves more for an address that a rule uses through a group. When that rule is another one by then, nothing is sent.
func TestAnotherRuleAroundTheAddress(t *testing.T) {
	typedByPerson(t)
	cfg, fgt, _ := changeable(t)
	list := func(name string) []any { return []any{map[string]any{"name": name}} }
	ask := serverAsks(t, cfg)
	run := func(wish string, between func()) (string, string) {
		t.Helper()
		failed, text := ask("ann", "prepare_change", wish, nil)
		var a changeAnswer
		if err := json.Unmarshal([]byte(text), &a); failed || err != nil || a.State != change.Prepared {
			t.Fatalf("%v %s", err, text)
		}
		between()
		_, out := approve(cfg, testApprovalCode+"\n", a.Change)
		_, state := ask("ann", "change_status", fmt.Sprintf(`{"change":%q}`, a.Change), nil)
		return state, out
	}
	nothing := func() {}
	for _, step := range []string{
		`{"action":"add","object":"address","name":"Office 2","fields":{"network":["192.0.2.0/28"]}}`,
		`{"action":"add","object":"address_group","name":"Staff 2","fields":{"members":["Office 2"]}}`,
	} {
		if state, out := run(`{"device":"edge","steps":[`+step+`]}`, nothing); !strings.Contains(state, `"state":"done"`) {
			t.Fatal(state, out)
		}
	}
	fgt.Edit(5, map[string]any{"srcaddr": list("Staff 2"), "action": "deny"})
	more := `{"device":"edge","steps":[{"action":"edit","object":"address","id":"Office 2","fields":{"network":["192.0.2.0/24"]}}]}`
	state, out := run(more, func() { fgt.Edit(5, map[string]any{"action": "accept"}) })
	if !strings.Contains(state, `"state":"not done"`) || !strings.Contains(state, "changed since the preview") || fgt.Object(fortios.Addresses, "Office 2")["subnet"] != "192.0.2.0 255.255.255.240" {
		t.Errorf("%s\n%s", state, out)
	}
	if state, out := run(more, nothing); !strings.Contains(state, `"state":"done"`) {
		t.Errorf("%s\n%s", state, out)
	}
}

// A rule gets a group as its source, or comes with it. When an address in that group is another one by then, nothing is sent.
func TestAnotherAddressInTheNewSource(t *testing.T) {
	typedByPerson(t)
	cfg, fgt, _ := changeable(t)
	office := func(subnet string) { // what the reading key sees
		if err := errors.Join(
			fgt.SetResults(fortios.Addresses, []map[string]any{{"name": "all", "type": "ipmask", "subnet": "0.0.0.0 0.0.0.0"}, {"name": "Office 2", "type": "ipmask", "subnet": subnet}}),
			fgt.SetResults(fortios.AddressGroups, []map[string]any{{"name": "Staff 2", "type": "default", "exclude": "disable", "member": []any{map[string]any{"name": "Office 2"}}}}),
		); err != nil {
			t.Fatal(err)
		}
	}
	office("192.0.2.0 255.255.255.240")
	fgt.Edit(5, map[string]any{"srcaddr": []any{map[string]any{"name": "all"}}})
	ask := serverAsks(t, cfg)
	for _, step := range []string{
		`{"action":"edit","object":"rule","id":"5","fields":{"source":["Staff 2"]}}`,
		`{"action":"add","object":"rule","name":"Way in","fields":{"action":["accept"],"from_interface":["any"],"to_interface":["any"],"source":["Staff 2"],"destination":["all"],"service":["ALL"]}}`,
	} {
		for _, other := range []bool{true, false} {
			failed, text := ask("ann", "prepare_change", `{"device":"edge","steps":[`+step+`]}`, nil)
			var a changeAnswer
			if err := json.Unmarshal([]byte(text), &a); failed || err != nil || a.State != change.Prepared {
				t.Fatalf("%v %s", err, text)
			}
			want := `"state":"done"`
			if other {
				office("0.0.0.0 128.0.0.0")
				want = `address \"Staff 2\" changed since the preview`
			}
			_, out := approve(cfg, testApprovalCode+"\n", a.Change)
			if _, state := ask("ann", "change_status", fmt.Sprintf(`{"change":%q}`, a.Change), nil); !strings.Contains(state, want) {
				t.Errorf("%s, changed meanwhile: %v\n%s\n%s", step, other, state, out)
			}
			office("192.0.2.0 255.255.255.240")
		}
	}
}

// Something behind the last bracket could be a setting that says when a change is not allowed. So nothing is changed, and reading goes on.
func TestSomethingBehindTheSettings(t *testing.T) {
	typedByPerson(t)
	cfg, fgt, prepare := changeable(t)
	p := prepare("new text")
	b := newBrowser(t)
	if failed, out := serverAsks(t, cfg)("ann", "approver_offer", offerOf(app, b), nil); failed {
		t.Fatal(out)
	}
	path := filepath.Join(filepath.Dir(cfg), "changes.json")
	const text = `{"fortigate":[{"name":"edge","credential":"env:FGT_CHANGE"}]},"only_at_the_relay":true}`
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
	if code, out := approve(cfg, "5\n", p.ID); code == 0 || !strings.Contains(out, "changes.json can't be read") || len(fgt.Changes()) != 0 {
		t.Errorf("%d %s", code, out)
	}
	if code, out := addApprover(cfg, approverCode(app, "ann", b.ID(), b.Public())[:4]+"\n", "add"); code == 0 || !strings.Contains(out, "can't be read, so nothing was added") {
		t.Errorf("%d %s", code, out)
	}
	if after, err := os.ReadFile(path); err != nil || string(after) != text {
		t.Errorf("the file is another one: %v %s", err, after)
	}
}

// The log and both commands say what is wrong in changes.json and where, and show nothing that stands in it.
func TestMistakesInTheSettings(t *testing.T) {
	typedByPerson(t)
	cfg, _, _ := changeable(t)
	path := filepath.Join(filepath.Dir(cfg), "changes.json")
	c, conn, err := loadDevices(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	log, err := audit.Open(c.AuditFile)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	const marker, number = "Hn3kd93mzp05tbx4", "7305518264"
	check := func(text, want string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		var logged bytes.Buffer
		all, err := changeTools(t.Context(), cfg, c, log, slog.New(slog.NewJSONHandler(&logged, nil)), conn.all())
		if err != nil || !reflect.DeepEqual(all, conn.all()) {
			t.Errorf("%s: not the same connectors as without changes: %v", text, err)
		}
		var line struct{ Level, Msg, Error string }
		if err := json.Unmarshal(logged.Bytes(), &line); err != nil || line.Level != "ERROR" || line.Msg != "changes are off, and the relay only reads" || !strings.HasPrefix(line.Error, "changes.json can't be read: "+want+". It looks like this: ") {
			t.Errorf("%s: %v %s", text, err, logged.String())
		}
		_, approved := approve(cfg, "", "X")
		_, added := addApprover(cfg, "", "add")
		for _, out := range []string{logged.String(), approved, added} {
			if strings.Contains(out, marker) || strings.Contains(out, number) || strings.Contains(out, "'H'") {
				t.Errorf("%s: it shows what stands in the file: %s", text, out)
			}
		}
		if !strings.Contains(approved, want) || !strings.Contains(added, "nothing was added: "+want) {
			t.Errorf("%s:\n%s\n%s", text, approved, added)
		}
	}
	for text, want := range map[string]string{
		"":                               "line 1, column 1: the end of the file is missing",
		"{\n \"fortigate\": [":           "line 2, column 16: the end of the file is missing",
		"{\n \"app\": " + marker + "\n}": "line 2, column 9: this is no JSON",
		"{\n \"app\": \"" + marker + "\"\n " + marker + "}": "line 3, column 2: this is no JSON",
		"{\n \"app\": \"ü\" " + marker + "}":                "line 2, column 13: this is no JSON",
		"{\n \"app\": \"\\" + marker + "\"}":                "line 2, column 10: this is no JSON",
		"{\n}\n " + marker:                                  "line 3, column 2: something stands behind the last bracket",
		"{},\"" + marker + "\":" + number + "}":             "line 1, column 3: something stands behind the last bracket",
		"{\n \"" + marker + "\": 1\n}":                      "line 2: a part that this relay doesn't know",
		"{\"passkeys\": [\n {\"person\": \"" + marker + "\",\n  \"" + marker + "\": " + number + "}]}": "line 3: a part that this relay doesn't know",
		"{\"passkeys\": [{\"id\": \"a\"},\n {\"public_key\": " + number + "}]}":                        "line 2: passkeys number 2: public_key needs a text in quotation marks",
		"{\"fortigate\": [{\"name\": \"" + marker + "\", \"CREDENTIAL\": " + number + "}]}":            "line 1: fortigate number 1: credential needs a text in quotation marks",
		"{\n \"only_at_the_relay\": \"" + marker + "\"}":                                               "line 2: only_at_the_relay needs true or false, without quotation marks",
		"{\n \"passkeys\": \"" + marker + "\"}":                                                        "line 2: passkeys needs a list in [ ]",
		"{\n \"passkeys\": [\"" + marker + "\"]}":                                                      "line 2: passkeys number 1 needs settings in { }",
		"\"" + marker + "\"":                 "line 1: the file has to begin with {",
		number:                               "line 1: the file has to begin with {",
		`{"only_at_the_relay": null}`:        "only_at_the_relay has no value",
		`{"ONLY_AT_THE_RELAY": null}`:        "only_at_the_relay has no value",
		`{"app_passkeys_until": null}`:       "app_passkeys_until has no value",
		`{"passkeys": [{"page": null}]}`:     "passkeys number 1: page has no value",
		`{"passkeys": [{}, {"PAGE": null}]}`: "passkeys number 2: page has no value",
	} {
		check(text, want)
	}

	// With the settings of an added check in it, the lines are still those of the file.
	was := change.Extra
	t.Cleanup(func() { change.Extra = was })
	change.Extra = &change.Addition{Setting: "own_part", New: func(json.RawMessage) (*change.Added, error) { return nil, nil }}
	own := "{\n \"own_part\": {\"a\": \"" + marker + "\"},\n "
	check(own+"\"app\": "+number+"}", "line 3: app needs a text in quotation marks")
	check(own+"\"app\": "+marker+"}", "line 3, column 9: this is no JSON")
	check(own+"\""+marker+"\": 1}", "a part that this relay doesn't know")
	check("{\n \""+marker+"\": 1,\n \"own_part\": 1}", "line 2: a part that this relay doesn't know")
	check("{\"own_part\": null}", "own_part has no value")
	check("{\"own_part\": 1}\n}", "line 2, column 1: something stands behind the last bracket")
}

// Each terminal approval asks for a fresh code, not the rule number or change ID.
func TestApproveFreshCode(t *testing.T) {
	was := atTerminal
	atTerminal = func(io.Reader) bool { return true }
	t.Cleanup(func() { atTerminal = was })
	cfg, fgt, prepare := changeable(t)
	p := prepare("new text")
	codeOf := func(out string) string {
		t.Helper()
		_, rest, ok := strings.Cut(out, "To do this, type ")
		if !ok {
			t.Fatalf("no prompt in %q", out)
		}
		code, _, ok := strings.Cut(rest, ". Anything else")
		if !ok || len(code) != 8 {
			t.Fatalf("unexpected code %q in %q", code, out)
		}
		return code
	}
	_, out1 := approve(cfg, "5\n", p.ID)
	_, out2 := approve(cfg, p.ID[:8]+"\n", p.ID)
	c1, c2 := codeOf(out1), codeOf(out2)
	if c1 == c2 || len(fgt.Changes()) != 0 {
		t.Fatalf("codes %q and %q, %d changes", c1, c2, len(fgt.Changes()))
	}
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	done := make(chan int, 1)
	go func() {
		defer outW.Close()
		done <- run([]string{"--config", cfg, "approve", p.ID}, inR, outW, outW)
	}()
	var buf bytes.Buffer
	tmp := make([]byte, 256)
	var typed bool
	for {
		n, err := outR.Read(tmp)
		if n > 0 {
			buf.Write(tmp[:n])
			if !typed && strings.Contains(buf.String(), ". Anything else does nothing: ") {
				typed = true
				_, _ = io.WriteString(inW, codeOf(buf.String())+"\n")
				_ = inW.Close()
			}
		}
		if err != nil {
			break
		}
	}
	if code := <-done; code != 0 || !strings.Contains(buf.String(), "Done.") || fgt.Rule(5)["comments"] != "new text" {
		t.Fatalf("%d %s", code, buf.String())
	}
}

// A broken server.json turns changes off while reading goes on.
func TestCorruptServerJSONDisablesChanges(t *testing.T) {
	typedByPerson(t)
	cfg, fgt, prepare := changeable(t)
	p := prepare("new text")
	if err := os.WriteFile(connectionPath(cfg), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	ask := serverAsks(t, cfg)
	if failed, out := ask("ann", "prepare_change", wishFor5, nil); !failed {
		t.Errorf("changes still on: %s", out)
	}
	if failed, out := ask("ann", "list_devices", `{}`, nil); failed || !strings.Contains(out, "edge") {
		t.Errorf("reading stopped: %s", out)
	}
	if code, out := approve(cfg, testApprovalCode+"\n", p.ID); code == 0 || !strings.Contains(out, "server.json can't be read") || len(fgt.Changes()) != 0 {
		t.Errorf("%d %s", code, out)
	}
}

// A key that is too short or too simple turns changes off and names the device, not another store.
func TestShortKeyDisablesChanges(t *testing.T) {
	typedByPerson(t)
	for name, bad := range map[string]string{
		"short":    strings.Join([]string{"ab", "c1", "234"}, ""),
		"repeated": strings.Repeat("z", 10),
	} {
		t.Run(name, func(t *testing.T) {
			cfg, _, _ := changeable(t)
			t.Setenv("FGT_CHANGE", bad)
			if code, out := approve(cfg, ""); code == 0 || !strings.Contains(out, "changes.json: edge has a key that is too short or too simple") || strings.Contains(out, bad) {
				t.Errorf("%d %s", code, out)
			}
		})
	}
}

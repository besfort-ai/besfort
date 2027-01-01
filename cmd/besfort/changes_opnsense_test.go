//go:build !windows

// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/internal/change"
	"github.com/besfort-ai/besfort/internal/devicetls"
	mock "github.com/besfort-ai/besfort/mock/opnsense"
)

// The whole way on an OPNsense: the review finds something, an AI client asks for the fix, a person approves it in a
// terminal, the finding is gone, the person sees what was sent, and takes it back.
func TestFixAFinding(t *testing.T) {
	typedByPerson(t)
	asService(t)
	const id = "7a000000-0000-4000-8000-000000000901"
	fw := &mock.Changeable{Server: mock.New("read-secret", 0), Key: "change-key", Secret: "change-secret"}
	fw.Exact = true
	row := mock.Rule(901, "400000", map[string]any{"uuid": id, "interface": "wan", "%interface": "WAN", "protocol": "TCP", "destination_net": "192.0.2.10", "destination_port": "3389", "description": "Remote desktop from outside"})
	fw.Answers["firewall/filter/search_rule"] = append(fw.Answers["firewall/filter/search_rule"].([]any), row)
	fw.Apply()
	ts := httptest.NewTLSServer(fw)
	t.Cleanup(ts.Close)
	sum := sha256.Sum256(ts.Certificate().Raw)
	t.Setenv("OPN_READ", "read-secret")
	t.Setenv("OPN_CHANGE", "change-secret")
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.json")
	write := func(name, text string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("config.json", fmt.Sprintf(`{"opnsense":[{"name":"fw","url":%q,"user":%q,"credential":"env:OPN_READ","pin_sha256":%q}]}`, ts.URL, mock.Key, devicetls.FormatPin(sum[:])))
	for text, want := range map[string]string{
		`{"opnsense":[{"name":"other","user":"change-key","credential":"env:OPN_CHANGE"}]}`:    "no OPNsense in the config",
		`{"opnsense":[{"name":"fw","user":"change-key","credential":"env:OPN_READ"}]}`:         "needs a second key",
		`{"opnsense":[{"name":"fw","user":"` + mock.Key + `","credential":"env:OPN_CHANGE"}]}`: "needs a second key",
		`{"opnsense":[{"name":"fw","user":"change-key","credential":"env:NOT_THERE"}]}`:        "there is no secret under this name",
		`{"opnsense":[{"name":"fw","user":"change-key","credential":"env:OPN_CHANGE"}]}`:       "",
	} {
		write("changes.json", text)
		if code, out := approve(cfg, ""); (code == 0) != (want == "") || !strings.Contains(out, want) {
			t.Errorf("%s: %d %s", text, code, out)
		}
	}
	write("changes.json", `{"opnsense":[{"name":"fw","user":"change-key","credential":"env:OPN_CHANGE"}]}`)

	ask := serverAsks(t, cfg)
	if failed, text := ask("ann", "review_firewall", `{"device":"fw","check":"OPN-002"}`, nil); failed || !strings.Contains(text, "Remote desktop from outside") {
		t.Fatal(text)
	}
	failed, text := ask("ann", "prepare_change", fmt.Sprintf(`{"device":"fw","steps":[{"action":"edit","object":"rule","id":%q,"fields":{"status":["disable"]}}],"finding":"OPN-002"}`, id), nil)
	var a changeAnswer
	if err := json.Unmarshal([]byte(text), &a); failed || err != nil || a.State != change.Prepared || a.Finding != "OPN-002" || len(fw.Sent()) != 0 {
		t.Fatalf("%v %s", err, text)
	}
	if code, out := approve(cfg, id+"\n", a.Change); code != 0 || !strings.Contains(out, "type "+testApprovalCode) || !strings.Contains(out, "Nothing was done.") {
		t.Errorf("%d %s", code, out)
	}
	if code, out := approve(cfg, testApprovalCode+"\n", a.Change); code != 0 || !strings.Contains(out, "Is the finding OPN-002 gone? yes.") || fw.Rule(id)["enabled"] != "0" {
		t.Fatalf("%d %s", code, out)
	}
	if failed, text := ask("ann", "change_status", fmt.Sprintf(`{"device":"fw","change":%q}`, a.Change), nil); failed || !strings.Contains(text, `"finding_gone":"yes"`) {
		t.Error(text)
	}
	code, out := approve(cfg, "", "--show", a.Change)
	for _, part := range []string{"State: done.", `Approved by "local:`, filepath.Join("backups", a.Change+".json"), "SHA-256 of the backup: ", "Sent 1: POST /api/firewall/filter/toggle_rule/" + id + "/0", `\"result\":\"Disabled\"`, "Sent 2: POST /api/firewall/filter/apply"} {
		if code != 0 || !strings.Contains(out, part) {
			t.Errorf("%d, %s is missing in\n%s", code, part, out)
		}
	}
	if code, out := approve(cfg, testApprovalCode+"\n", "--back", a.Change); code != 0 || !strings.Contains(out, "Undoes:   "+a.Change) || fw.Rule(id)["enabled"] != "1" {
		t.Errorf("%d %s", code, out)
	}

	// A new rule from the chat, right before the first one, and the same way back.
	if failed, text := ask("ann", "change_options", `{"device":"fw"}`, nil); failed || !strings.Contains(text, `"actions":["add","edit","delete","move"]`) || !strings.Contains(text, `"field":"source"`) {
		t.Error(text)
	}
	names := func() (all []string) {
		for _, r := range fw.Answers["firewall/filter/search_rule"].([]any) {
			all = append(all, fmt.Sprint(r.(map[string]any)["description"]))
		}
		return all
	}
	before := names()
	failed, text = ask("ann", "prepare_change", fmt.Sprintf(`{"device":"fw","steps":[{"action":"add","object":"rule","name":"Web shop","right_before":%q,
		"fields":{"action":["pass"],"interface":["wan"],"protocol":["TCP"],"source":["192.0.2.0/24"],"destination":["198.51.100.7"],"port":["8443"]}}]}`, id), nil)
	a = changeAnswer{}
	if err := json.Unmarshal([]byte(text), &a); failed || err != nil || a.State != change.Prepared || len(a.Steps) != 1 {
		t.Fatalf("%v %s", err, text)
	}
	if code, out := approve(cfg, testApprovalCode+"\n", a.Change); code != 0 || !strings.Contains(out, "Web shop") {
		t.Fatalf("%d %s", code, out)
	}
	if i := slices.Index(names(), "Web shop"); i < 0 || names()[i+1] != "Remote desktop from outside" {
		t.Errorf("the order is %q", names())
	}
	undo := fmt.Sprintf(`{"device":"fw","take_back":%q}`, a.Change)
	if failed, text := ask("bob", "prepare_change", undo, nil); !failed || !strings.Contains(text, "no change with this number") {
		t.Error(text)
	}
	if failed, text := ask("ann", "prepare_change", strings.Replace(undo, "}", `,"finding":"OPN-002"}`, 1), nil); !failed {
		t.Error(text)
	}
	failed, text = ask("ann", "prepare_change", undo, nil)
	a = changeAnswer{}
	if err := json.Unmarshal([]byte(text), &a); failed || err != nil || a.State != change.Prepared {
		t.Fatalf("%v %s", err, text)
	}
	if code, out := approve(cfg, testApprovalCode+"\n", a.Change); code != 0 || !slices.Equal(names(), before) {
		t.Errorf("%d %s\n%q", code, out, names())
	}
	if failed, text := ask("ann", "change_status", strings.Replace(undo, "take_back", "change", 1), nil); failed || !strings.Contains(text, `"state":"taken back"`) || !strings.Contains(text, `"undone_by":"`+a.Change) {
		t.Error(text)
	}
}

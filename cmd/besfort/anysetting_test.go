//go:build !windows

// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Other settings can only be changed where any_setting says so, in the file now and when the relay started.
func TestAnySetting(t *testing.T) {
	typedByPerson(t)
	cfg, fgt, _ := changeable(t)
	write := func(more string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(filepath.Dir(cfg), "changes.json"), []byte(`{"fortigate":[{"name":"edge","credential":"env:FGT_CHANGE"`+more+`}]}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	const on = `,"any_setting":true`
	const wish = `{"device":"edge","steps":[{"action":"edit","object":"router/static","id":"2","fields":{"comment":"new office"}}]}`
	const page = `{"device":"edge","steps":[{"action":"edit","object":"system/ntp","fields":{"syncinterval":"120"}}]}`

	ask := serverAsks(t, cfg) // as before, with a file that doesn't name it
	if failed, text := ask("ann", "change_options", `{"device":"edge"}`, nil); failed || strings.Contains(text, "any_setting") {
		t.Error(text)
	}
	if failed, text := ask("ann", "prepare_change", wish, nil); !failed || !strings.Contains(text, "any_setting in changes.json") {
		t.Error(text)
	}
	write(on)
	if failed, text := ask("ann", "prepare_change", wish, nil); !failed || !strings.Contains(text, "since the relay started") {
		t.Error(text)
	}

	ask = serverAsks(t, cfg)
	if failed, text := ask("ann", "change_options", `{"device":"edge"}`, nil); failed || !strings.Contains(text, `"any_setting"`) {
		t.Error(text)
	}
	for args, why := range map[string]string{
		strings.Replace(page, "edit", "delete", 1):                "only the action edit",
		strings.Replace(wish, "edit", "copy", 1):                  "add, edit, delete or move",
		strings.Replace(wish, "router/static", "system/admin", 1): "accounts",
	} {
		if failed, text := ask("ann", "prepare_change", args, nil); !failed || !strings.Contains(text, why) {
			t.Errorf("%s: %s", args, text)
		}
	}
	prepared := func(args string) string {
		t.Helper()
		failed, text := ask("ann", "prepare_change", args, nil)
		var a changeAnswer
		if err := json.Unmarshal([]byte(text), &a); failed || err != nil {
			t.Fatalf("%v %s", err, text)
		}
		return a.Change
	}
	first, second := prepared(page), prepared(wish)
	for _, one := range []string{`"action":"add","object":"router/static","name":"3","fields":{"comment":"new"}`, `"action":"move","object":"router/policy","id":"3","right_before":"1"`, `"action":"delete","object":"router/policy","id":"2"`} {
		prepared(`{"device":"edge","steps":[{` + one + `}]}`)
	}
	if code, out := approve(cfg, testApprovalCode+"\n", first); code != 0 || !strings.Contains(out, "hasn't tried this kind of change") || !strings.Contains(fgt.Entries("system/ntp"), `"syncinterval":120`) {
		t.Errorf("%d %s", code, out)
	}
	write("") // off again, so what waits can't begin
	if code, out := approve(cfg, testApprovalCode+"\n", second); code == 0 || !strings.Contains(out, "any_setting") || len(fgt.Changes()) != 1 {
		t.Errorf("%d %s", code, out)
	}
}

// What can't be taken back offers no way back: not on the page, not to the AI client and not in the terminal.
func TestNoWayBackIsOffered(t *testing.T) {
	typedByPerson(t)
	cfg, fgt, _ := changeable(t)
	path, b := filepath.Join(filepath.Dir(cfg), "changes.json"), newBrowser(t)
	write := func(more string) {
		t.Helper()
		text := fmt.Sprintf(`{"fortigate":[{"name":"edge","credential":"env:FGT_CHANGE"%s}],"app":%q,"passkeys":[%s]}`, more, app, entry("ann", "", b))
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(`,"any_setting":true`)
	ask := serverAsks(t, cfg)
	does := func(was string) (id, out string) {
		t.Helper()
		fgt.SetEntry("router/static", "2", map[string]any{"status": was})
		failed, text := ask("ann", "prepare_change", `{"device":"edge","steps":[{"action":"edit","object":"router/static","id":"2","fields":{"status":"enable"}}]}`, nil)
		var a changeAnswer
		if err := json.Unmarshal([]byte(text), &a); failed || err != nil {
			t.Fatalf("%v %s", err, text)
		}
		code, out := approve(cfg, testApprovalCode+"\n", a.Change)
		if code != 0 {
			t.Fatal(out)
		}
		return a.Change, out
	}
	looks := func(id string) (p page, next string) {
		t.Helper()
		failed, text := ask("ann", "change_preview", fmt.Sprintf(`{"id":%q}`, id), nil)
		if err := json.Unmarshal([]byte(text), &p); failed || err != nil || p.State != "done" {
			t.Fatalf("%v %s", err, text)
		}
		failed, text = ask("ann", "change_status", fmt.Sprintf(`{"change":%q}`, id), nil)
		var a changeAnswer
		if err := json.Unmarshal([]byte(text), &a); failed || err != nil {
			t.Fatalf("%v %s", err, text)
		}
		return p, a.Next
	}

	id, out := does("disable")
	if p, next := looks(id); !p.Back || !strings.Contains(next, "take_back "+id) || !strings.Contains(out, "--back "+id) {
		t.Errorf("it can be taken back: %v, %s, %s", p.Back, next, out)
	}
	final, out := does("standby") // a value that the FortiGate doesn't name among those of the field
	if p, next := looks(final); p.Back || strings.Contains(next, "take_back") || !strings.Contains(next, "can't be taken back") || strings.Contains(out, "--back") || !strings.Contains(out, "can't be taken back") {
		t.Errorf("it can't be taken back: %v, %s, %s", p.Back, next, out)
	}
	if failed, text := ask("ann", "change_back", fmt.Sprintf(`{"id":%q}`, final), nil); !failed || !strings.Contains(text, "can't be taken back") {
		t.Error(text)
	}
	write("") // no such change is allowed any more, so no way back either
	ask = serverAsks(t, cfg)
	if p, next := looks(id); p.Back || strings.Contains(next, "take_back") || !strings.Contains(next, "any_setting") {
		t.Errorf("it isn't allowed any more: %v, %s", p.Back, next)
	}
}

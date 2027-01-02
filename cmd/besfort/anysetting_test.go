//go:build !windows

// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"encoding/json"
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

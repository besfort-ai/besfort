// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/besfort-ai/besfort/internal/devicetls"
	"github.com/besfort-ai/besfort/mock/directory"
	"github.com/besfort-ai/besfort/mock/fortios"
)

// A device that sends the relay's key back, in names that look like any other: no answer, message or
// line of the record holds it. The key looks like ordinary words, so only the relay itself can know it.
func TestKeyThatComesBack(t *testing.T) {
	const key = "Garden House Window Table Green"
	coded := base64.StdEncoding.EncodeToString([]byte(key))
	m, err := fortios.New(key)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := httptest.NewRecorder()
		m.ServeHTTP(rec, r)
		body := rec.Body.String()
		for before, after := range map[string]string{"FGT-LAB": key, "Office LAN": coded, "LAN to Internet": strings.ToUpper(key)} {
			body = strings.ReplaceAll(body, before, after)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(rec.Code)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(ts.Close)
	cfg := writeConfig(t, ts, "fw1")
	t.Setenv("BESFORT_LAB_TOKEN", key)

	cmd := exec.Command(os.Args[0], "--config", cfg, "mcp")
	cmd.Env = append(os.Environ(), "BESFORT_RELAY_RUN_MAIN=1")
	var seen, messages bytes.Buffer
	cmd.Stderr = &messages
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "a client with " + key, Version: "1"}, nil).Connect(t.Context(), &mcp.CommandTransport{Command: cmd}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range []string{"get_device_status", "list_interfaces", "list_firewall_rules"} {
		text, failed := answerOf(t, cs, tool)
		if failed || !strings.Contains(text, "removed by relay") {
			t.Errorf("%s doesn't say that something was removed: %s", tool, text)
		}
		seen.WriteString(text)
	}
	for _, device := range []string{key, coded} { // an AI client that puts it into a question
		res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "get_device_status", Arguments: map[string]any{"device": device}})
		if err == nil && !res.IsError {
			t.Error("a device with the name of the key")
		}
		if err != nil {
			seen.WriteString(err.Error())
			continue
		}
		for _, c := range res.Content {
			seen.WriteString(c.(*mcp.TextContent).Text)
		}
	}
	if _, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: key}); err == nil {
		t.Error("a tool with the name of the key")
	} else if seen.WriteString(err.Error()); !strings.Contains(err.Error(), "unknown tool") {
		t.Errorf("a tool that isn't there: %v", err)
	}
	if err := cs.Close(); err != nil {
		t.Error(err)
	}
	record, err := os.ReadFile(filepath.Join(filepath.Dir(cfg), "audit.jsonl"))
	if err != nil || bytes.Count(record, []byte("\n")) != 6 {
		t.Errorf("the record: %v\n%s", err, record)
	}
	for _, command := range [][]string{{"check"}, {"review"}, {"review", "--device", key}} {
		out, errOut, _ := runCLI(t, append([]string{"--config", cfg}, command...)...)
		seen.WriteString(out + errOut)
	}
	all := strings.ToLower(seen.String() + messages.String() + string(record))
	for _, form := range []string{key, coded} {
		if i := strings.Index(all, strings.ToLower(form)); i >= 0 {
			t.Errorf("the key is in: %s", all[max(0, i-200):min(len(all), i+100)])
		}
	}
}

// The key stands as the name of a device in the config. The commands show and write it nowhere, whether the
// device answers or not.
func TestKeyAsTheNameOfADevice(t *testing.T) {
	const key = "garden-house-window-table-green"
	m, err := fortios.New(key)
	if err != nil {
		t.Fatal(err)
	}
	works := httptest.NewTLSServer(m)
	t.Cleanup(works.Close)
	refuses := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(refuses.Close)
	for _, ts := range []*httptest.Server{works, refuses} {
		cfg := writeConfig(t, ts, key)
		t.Setenv("BESFORT_LAB_TOKEN", key)
		var seen strings.Builder
		for _, command := range [][]string{{"check"}, {"review"}, {"review", "--json"}, {"review", "--device", key}, {"review", "--device", "nope"}} {
			out, errOut, _ := runCLI(t, append([]string{"--config", cfg}, command...)...)
			seen.WriteString(out + errOut)
		}
		record, err := os.ReadFile(filepath.Join(filepath.Dir(cfg), "audit.jsonl"))
		if err != nil || bytes.Count(record, []byte("\n")) != 3 {
			t.Errorf("the record: %v\n%s", err, record)
		}
		if all := seen.String() + string(record); strings.Contains(all, key) || !strings.Contains(all, "removed") {
			t.Errorf("the key came through, or nothing says that it was removed:\n%s", all)
		}
	}
}

// The same with several devices, where a review is one report of all of them: whether the device with this name answers
// or not, and in the comparison with an older report. Two such names are still two devices.
func TestKeyAsTheNameOfOneOfSeveral(t *testing.T) {
	const key, other = "garden-house-window-table-green", "garden-house-window-table-green-2"
	m, err := fortios.New(key)
	if err != nil {
		t.Fatal(err)
	}
	works := httptest.NewTLSServer(m)
	t.Cleanup(works.Close)
	refuses := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(refuses.Close)
	const removed = "[removed by relay: secret]"
	for name, c := range map[string]struct {
		url  string // of the device with the key as its name
		code int
		want []string
	}{
		"it answers": {works.URL, 0, []string{"\n| " + removed + " | FortiGate | ", "\n- **" + removed + ":** ", "\n| " + removed + " (2) | FortiGate | "}},
		"it refuses": {refuses.URL, 3, []string{"\n| " + removed + " | FortiGate | ? |", "\n- **" + removed + "** (FortiGate): "}},
	} {
		cfg := writeConfig(t, works, key, "fw2", other)
		edit(t, cfg, fmt.Sprintf(`"name":%q,"url":%q`, key, works.URL), fmt.Sprintf(`"name":%q,"url":%q`, key, c.url))
		t.Setenv("BESFORT_LAB_TOKEN", key)
		var seen strings.Builder
		review := func(args ...string) string {
			out, errOut, code := runCLI(t, append([]string{"--config", cfg, "review"}, args...)...)
			seen.WriteString(out + errOut)
			if code != c.code {
				t.Errorf("%s: %q: %d %s", name, args, code, errOut)
			}
			return out
		}
		page := review()
		for _, want := range c.want {
			if !strings.Contains(page, want) {
				t.Errorf("%s: %q is missing in:\n%.2500s", name, want, page)
			}
		}
		first := review("--json")
		var all allReports
		if err := json.Unmarshal([]byte(first), &all); err != nil || len(all.Devices) != 3 || all.Devices[0].Device != "fw2" || all.Devices[1].Device != removed || all.Devices[2].Device != removed+" (2)" {
			t.Errorf("%s: json: %v %.600s", name, err, first)
		}
		review("--all")
		review("--all", "--json")
		// An older report can also have the names as they are in the config.
		raw := strings.Replace(strings.Replace(first, `"device":"`+removed+`"`, `"device":"`+key+`"`, 1), `"device":"`+removed+` (2)"`, `"device":"`+other+`"`, 1)
		if !strings.Contains(raw, other) {
			t.Errorf("%s: the older report has no such name", name)
		}
		for _, old := range []string{first, raw} {
			if page := review("--all", "--since", writeOld(t, old)); strings.Contains(page, "the older report.\n") || strings.Contains(page, "only in the older") || !strings.Contains(page, "\n| "+removed+" (2) | FortiGate | 0 | 0 | 0 | 0 | 0 | ") {
				t.Errorf("%s: the devices aren't those of the older report:\n%.2500s", name, page)
			}
		}
		record, err := os.ReadFile(filepath.Join(filepath.Dir(cfg), "audit.jsonl"))
		if err != nil || bytes.Count(record, []byte("\n")) != 18 {
			t.Errorf("%s: the record: %v\n%s", name, err, record)
		}
		if all := seen.String() + string(record); strings.Contains(all, key) {
			i := strings.Index(all, key)
			t.Errorf("%s: the key is in: %s", name, all[max(0, i-200):min(len(all), i+100)])
		}
	}

	// None of them answers.
	cfg := writeConfig(t, refuses, key, "fw2")
	t.Setenv("BESFORT_LAB_TOKEN", key)
	for _, args := range [][]string{{"review"}, {"review", "--json"}} {
		if out, errOut, code := runCLI(t, append([]string{"--config", cfg}, args...)...); code != 1 || strings.Contains(out+errOut, key) || !strings.Contains(errOut, "The first one, fw2: ") {
			t.Errorf("%q: %d %s %s", args, code, out, errOut)
		}
	}
}

// The same for a device without a review, which the report only names.
func TestKeyAsTheNameOfADeviceWithoutAReview(t *testing.T) {
	cfg := labConfig(t)
	addSwitches(t, cfg)
	addSNMPDevice(t, cfg)
	addAPIDevice(t, cfg)
	const key, community = "copper-river-lantern-meadow", "silver-bridge-orchard-winter"
	edit(t, cfg, `"name":"hall-1"`, `"name":"`+key+`"`)
	edit(t, cfg, `"name":"nas-1"`, `"name":"`+community+`"`)
	edit(t, cfg, `"env:SW_COMMUNITY"}],"api_devices"`, `"env:NAS_COMMUNITY"}],"api_devices"`)
	t.Setenv("HALL_KEY", key)
	t.Setenv("NAS_COMMUNITY", community)
	const note = "general support for them: [removed by relay: secret], [removed by relay: secret] (2).\n"
	for _, args := range [][]string{{"review"}, {"review", "--all"}, {"review", "--json"}} {
		out, errOut, code := runCLI(t, append([]string{"--config", cfg}, args...)...)
		if code != 0 || strings.Contains(out+errOut, key) || strings.Contains(out+errOut, community) || strings.Contains(out, note) == slices.Contains(args, "--json") {
			t.Errorf("%q: %d %s %.1500s", args, code, errOut, out)
		}
	}
}

// The same for the password of a domain that somebody wrote into the names of a group and the domain controller.
func TestPasswordOfADomainThatComesBack(t *testing.T) {
	const password = "garden-house-window-table-green"
	web := httptest.NewUnstartedServer(http.NotFoundHandler())
	web.StartTLS() // only for its certificate
	t.Cleanup(web.Close)
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: web.TLS.Certificates})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	dir := directory.New(password, time.Now(), 30)
	dir.Set("", "dnsHostName", password+".example.lan")
	dir.Set(directory.GroupDN("Office"), "description", "Ask "+strings.ToUpper(password))
	dir.Set(directory.GroupDN("Office"), "sAMAccountName", password)
	go directory.Serve(l, dir)
	sum := sha256.Sum256(web.Certificate().Raw)
	t.Setenv("BESFORT_AD", password)
	for _, name := range []string{"office", password} {
		cfg := filepath.Join(t.TempDir(), "config.json")
		if err := os.WriteFile(cfg, fmt.Appendf(nil, `{"active_directory":[{"name":%q,"url":"ldaps://%s","user":%q,"credential":"env:BESFORT_AD","pin_sha256":%q}]}`,
			name, l.Addr(), directory.User, devicetls.FormatPin(sum[:])), 0o600); err != nil {
			t.Fatal(err)
		}
		var seen strings.Builder
		for _, command := range [][]string{{"check"}, {"review"}, {"review", "--json"}, {"review", "--device", password}} {
			out, errOut, _ := runCLI(t, append([]string{"--config", cfg}, command...)...)
			seen.WriteString(out + errOut)
		}
		cmd := exec.Command(os.Args[0], "--config", cfg, "mcp")
		cmd.Env = append(os.Environ(), "BESFORT_RELAY_RUN_MAIN=1")
		cs, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil).Connect(t.Context(), &mcp.CommandTransport{Command: cmd}, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, tool := range []string{"list_directory_groups", "review_directory"} {
			text, failed := answerOf(t, cs, tool)
			if failed {
				t.Errorf("%s: %s", tool, text)
			}
			seen.WriteString(text)
		}
		_ = cs.Close()
		record, err := os.ReadFile(filepath.Join(filepath.Dir(cfg), "audit.jsonl"))
		if err != nil {
			t.Error(err)
		}
		all := strings.ToLower(seen.String() + string(record))
		if i := strings.Index(all, password); i >= 0 || !strings.Contains(all, "removed") {
			t.Errorf("%s: the password came through, or nothing says that it was removed:\n%s", name, all[max(0, i-300):min(len(all), max(0, i)+300)])
		}
	}
}

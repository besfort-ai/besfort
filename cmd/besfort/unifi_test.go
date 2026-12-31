// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/connectortest"
	"github.com/besfort-ai/besfort/internal/devicetls"
	"github.com/besfort-ai/besfort/internal/secrets"
	mock "github.com/besfort-ai/besfort/mock/unifi"
)

// A UniFi console works from the config to an answer.
func TestUniFiOnly(t *testing.T) {
	const key = "right-7Hs2kW9c-4Tq8"
	sim := mock.New(key)
	srv := httptest.NewTLSServer(sim)
	defer srv.Close()
	ca := connectortest.CAFile(t, srv.Certificate().Raw)
	cfg := filepath.Join(filepath.Dir(ca), "config.json") // next to the file, so its name is enough
	if err := os.WriteFile(cfg, fmt.Appendf(nil, `{"unifi":[{"name":"home","url":%q,"credential":"env:BESFORT_UNIFI","ca_file":%q}]}`, srv.URL, filepath.Base(ca)), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BESFORT_UNIFI", "wrong-"+key)
	if out, _, code := runCLI(t, "--config", cfg, "check"); code != 1 || !strings.Contains(out, "home: FAILED: UniFi home: GET info: HTTP 401") || strings.Contains(out, key) {
		t.Errorf("check with a wrong key: %d %s", code, out)
	}
	t.Setenv("BESFORT_UNIFI", key)
	sim.Refused["sites/"+mock.Office+"/devices"] = 403
	if out, _, code := runCLI(t, "--config", cfg, "check"); code != 1 || !strings.Contains(out, "home: FAILED: UniFi home: GET devices: HTTP 403") {
		t.Errorf("check with a key that can't see the devices: %d %s", code, out)
	}
	delete(sim.Refused, "sites/"+mock.Office+"/devices")
	sites := sim.Answers["sites"]
	sim.Answers["sites"] = []any{}
	if out, _, code := runCLI(t, "--config", cfg, "check"); code != 1 || !strings.Contains(out, "home: FAILED: UniFi Network 10.1.84 answers, but this key sees no site") {
		t.Errorf("check with a key that sees no site: %d %s", code, out)
	}
	sim.Answers["sites"] = sites
	before := openStores
	t.Cleanup(func() { openStores = before })
	openStores = func() *secrets.Resolver {
		return secrets.NewResolver().With("env", dated{"BESFORT_UNIFI": time.Date(2020, 1, 2, 12, 0, 0, 0, time.Local)})
	}
	if out, errOut, code := runCLI(t, "--config", cfg, "check"); code != 0 || !strings.Contains(out, "home: ok, UniFi Network 10.1.84, sites: 2\n    API key stored on 2 Jan 2020, ") {
		t.Errorf("check: %d %s %s", code, out, errOut)
	}
	openStores = before
	cs := overStdio(t, cfg)
	for tool, want := range map[string]string{"list_wifi_networks": `"protection":"WPA2 or WPA3 with a password"`, "list_vlans": `"name":"Cameras"`, "list_connected_clients": `"connected_to":"Switch cellar"`} {
		if got := call(t, cs, tool, "home"); !strings.Contains(got, want) {
			t.Errorf("%s: %s", tool, got)
		}
	}
	if out, errOut, code := runCLI(t, "--config", cfg, "review"); code != 0 || !strings.Contains(out, "# UniFi review: home") || !strings.Contains(out, "(UNI-003)") {
		t.Errorf("review: %d %s", code, errOut)
	}
	if n := sim.Changes.Load(); n != 0 {
		t.Errorf("%d requests that could change something", n)
	}
}

// The time limit of the config counts.
func TestUniFiTimeLimit(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(15 * time.Second):
		}
		panic(http.ErrAbortHandler) // or an empty answer can still arrive while the relay hangs up
	}))
	defer srv.Close()
	pin := sha256.Sum256(srv.Certificate().Raw)
	cfg := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(cfg, fmt.Appendf(nil, `{"unifi":[{"name":"home","url":%q,"credential":"env:BESFORT_UNIFI","pin_sha256":%q,"timeout_seconds":1}]}`, srv.URL, devicetls.FormatPin(pin[:])), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BESFORT_UNIFI", "made-up")
	begin := time.Now()
	if out, _, code := runCLI(t, "--config", cfg, "check"); code != 1 || !strings.Contains(out, "did not answer in time") || time.Since(begin) > 10*time.Second {
		t.Errorf("%d after %s: %s", code, time.Since(begin), out)
	}
}

func TestUniFiWithoutItsKey(t *testing.T) {
	cfg := labConfig(t)
	edit(t, cfg, `}]}`, `}],"unifi":[{"name":"home","url":"https://unifi.example.lan","credential":"env:BESFORT_NONE","pin_sha256":"`+strings.Repeat("ab", 32)+`"}]}`)
	cs := overStdio(t, cfg)
	if got := call(t, cs, "get_device_status", "lab"); !strings.Contains(got, "FGT-LAB") {
		t.Errorf("the FortiGate next to it: %s", got)
	}
	for _, tool := range []string{"get_device_status", "list_vlans"} {
		if got := call(t, cs, tool, "home"); !strings.Contains(got, "besfort check says why") || strings.Contains(got, "credential") {
			t.Errorf("%s of the console: %s", tool, got)
		}
	}
	if out, _, code := runCLI(t, "--config", cfg, "check"); code != 1 || !strings.Contains(out, "home: FAILED: credential in env: ") {
		t.Errorf("check: %d %s", code, out)
	}
}

// With nothing but a console that has no key, the relay doesn't start.
func TestUniFiAloneWithoutItsKey(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(cfg, []byte(`{"unifi":[{"name":"home","url":"https://unifi.example.lan","credential":"env:BESFORT_NONE","pin_sha256":"`+strings.Repeat("ab", 32)+`"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, errOut, code := runCLI(t, "--config", cfg, "mcp"); code != 1 || !strings.Contains(errOut, "device home: credential in env") {
		t.Errorf("%d %s", code, errOut)
	}
}

// The file for support has nothing that names the console or its network.
func TestSupportWithUniFi(t *testing.T) {
	const key = "zebra-right-7Hs2kW9c"
	srv := httptest.NewTLSServer(mock.New(key))
	defer srv.Close()
	t.Setenv("UNI_RIGHT", key)
	t.Setenv("UNI_WRONG", "zebra-wrong")
	sum := sha256.Sum256(srv.Certificate().Raw)
	entry := func(name, key string) string {
		return fmt.Sprintf(`{"name":%q,"url":%q,"credential":%q,"pin_sha256":%q}`, name, srv.URL, key, devicetls.FormatPin(sum[:]))
	}
	off := httptest.NewTLSServer(nil)
	off.Close()
	cfg := labConfig(t)
	edit(t, cfg, "}]}", `}],"unifi":[`+strings.Join([]string{entry("attic", "env:UNI_RIGHT"), entry("company", "env:UNI_WRONG"), entry("north", "env:ZEBRA_NONE"),
		strings.Replace(entry("shed", "env:UNI_RIGHT"), srv.URL, off.URL, 1)}, ",")+"]}")
	log, err := audit.Open(filepath.Join(filepath.Dir(cfg), "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = log.Append(audit.Event{Time: time.Now(), Tool: "list_connected_clients", Device: "attic", Decision: audit.Allowed, Outcome: audit.Failed, Error: "UniFi attic: the device did not answer in time"})
	if err = errors.Join(err, log.Close()); err != nil {
		t.Fatal(err)
	}
	got := supportFile(t, cfg)
	holdsNone(t, got, "zebra", "attic", "company", "north", "shed", "127.0.0.1", "uni_right", "uni_wrong", "cellar", "meeting")
	if want := "failed, list_connected_clients, device 2, 0 ms\n    UniFi device 2: the device did not answer in time"; !strings.Contains(got, want) {
		t.Errorf("%q is missing:\n%s", want, got)
	}
	for device, want := range map[string]string{"device 2": "    ok after [0-9.]+ s, UniFi Network 10\\.1\\.84\n", "device 3": "    FAILED after ", "device 4": "    FAILED after ", "device 5": "    FAILED after .* can't reach \\[address 5] "} {
		if !regexp.MustCompile(device + ": UniFi, key in env, fingerprint set, time limit [0-9]+ s\n" + want).MatchString(got) {
			t.Errorf("%s without %q:\n%s", device, want, got)
		}
	}
}

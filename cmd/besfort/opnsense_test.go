// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/internal/connectortest"
	"github.com/besfort-ai/besfort/internal/secrets"
	mock "github.com/besfort-ai/besfort/mock/opnsense"
)

// An OPNsense firewall works from the config to an answer.
func TestOPNsenseOnly(t *testing.T) {
	const secret = "right-7Hs2kW9c"
	sim := mock.New("other-"+secret, 0)
	srv := httptest.NewTLSServer(sim)
	defer srv.Close()
	pin := sha256.Sum256(srv.Certificate().Raw)
	cfg := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(cfg, fmt.Appendf(nil, `{"opnsense":[{"name":"edge","url":%q,"user":%q,"credential":"env:BESFORT_OPN","pin_sha256":%q}]}`,
		srv.URL, mock.Key, hex.EncodeToString(pin[:])), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BESFORT_OPN", "")
	if _, errOut, code := runCLI(t, "--config", cfg, "mcp"); code != 1 || !strings.Contains(errOut, "device edge: credential in env") {
		t.Errorf("a relay without a device that works: %d %s", code, errOut)
	}
	t.Setenv("BESFORT_OPN", secret)
	if out, _, code := runCLI(t, "--config", cfg, "check"); code != 1 || !strings.Contains(out, "edge: FAILED") || strings.Contains(out, secret) || strings.Contains(out, mock.Key) {
		t.Errorf("check with a wrong secret: %d %s", code, out)
	}
	t.Setenv("BESFORT_OPN", "other-"+secret)
	if out, errOut, code := runCLI(t, "--config", cfg, "check"); code != 0 || !strings.Contains(out, "edge: ok, fw.example.lan, OPNsense 26.7.11p3\n") {
		t.Fatalf("check: %d %s %s", code, out, errOut)
	}
	// The other way to say which certificate is right.
	ca := connectortest.CAFile(t, srv.Certificate().Raw)
	other := filepath.Join(filepath.Dir(ca), "config.json") // next to the file, so its name is enough
	if err := os.WriteFile(other, fmt.Appendf(nil, `{"opnsense":[{"name":"edge","url":%q,"user":%q,"credential":"env:BESFORT_OPN","ca_file":%q}]}`, srv.URL, mock.Key, filepath.Base(ca)), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, errOut, code := runCLI(t, "--config", other, "check"); code != 0 || !strings.Contains(out, "edge: ok") {
		t.Errorf("check with ca_file: %d %s %s", code, out, errOut)
	}
	if err := os.WriteFile(other, fmt.Appendf(nil, `{"opnsense":[{"name":"edge","url":%q,"user":%q,"credential":"env:BESFORT_OPN","ca_file":%q}]}`, srv.URL, mock.Key, "other-"+secret), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, command := range []string{"mcp", "check"} {
		if out, errOut, code := runCLI(t, "--config", other, command); code != 1 || !strings.Contains(out+errOut, "edge") || strings.Contains(out+errOut, secret) {
			t.Errorf("%s with the wrong text in ca_file: %d %s %s", command, code, out, errOut)
		}
	}
	if got := call(t, overStdio(t, cfg), "list_interfaces", "edge"); !strings.Contains(got, `"name":"DMZ"`) {
		t.Errorf("interfaces: %s", got)
	}
	out, errOut, code := runCLI(t, "--config", cfg, "review")
	if code != 3 || !strings.HasPrefix(out, "# Firewall review: edge\n") || !strings.Contains(out, "(OPN-006)") || !strings.HasPrefix(errOut, "note: the report is there, but some checks have no answer") {
		t.Errorf("review: %d %s %s", code, out, errOut)
	}
	if got := call(t, overStdio(t, cfg), "review_firewall", "edge"); !strings.Contains(got, "OPN-006") {
		t.Errorf("review for an AI client: %s", got)
	}
	rules := sim.Answers["firewall/filter/search_rule"]
	sim.Answers["firewall/filter/search_rule"] = []any{map[string]any{}}
	if out, errOut, code := runCLI(t, "--config", cfg, "review"); code != 3 || out != "" || !strings.Contains(errOut, "There is no report, because it would have gaps") {
		t.Errorf("review with a rule nobody can read: %d %s %s", code, out, errOut)
	}
	sim.Answers["firewall/filter/search_rule"] = rules
	sim.Refused["routes/gateway/status"] = http.StatusForbidden // it works without this right, and check names it
	if out, _, code := runCLI(t, "--config", cfg, "check"); code != 0 || !strings.Contains(out, "edge: ok, fw.example.lan, OPNsense 26.7.11p3\n    The gateways could not be read: ") || !strings.Contains(out, `needs the right "System: Gateways"`) {
		t.Errorf("without the right for the gateways: %d %s", code, out)
	}
	delete(sim.Refused, "routes/gateway/status")
	sim.Answers["diagnostics/system/system_information"] = map[string]any{"name": "fw", "versions": []any{"OPNsense 27.1-amd64"}}
	if out, _, code := runCLI(t, "--config", cfg, "check"); code != 0 || !strings.Contains(out, "This relay is made for OPNsense 26.7. This one has 27.1.") {
		t.Errorf("a newer version: %d %s", code, out)
	}
	sim.Answers["diagnostics/system/system_information"] = map[string]any{"name": "fw", "versions": []any{"OPNsense 26.1.9-amd64"}}
	if out, _, code := runCLI(t, "--config", cfg, "check"); code != 1 || !strings.Contains(out, "this is version 26.1.9: the relay reads OPNsense from version 26.7 on") {
		t.Errorf("an old version: %d %s", code, out)
	}
	if n := sim.Changes.Load(); n != 0 {
		t.Errorf("%d requests that could change something", n)
	}
	// An old key is named with its age, also when the firewall can't be read.
	before := openStores
	t.Cleanup(func() { openStores = before })
	openStores = func() *secrets.Resolver {
		return secrets.NewResolver().With("env", dated{"BESFORT_OPN": time.Date(2020, 1, 2, 12, 0, 0, 0, time.Local)})
	}
	for _, version := range []string{"26.7.11", "26.1.9"} {
		sim.Answers["diagnostics/system/system_information"] = map[string]any{"name": "fw", "versions": []any{"OPNsense " + version + "-amd64"}}
		if out, _, _ := runCLI(t, "--config", cfg, "check"); !strings.Contains(out, "\n    API key stored on 2 Jan 2020, ") {
			t.Errorf("the age of the key with version %s: %s", version, out)
		}
	}
}

// The time limit of the config counts.
func TestOPNsenseTimeLimit(t *testing.T) {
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
	if err := os.WriteFile(cfg, fmt.Appendf(nil, `{"opnsense":[{"name":"edge","url":%q,"user":"abc","credential":"env:BESFORT_OPN","pin_sha256":%q,"timeout_seconds":1}]}`,
		srv.URL, hex.EncodeToString(pin[:])), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BESFORT_OPN", "made-up")
	begin := time.Now()
	if out, _, code := runCLI(t, "--config", cfg, "check"); code != 1 || !strings.Contains(out, "did not answer in time") || time.Since(begin) > 10*time.Second {
		t.Errorf("%d after %s: %s", code, time.Since(begin), out)
	}
}

// A firewall without its secret stays in the list and takes no other device away.
func TestOPNsenseWithoutItsSecret(t *testing.T) {
	cfg := labConfig(t)
	edit(t, cfg, `}]}`, `}],"opnsense":[{"name":"edge","url":"https://fw.example.lan","user":"abc","credential":"env:BESFORT_NONE","pin_sha256":"`+strings.Repeat("ab", 32)+`"}]}`)
	cs := overStdio(t, cfg)
	if got := call(t, cs, "get_device_status", "lab"); !strings.Contains(got, "FGT-LAB") {
		t.Errorf("the FortiGate next to it: %s", got)
	}
	for _, tool := range []string{"get_device_status", "list_interfaces"} {
		if got := call(t, cs, tool, "edge"); !strings.Contains(got, "besfort check says why") || strings.Contains(got, "credential") {
			t.Errorf("%s of the firewall: %s", tool, got)
		}
	}
	if out, _, code := runCLI(t, "--config", cfg, "check"); code != 1 || !strings.Contains(out, "lab: ok") || !strings.Contains(out, "edge: FAILED: credential in env: ") {
		t.Errorf("check: %d %s", code, out)
	}
}

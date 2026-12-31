// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/internal/connectortest"
	"github.com/besfort-ai/besfort/internal/secrets"
	mock "github.com/besfort-ai/besfort/mock/veeam"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// A backup server of Veeam works from the config to an answer, and a check says what to do when it doesn't.
func TestVeeamOnly(t *testing.T) {
	const secret = "right-7Hs2kW9c+4mPz"
	sim := mock.New(secret)
	var refuse atomic.Int32 // the code for the clock, or 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if code := refuse.Load(); code != 0 && r.Method == http.MethodGet {
			w.WriteHeader(int(code))
			_, _ = w.Write([]byte(`{"message":"quoted-by-the-server"}`))
			return
		}
		sim.ServeHTTP(w, r)
	}))
	defer srv.Close()
	pin := sha256.Sum256(srv.Certificate().Raw)
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.json")
	config := func(path, more string) {
		t.Helper()
		if err := os.WriteFile(path, fmt.Appendf(nil, `{"veeam":[{"name":"backup","url":%q,"user":%q,"credential":"env:BESFORT_VEEAM",%s}]}`, srv.URL, mock.ID, more), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	config(cfg, `"pin_sha256":"`+hex.EncodeToString(pin[:])+`"`)
	hidden := func(what, text string) {
		t.Helper()
		for _, part := range append(sim.Tokens(), secret, mock.ID, "quoted-by-the-server") {
			if strings.Contains(text, part) {
				t.Errorf("%s shows %q: %s", what, part, text)
			}
		}
	}

	t.Setenv("BESFORT_VEEAM", "")
	if _, errOut, code := runCLI(t, "--config", cfg, "mcp"); code != 1 || !strings.Contains(errOut, "device backup: credential in env") {
		t.Errorf("a relay without a device that works: %d %s", code, errOut)
	}
	t.Setenv("BESFORT_VEEAM", "wrong-"+secret)
	out, errOut, code := runCLI(t, "--config", cfg, "check")
	if code != 1 || !strings.Contains(out, "backup: FAILED: Veeam backup: POST /api/oauth2/token: HTTP 401: the sign-in was refused; check the ID and the secret of the application, and whether the secret has expired") {
		t.Errorf("check with a wrong secret: %d %s", code, out)
	}
	hidden("a check with a wrong secret", out+errOut)

	t.Setenv("BESFORT_VEEAM", secret)
	if out, errOut, code := runCLI(t, "--config", cfg, "check"); code != 0 || !strings.Contains(out, "backup: ok, Veeam backup server, its clock says 2026-12-25T08:30:15+01:00\n") {
		t.Fatalf("check: %d %s %s", code, out, errOut)
	}
	for code, want := range map[int32]string{
		http.StatusForbidden:  "HTTP 403: something refuses the request, although everybody may read the clock",
		http.StatusBadRequest: "HTTP 400: the server doesn't take the request. The relay needs Veeam Backup & Replication 13.2 or newer",
		http.StatusNotFound:   "check the port in url, 9419 when nobody changed it",
	} {
		refuse.Store(code)
		out, errOut, exit := runCLI(t, "--config", cfg, "check")
		if exit != 1 || !strings.Contains(out, "backup: FAILED") || !strings.Contains(out, want) {
			t.Errorf("check with %d: %d %s", code, exit, out)
		}
		hidden("a check that is refused", out+errOut)
	}
	refuse.Store(0)

	// The other way to say which certificate is right.
	ca := connectortest.CAFile(t, srv.Certificate().Raw)
	other := filepath.Join(filepath.Dir(ca), "config.json") // next to the file, so its name is enough
	config(other, fmt.Sprintf(`"ca_file":%q`, filepath.Base(ca)))
	if out, errOut, code := runCLI(t, "--config", other, "check"); code != 0 || !strings.Contains(out, "backup: ok") {
		t.Errorf("check with ca_file: %d %s %s", code, out, errOut)
	}
	config(other, `"timeout_seconds":20`)
	if out, _, code := runCLI(t, "--config", other, "check"); code != 1 || !strings.Contains(out, "set ca_file or pin_sha256") {
		t.Errorf("check without a word about the certificate: %d %s", code, out)
	}

	got := call(t, overStdio(t, cfg), "get_device_status", "backup")
	if !strings.Contains(got, `"server_time":"2026-12-25T08:30:15+01:00"`) {
		t.Errorf("the status: %s", got)
	}
	hidden("the status", got)
	for tool, want := range map[string]string{"list_backup_jobs": `"last_result":"still running"`, "list_backup_runs": `"result":"not finished"`, "list_backed_up_machines": `"state":"no good copy"`, "list_backup_storage": `"percent_free":5,`} {
		got := call(t, overStdio(t, cfg), tool, "backup")
		if !strings.Contains(got, want) {
			t.Errorf("%s: %s", tool, got)
		}
		hidden(tool, got)
	}
	list, err := overStdio(t, cfg).CallTool(t.Context(), &mcp.CallToolParams{Name: "list_devices"})
	if err != nil {
		t.Fatal(err)
	}
	if got := list.Content[0].(*mcp.TextContent).Text; !strings.Contains(got, `"name":"backup","type":"Veeam"`) {
		t.Errorf("the devices: %s", got)
	}
	if out, errOut, code := runCLI(t, "--config", cfg, "review"); code != 3 || !strings.Contains(out, "# Veeam review: backup") || !strings.Contains(out, "(VEE-007)") {
		t.Errorf("review: %d %s %s", code, errOut, out)
	}
	record, err := os.ReadFile(filepath.Join(dir, "audit.jsonl"))
	if err != nil || !strings.Contains(string(record), `"device":"backup"`) {
		t.Errorf("the record of calls: %v %s", err, record)
	}
	// The token is in no file of the relay.
	files, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		b, err := os.ReadFile(filepath.Join(dir, f.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if slices.ContainsFunc(sim.Tokens(), func(k string) bool { return strings.Contains(string(b), k) }) || strings.Contains(string(b), secret) {
			t.Errorf("%s holds the token or the secret", f.Name())
		}
	}
	if n := sim.Others(); len(n) != 0 {
		t.Errorf("requests that are neither the sign-in nor GET: %q", n)
	}

	// An old secret is named with its age, also when the server refuses it.
	before := openStores
	t.Cleanup(func() { openStores = before })
	openStores = func() *secrets.Resolver {
		return secrets.NewResolver().With("env", dated{"BESFORT_VEEAM": time.Date(2020, 1, 2, 12, 0, 0, 0, time.Local)})
	}
	if out, _, _ := runCLI(t, "--config", cfg, "check"); !strings.Contains(out, "\n    Secret stored on 2 Jan 2020, ") || !strings.Contains(out, "make it in Veeam, ") {
		t.Errorf("the age of the secret: %s", out)
	}
}

// The time limit of the config counts.
func TestVeeamTimeLimit(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body) // only then the server notices that the relay hangs up
		select {
		case <-r.Context().Done():
		case <-time.After(15 * time.Second):
		}
		panic(http.ErrAbortHandler) // or an empty answer can still arrive while the relay hangs up
	}))
	defer srv.Close()
	pin := sha256.Sum256(srv.Certificate().Raw)
	cfg := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(cfg, fmt.Appendf(nil, `{"veeam":[{"name":"backup","url":%q,"user":"abc","credential":"env:BESFORT_VEEAM","pin_sha256":%q,"timeout_seconds":1}]}`,
		srv.URL, hex.EncodeToString(pin[:])), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BESFORT_VEEAM", "made-up")
	begin := time.Now()
	if out, _, code := runCLI(t, "--config", cfg, "check"); code != 1 || !strings.Contains(out, "did not answer in time") || time.Since(begin) > 10*time.Second {
		t.Errorf("%d after %s: %s", code, time.Since(begin), out)
	}
}

// A backup server without its secret stays in the list and takes no other device away.
func TestVeeamWithoutItsSecret(t *testing.T) {
	cfg := labConfig(t)
	edit(t, cfg, `}]}`, `}],"veeam":[{"name":"backup","url":"https://backup.example.lan:9419","user":"abc","credential":"env:BESFORT_NONE","pin_sha256":"`+strings.Repeat("ab", 32)+`"}]}`)
	cs := overStdio(t, cfg)
	if got := call(t, cs, "get_device_status", "lab"); !strings.Contains(got, "FGT-LAB") {
		t.Errorf("the FortiGate next to it: %s", got)
	}
	if got := call(t, cs, "get_device_status", "backup"); !strings.Contains(got, "besfort check says why") || strings.Contains(got, "credential") {
		t.Errorf("the backup server: %s", got)
	}
	if out, _, code := runCLI(t, "--config", cfg, "check"); code != 1 || !strings.Contains(out, "lab: ok") || !strings.Contains(out, "backup: FAILED: credential in env: ") {
		t.Errorf("check: %d %s", code, out)
	}
	if _, errOut, code := runCLI(t, "--config", cfg, "review", "--device", "backup"); code != 1 || !strings.Contains(errOut, "credential in env: there is no secret under this name") {
		t.Errorf("review: %d %s", code, errOut)
	}
}

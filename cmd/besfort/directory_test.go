// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/secrets"
	"github.com/besfort-ai/besfort/mock/directory"
)

func toolNames(t *testing.T, cs *mcp.ClientSession) string {
	t.Helper()
	list, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tool := range list.Tools {
		names = append(names, tool.Name)
	}
	return strings.Join(names, " ")
}

// A domain works from the fingerprint of its certificate to an answer for the AI client.
func TestDomainOnly(t *testing.T) {
	const password = "right-4Tz8nQ1v"
	web := httptest.NewUnstartedServer(http.NotFoundHandler())
	web.StartTLS() // only for its certificate
	defer web.Close()
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: web.TLS.Certificates})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	dir := directory.New(password, time.Now(), 30)
	go directory.Serve(l, dir)
	url := "ldaps://" + l.Addr().String()

	out, errOut, code := runCLI(t, "fingerprint", url)
	_, pin, _ := strings.Cut(out, "SHA-256:  ")
	pin, _, _ = strings.Cut(pin, "\n")
	if code != 0 || pin == "" || !strings.Contains(out, "guide for Active Directory") || strings.Contains(out, "FortiGate") {
		t.Fatalf("fingerprint: %d %s %s", code, out, errOut)
	}
	if _, errOut, _ := runCLI(t, "fingerprint", "ldaps://127.0.0.1"); !strings.Contains(errOut, ":636") {
		t.Errorf("the usual port: %s", errOut)
	}
	// The port without encryption, 389 at a real one.
	plain, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = plain.Close() }()
	go directory.Serve(plain, dir)
	if _, errOut, code := runCLI(t, "fingerprint", "ldaps://"+plain.Addr().String()); code != 1 || !strings.Contains(errOut, "Check the port in url first") {
		t.Errorf("a port without encryption: %d %s", code, errOut)
	}
	if out, errOut, code := runCLI(t, "fingerprint", web.URL); code != 0 || !strings.Contains(out, "On a FortiGate") || strings.Contains(out, "Active Directory") {
		t.Errorf("fingerprint of a device: %d %s %s", code, out, errOut)
	}
	cfg := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(cfg, fmt.Appendf(nil, `{"active_directory":[{"name":"office","url":%q,"user":%q,"credential":"env:BESFORT_AD","pin_sha256":%q}]}`, url, directory.User, pin), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BESFORT_AD", "")
	if out, _, code := runCLI(t, "--config", cfg, "check"); code != 1 || !strings.Contains(out, "office: FAILED: credential in env: ") {
		t.Errorf("check without a password: %d %s", code, out)
	}
	if _, errOut, code := runCLI(t, "--config", cfg, "mcp"); code != 1 || !strings.Contains(errOut, "device office: credential in env") {
		t.Errorf("a relay without a device that works: %d %s", code, errOut)
	}
	t.Setenv("BESFORT_AD", "wrong")
	if out, _, code := runCLI(t, "--config", cfg, "check"); code != 1 || !strings.Contains(out, "office: FAILED") || strings.Contains(out, "wrong") {
		t.Errorf("check with a wrong password: %d %s", code, out)
	}
	t.Setenv("BESFORT_AD", password)
	if out, errOut, code := runCLI(t, "--config", cfg, "check"); code != 0 || !strings.Contains(out, "office: ok, domain birkholm, answered by dc1.birkholm.example") {
		t.Fatalf("check: %d %s %s", code, out, errOut)
	}
	// The password can be in OpenBao, and the check says how old it is when that is known.
	_, part := newBao(t, map[string]string{"office": password})
	elsewhere := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(elsewhere, fmt.Appendf(nil, `{%s,"active_directory":[{"name":"office","url":%q,"user":%q,"credential":"openbao:office","pin_sha256":%q}]}`, part, url, directory.User, pin), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, errOut, code := runCLI(t, "--config", elsewhere, "check"); code != 0 || !strings.Contains(out, "office: ok") || strings.Contains(out, "stored on") {
		t.Errorf("check with OpenBao: %d %s %s", code, out, errOut)
	}
	before := openStores
	openStores = func() *secrets.Resolver {
		return secrets.NewResolver().With("env", dated{"BESFORT_AD": time.Date(2020, 1, 2, 12, 0, 0, 0, time.Local)})
	}
	out, _, _ = runCLI(t, "--config", cfg, "check")
	t.Setenv("BESFORT_AD", "wrong")
	refused, _, _ := runCLI(t, "--config", cfg, "check")
	t.Setenv("BESFORT_AD", password)
	openStores = before
	if !strings.Contains(out, "answered by dc1.birkholm.example\n    Password stored on 2 Jan 2020, ") || !strings.Contains(out, " make it in the domain, store it") {
		t.Errorf("the age of the password: %s", out)
	}
	if !strings.Contains(refused, "office: FAILED") || !strings.Contains(refused, "\n    Password stored on 2 Jan 2020, ") {
		t.Errorf("the age of a refused password: %s", refused)
	}
	// An admin group here has a member of another domain, so the report has gaps and says so.
	out, errOut, code = runCLI(t, "--config", cfg, "review")
	first, _, _ := strings.Cut(out, "## [")
	if code != 3 || !strings.Contains(out, "# Active Directory review: office") || !strings.Contains(first, "AD-012, An administrator has a service name: Members of admin groups whose state") ||
		!strings.Contains(out, "(AD-001)") || !strings.Contains(errOut, "the report says which and why") {
		t.Errorf("review: %d %s %s", code, out, errOut)
	}
	dir.Set(directory.Base, "name", "birk\x1b[31mholm\nother: ok")
	dir.Set("", "dnsHostName", "dc1\x1b[2J.example\nthird: ok")
	if out, errOut, _ := runCLI(t, "--config", cfg, "check"); strings.Contains(out+errOut, "\x1b") || strings.Contains(out, "\nother") || strings.Contains(out, "\nthird") || !strings.Contains(out, "office: ok, domain birk") {
		t.Errorf("the names from the server reached the terminal as they are: %q", out)
	}
	dir.Set(directory.Base, "name", "birkholm")
	dir.Set("", "dnsHostName", "dc1.birkholm.example")

	cmd := exec.Command(os.Args[0], "--config", cfg, "mcp")
	cmd.Env = append(os.Environ(), "BESFORT_RELAY_RUN_MAIN=1")
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "stdio-test", Version: "1"}, nil).Connect(t.Context(), &mcp.CommandTransport{Command: cmd}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if names := toolNames(t, cs); !strings.Contains(names, "list_directory_users") || strings.Contains(names, "firewall") {
		t.Errorf("tools: %s", names)
	}
	res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "get_directory_group_members", Arguments: map[string]any{"group": "Administrators"}})
	if err != nil || res.IsError || !strings.Contains(res.Content[0].(*mcp.TextContent).Text, "Domain Admins") {
		t.Errorf("call: %v %+v", err, res)
	}
	_ = cs.Close()
	if n, _, err := audit.VerifyFile(filepath.Join(filepath.Dir(cfg), "audit.jsonl")); err != nil || n != 2 {
		t.Errorf("audit: %d lines, %v", n, err)
	}
}

// A domain without its password stays in the list and takes no other device away.
func TestDomainWithoutItsPassword(t *testing.T) {
	cfg := labConfig(t)
	edit(t, cfg, `}]}`, `}],"active_directory":[{"name":"office","url":"ldaps://dc1.example.lan","user":"besfort@example.lan","credential":"env:BESFORT_NONE","pin_sha256":"`+strings.Repeat("ab", 32)+`"}]}`)
	cs := overStdio(t, cfg)
	if got := call(t, cs, "get_device_status", "lab"); !strings.Contains(got, "FGT-LAB") {
		t.Errorf("the FortiGate next to it: %s", got)
	}
	if got := call(t, cs, "list_directory_users", "office"); !strings.Contains(got, "besfort check says why") || strings.Contains(got, "credential") {
		t.Errorf("the domain: %s", got)
	}
	res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "list_devices"})
	if err != nil || !strings.Contains(res.Content[0].(*mcp.TextContent).Text, "dc1.example.lan:636") {
		t.Errorf("the list of devices: %v %+v", err, res)
	}
}

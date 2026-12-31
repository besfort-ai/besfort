// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/internal/connectortest"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// TestWindowsAIClient goes through docs/windows-ai-client.md, up to removing everything. The relay runs as SYSTEM, one
// person may ask it, and another one may not. It installs a program, a task and two users, so it runs only on the
// computers that GitHub throws away afterwards.
func TestWindowsAIClient(t *testing.T) {
	if os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" || testing.Short() {
		t.Skip("it changes the computer, so it runs only on one of GitHub's own")
	}
	if admin, err := connectortest.IsAdmin(); err != nil || !admin {
		t.Fatalf("not an Administrator: %v", err)
	}
	programs, data := filepath.Join(os.Getenv("ProgramFiles"), "Besfort"), filepath.Join(os.Getenv("ProgramData"), "Besfort")
	relay, ask := filepath.Join(data, "relay"), filepath.Join(programs, "ask")
	program, socket := filepath.Join(programs, "besfort.exe"), filepath.Join(ask, "mcp.sock")
	if _, err := os.Lstat(programs); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("%s is there already, so nothing was done: %v", programs, err)
	}
	const task = `Get-ScheduledTask | Where-Object TaskName -eq "Besfort relay for AI clients"`
	removeEmpty(t, data)
	t.Cleanup(func() {
		if out, err := powershell(t, task+` | Stop-ScheduledTask; `+task+` | Unregister-ScheduledTask -Confirm:$false`); err != nil {
			t.Errorf("the task stays: %v\n%s", err, out)
		}
		if t.Failed() {
			b, err := os.ReadFile(filepath.Join(relay, "mcp.log"))
			t.Logf("mcp.log: %s %v", b[max(0, len(b)-4000):], err)
		}
		for _, path := range []string{programs, data} {
			if err := eventually(func() error { return os.RemoveAll(path) }); err != nil {
				t.Errorf("%s stays: %v", path, err)
			}
		}
	})
	page := "../../docs/windows-ai-client.md"
	typed := func(lines string) string {
		t.Helper()
		out, err := powershell(t, lines)
		if err != nil {
			t.Fatalf("%s\n%v\n%s", lines, err, out)
		}
		return out
	}

	// Step 1. The person writes the config in the editor, and pastes the key.
	first := guide(t, page, "## 1. The program, the config and the key", 4)
	const download = `"C:\Users\YOU\Downloads\FILE"`
	if strings.Count(first[0], download) != 1 {
		t.Fatalf("the guide copies the download in another way: %s", first[0])
	}
	const name = "besfort-v0.0.1-windows-test"
	folder := filepath.Join(t.TempDir(), name) // a release has the program in a folder with the name of the file
	if err := os.Mkdir(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	copyFile(t, build(t, "v0.0.1"), filepath.Join(folder, "besfort.exe"))
	typed(`Compress-Archive "` + folder + `" "` + folder + `.zip"`)
	other := newPerson(t, otherPerson)
	install := func() {
		t.Helper()
		typed(strings.Replace(first[0], download, `"`+folder+`.zip"`, 1))
		asPerson(t, other, func() { // it could be a copy of what a link in the downloads led to
			if f, err := os.Open(filepath.Join(programs, "new", "new.zip")); !errors.Is(err, fs.ErrPermission) {
				t.Errorf("another person can open the copy, or: %v", err)
				_ = f.Close()
			}
		})
		if out := typed(first[1]); !strings.Contains(out, "besfort v0.0.1 ") {
			t.Fatalf("the program does not say its version: %s", out)
		}
	}
	install()
	const editor = "notepad C:\\ProgramData\\Besfort\\relay\\config.json\n"
	if !strings.HasSuffix(first[2], editor) {
		t.Fatalf("the guide opens the config in another way: %s", first[2])
	}
	typed(strings.TrimSuffix(first[2], editor))
	device, pin := simulatedFortiGate(t)
	text, err := json.Marshal(map[string]any{"fortigate": []map[string]string{{"name": "fw1", "url": device, "vdom": "root", "credential": "dpapi:fortigate-fw1", "pin_sha256": pin}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(relay, "config.json"), text, 0o600); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(first[3]), "\n")
	if len(lines) != 3 || lines[1] != `.\besfort.exe secret set dpapi:fortigate-fw1` || lines[2] != `.\besfort.exe check` {
		t.Fatalf("the guide stores the key in another way: %q", lines)
	}
	set := exec.Command(program, "secret", "set", "dpapi:fortigate-fw1")
	set.Stdin = strings.NewReader(serviceToken + "\n")
	if out, err := set.CombinedOutput(); err != nil {
		t.Fatalf("store the key: %v\n%s", err, out)
	}
	if out, err := exec.Command(program, "check").CombinedOutput(); err != nil || !strings.Contains(string(out), "fw1: ok") {
		t.Fatalf("check: %v\n%s", err, out)
	}

	// Steps 2 and 3, for a person who is no Administrator. A command of this person can't make the folder before, or a
	// link in its place. Both need the same right.
	const person = "besfort-asks"
	asks := newPerson(t, person)
	asPerson(t, asks, func() {
		if err := os.Mkdir(ask, 0o700); !errors.Is(err, fs.ErrPermission) {
			t.Errorf("this person can make %s, or: %v", ask, err)
		}
	})
	rights := guide(t, page, "## 2. Who may ask", 2)[0]
	if strings.Count(rights, `"WHOAMI"`) != 1 {
		t.Fatalf("the guide names the person in another way: %s", rights)
	}
	typed(strings.Replace(rights, "WHOAMI", os.Getenv("COMPUTERNAME")+`\`+person, 1))
	typed(guide(t, page, "## 3. Start the relay", 1)[0])
	listens := func() {
		t.Helper()
		if err := eventually(func() error {
			c, err := net.Dial("unix", socket)
			if err == nil {
				err = c.Close()
			}
			return err
		}); err != nil {
			t.Fatalf("nobody listens: %v", err)
		}
	}
	listens()

	// This person gets answers, but can't get at the key, the config, the record or the socket itself.
	asPerson(t, asks, func() {
		c, err := net.Dial("unix", socket)
		if err != nil {
			t.Errorf("who may ask can't: %v", err)
			return
		}
		defer c.Close()
		cs, err := mcp.NewClient(&mcp.Implementation{Name: "person", Version: "1"}, nil).Connect(t.Context(), &mcp.IOTransport{Reader: c, Writer: c}, nil)
		if err != nil {
			t.Error(err)
			return
		}
		defer cs.Close()
		if res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "list_vpn_tunnels"}); err != nil || res.IsError {
			t.Errorf("call: %v, %+v", err, res)
		}
		for _, name := range []string{"config.json", "audit.jsonl", "mcp.log"} {
			if f, err := os.Open(filepath.Join(relay, name)); !errors.Is(err, fs.ErrPermission) {
				t.Errorf("this person can read %s, or: %v", name, err)
				_ = f.Close()
			}
		}
		if _, err := os.ReadDir(relay); !errors.Is(err, fs.ErrPermission) {
			t.Errorf("this person can look into the folder with the key, or: %v", err)
		}
		for _, path := range []string{filepath.Join(ask, "new"), filepath.Join(relay, "new"), filepath.Join(programs, "version.dll")} {
			if f, err := os.Create(path); !errors.Is(err, fs.ErrPermission) {
				t.Errorf("this person can make %s, or: %v", path, err)
				_ = f.Close()
			}
		}
		if err := os.Remove(socket); !errors.Is(err, fs.ErrPermission) {
			t.Errorf("this person can take the socket away, or: %v", err)
		}
	})
	asPerson(t, other, func() {
		if err := cmdSocket(t.Context(), socket, strings.NewReader(""), io.Discard); err == nil || !strings.Contains(err.Error(), "this user may not ask the relay") {
			t.Errorf("another person gets to the socket, or: %v", err)
		}
	})

	// The program between, as an AI client starts it, also when the relay ended without a word before.
	client := func() {
		t.Helper()
		cs, err := mcp.NewClient(&mcp.Implementation{Name: "through", Version: "1"}, nil).Connect(t.Context(),
			&mcp.CommandTransport{Command: exec.Command(program, "mcp", "--socket", socket)}, nil)
		if err != nil {
			t.Fatalf("connect: %v", err)
		}
		defer cs.Close()
		res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "list_vpn_tunnels"})
		if err != nil || res.IsError || !strings.Contains(res.Content[0].(*mcp.TextContent).Text, "to_datacenter") {
			t.Fatalf("call: %v, %+v", err, res)
		}
	}
	client()
	// What an AI client that is a script gets from the line of step 4, as npm installs it.
	add := guide(t, page, "## 4. The AI client", 1)[0]
	script := filepath.Join(t.TempDir(), "claude.ps1")
	if err := os.WriteFile(script, []byte("$args -join '|'"), 0o600); err != nil {
		t.Fatal(err)
	}
	if want, out := "mcp|add|--scope|user|besfort|--|"+program+"|mcp|--socket|"+socket, typed("& '"+script+"' "+strings.TrimPrefix(add, "claude ")); !strings.EqualFold(strings.TrimSpace(out), want) {
		t.Errorf("a client that is a script gets %q, want %q", out, want)
	}
	owner := typed(`Get-CimInstance Win32_Process -Filter "Name='besfort.exe'" | Where-Object CommandLine -like "*--listen*" | Invoke-CimMethod -MethodName GetOwner | ForEach-Object { $_.User }`)
	if strings.TrimSpace(owner) != "SYSTEM" {
		t.Errorf("the relay runs as %q", owner)
	}

	// An update with the relay running, the way back, and a new start after each.
	again := guide(t, page, "## After a change", 1)[0]
	install()
	typed(again)
	listens()
	client()
	typed(guide(t, page, "## Update", 1)[0])
	typed(again)
	listens()
	client()
	if out := everything(t, relay); strings.Contains(out, serviceToken) {
		t.Error("the key of the device is in a file as it is")
	}

	// A folder that everybody can open is none for a socket.
	open := t.TempDir()
	typed(`icacls "` + open + `" /grant "*S-1-5-32-545:(RX)"`)
	if out, err := exec.Command(program, "mcp", "--listen", filepath.Join(open, "s")).CombinedOutput(); err == nil || !strings.Contains(string(out), "others on this computer could ask") {
		t.Errorf("a folder for everybody: %v %s", err, out)
	}

	remove := guide(t, page, "## Remove it", 3)
	typed(remove[1])
	typed(remove[2])
	for _, path := range []string{programs, data} {
		if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s stays: %v", path, err)
		}
	}
	if out := typed(`(` + task + ` | Measure-Object).Count`); strings.TrimSpace(out) != "0" {
		t.Errorf("the task stays: %s", out)
	}
}

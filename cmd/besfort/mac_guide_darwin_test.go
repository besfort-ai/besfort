// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// TestMacGuide runs the commands of docs/mac-ai-client.md, up to removing everything. The relay runs as a user of its own,
// a client gets answers, and whoever runs the client can open neither key nor config. It makes a user and a service, so it
// runs only on GitHub's computers, which are gone afterwards.
func TestMacGuide(t *testing.T) {
	if os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" || testing.Short() {
		t.Skip("it makes a user and a service on this Mac")
	}
	page, err := os.ReadFile("../../docs/mac-ai-client.md")
	if err != nil {
		t.Fatal(err)
	}
	sh := func(script string) string {
		t.Helper()
		cmd := exec.Command("zsh", "-e", "-c", script)
		cmd.Dir = "../.."
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s\n%v\n%s", script, err, out)
		}
		return string(out)
	}
	const folder, program = "/Library/Besfort", "/Library/Besfort/besfort"
	// The simulated FortiGate answers on this computer. The config is the one that the other tests have.
	b, err := os.ReadFile(labConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(t.TempDir(), "config.json")
	text := strings.Replace(string(b), "env:BESFORT_LAB_TOKEN", "file:fortigate-fw1", 1)
	if err := os.WriteFile(cfg, []byte(strings.Replace(text, "{", `{"audit_file":"`+folder+`/record/audit.jsonl",`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	// The download, as a release has it: the program is in a folder with the name of the file.
	downloads := t.TempDir()
	const name = "besfort-v0.0.1-macos-test"
	sh("mkdir " + downloads + "/" + name + " && go build -o " + downloads + "/" + name + "/besfort ./cmd/besfort && cp LICENSE " + downloads + "/" + name +
		" && tar -czf " + downloads + "/" + name + ".tar.gz -C " + downloads + " " + name)
	home := sh("ls -ldeO@ /var/empty")

	// What a person does by hand, and the file that is on GitHub only with the next version of the page.
	instead := strings.NewReplacer("sudo nano "+folder+"/private/config.json", "sudo sh -c 'cat "+cfg+" > "+folder+"/private/config.json'",
		"read -rs KEY\n", "KEY=lab-token\n", "~/Downloads/FILE", downloads+"/"+name+".tar.gz",
		"sudo curl -fo /Library/LaunchDaemons/ai.besfort.mcp.plist https://raw.githubusercontent.com/besfort-ai/besfort/main/service/ai.besfort.mcp.plist",
		"sudo cp service/ai.besfort.mcp.plist /Library/LaunchDaemons/ai.besfort.mcp.plist", "sudo ", "sudo -n ")
	var checked, asked, removed bool
	var copies, starts string // the block that copies the download, and that of step 3
	for _, m := range regexp.MustCompile("(?s)```sh\n(.*?)```").FindAllStringSubmatch(string(page), -1) {
		script := m[1]
		switch {
		case strings.HasPrefix(script, "id "): // says "no such user" and ends with an error, as it should
			continue
		case strings.Contains(script, "claude mcp remove"):
			askThroughTheSocket(t, program, folder)
			// A link in the downloads that leads to the key, before an update.
			download := downloads + "/" + name + ".tar.gz"
			sh("mv " + download + " " + download + ".kept && ln -s " + folder + "/private/keys/fortigate-fw1 " + download)
			_ = exec.Command("zsh", "-c", instead.Replace(copies)).Run()
			if b, err := os.ReadFile(folder + "/new.tar.gz"); err != nil || len(b) != 0 {
				t.Errorf("a link to the key: %d bytes are in the open folder, %v", len(b), err)
			}
			sh("sudo -n rm " + folder + "/new.tar.gz && mv -f " + download + ".kept " + download)
			// As the table says: off, and step 3 once more, with the old socket still there.
			sh("sudo -n launchctl bootout system/ai.besfort.mcp")
			sh(instead.Replace(starts))
			askThroughTheSocket(t, program, folder)
			asked = true
			continue
		case strings.Contains(script, "claude mcp add"):
			continue
		}
		if strings.Contains(script, "~/Downloads/") {
			copies = script
		}
		if strings.Contains(script, "launchctl bootstrap") {
			starts = script
		}
		out := sh(instead.Replace(script))
		checked = checked || strings.Contains(script, " check\n") && strings.Contains(out, "lab: ok, FGT-LAB")
		removed = removed || strings.Contains(script, "-deleteUser")
	}
	if !checked || !asked || !removed {
		t.Errorf("checked %v, asked %v, removed %v", checked, asked, removed)
	}
	for _, path := range []string{folder, "/Library/LaunchDaemons/ai.besfort.mcp.plist", "/var/run/besfort-mcp.sock"} {
		if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s is still there: %v", path, err)
		}
	}
	if now := sh("ls -ldeO@ /var/empty"); now != home {
		t.Errorf("the home of many accounts of macOS changed: %s, before %s", now, home)
	}
	if out, err := exec.Command("id", "_besfort").CombinedOutput(); err == nil {
		t.Errorf("the user is still there: %s", out)
	}
}

func askThroughTheSocket(t *testing.T, program, folder string) {
	t.Helper()
	for _, path := range []string{"/private/config.json", "/private/keys/fortigate-fw1", "/record/audit.jsonl", "/record/relay.log"} {
		if _, err := os.ReadFile(folder + path); !errors.Is(err, fs.ErrPermission) {
			t.Errorf("this user can read %s: %v", path, err)
		}
	}
	for _, path := range []string{"/new", "/private/new", "/private/keys/new", "/record/new", "/besfort", "/../LaunchDaemons/ai.besfort.mcp.plist"} {
		if err := os.WriteFile(folder+path, nil, 0o600); !errors.Is(err, fs.ErrPermission) {
			t.Errorf("this user can write %s: %v", path, err)
		}
	}
	for range 3 { // at the same time
		client := exec.Command(program, "mcp", "--socket", "/var/run/besfort-mcp.sock")
		var said bytes.Buffer
		client.Stderr = &said
		cs, err := mcp.NewClient(&mcp.Implementation{Name: "through", Version: "1"}, nil).Connect(t.Context(), &mcp.CommandTransport{Command: client}, nil)
		if err != nil {
			log, _ := exec.Command("sudo", "-n", "tail", "-n", "5", folder+"/record/relay.log").CombinedOutput()
			t.Fatalf("connect: %v\n%s\nits log: %s", err, said.String(), log)
		}
		defer cs.Close()
		res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "list_vpn_tunnels"})
		if err != nil || res.IsError || !strings.Contains(res.Content[0].(*mcp.TextContent).Text, "to_datacenter") {
			t.Fatalf("call: %v, %+v", err, res)
		}
	}
	// The relays run as their own user, not as root.
	processes, err := exec.Command("ps", "-axo", "user=,command=").Output()
	if err != nil {
		t.Fatal(err)
	}
	relays := 0
	for line := range strings.Lines(string(processes)) {
		user, command, _ := strings.Cut(strings.TrimSpace(line), " ")
		if strings.HasPrefix(strings.TrimSpace(command), folder+"/besfort --config") {
			relays++
			if user != "_besfort" {
				t.Errorf("a relay runs as %s", user)
			}
		}
	}
	if relays != 3 {
		t.Errorf("%d relays, want one for each of the three clients", relays)
	}
	// Nobody can sign in as this user, as with a user of macOS itself. An empty password is what sysadminctl gives.
	for _, user := range []string{"_www", "_besfort"} {
		for _, password := range []string{"", "*", "wrong"} {
			if out, err := exec.Command("dscl", ".", "-authonly", user, password).CombinedOutput(); err == nil || !strings.Contains(string(out), "eDSAuthMethodNotSupported") {
				t.Errorf("sign in as %s with %q: %v %s", user, password, err, out)
			}
		}
	}
	// Another user gets nothing from the socket.
	if out, err := exec.Command("sudo", "-n", "-u", "nobody", program, "mcp", "--socket", "/var/run/besfort-mcp.sock").CombinedOutput(); err == nil || !strings.Contains(string(out), "may not ask the relay") {
		t.Errorf("another user: %v %s", err, out)
	}
	if out, err := exec.Command("sudo", "-n", folder+"/besfort", "--config", folder+"/private/config.json", "audit", "verify").CombinedOutput(); err != nil {
		t.Errorf("the record: %v %s", err, out)
	}
}

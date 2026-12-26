// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// listen is the socket that systemd opens. Each connection goes to answer.
func listen(t *testing.T, answer func(*net.UnixConn)) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "s") // short: the path of a socket has little room
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "s")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); answer(c.(*net.UnixConn)) }()
		}
	}()
	return path
}

// An AI client gets its answers through the socket although it has neither config nor key, and what
// it asked stands in the record of the relay behind it.
func TestMCPThroughASocket(t *testing.T) {
	cfg := labConfig(t)
	ended := make(chan error, 1)
	path := listen(t, func(c *net.UnixConn) {
		relay := exec.Command(os.Args[0], "--config", cfg, "mcp")
		relay.Env = append(os.Environ(), "BESFORT_RELAY_RUN_MAIN=1")
		relay.Stdin, relay.Stdout = c, c
		ended <- relay.Run()
	})
	client := exec.Command(os.Args[0], "--config", filepath.Join(t.TempDir(), "none.json"), "mcp", "--socket", path)
	client.Env = append(os.Environ(), "BESFORT_RELAY_RUN_MAIN=1", "BESFORT_LAB_TOKEN=")
	var stderr bytes.Buffer
	client.Stderr = &stderr
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "through", Version: "1"}, nil).Connect(t.Context(), &mcp.CommandTransport{Command: client}, nil)
	if err != nil {
		t.Fatalf("connect: %v\n%s", err, stderr.String())
	}
	res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "list_vpn_tunnels"})
	if err != nil || res.IsError || !strings.Contains(res.Content[0].(*mcp.TextContent).Text, "to_datacenter") {
		t.Fatalf("call: %v, %+v", err, res)
	}
	if err := cs.Close(); err != nil {
		t.Errorf("close: %v\n%s", err, stderr.String())
	}
	select { // it stops when the client goes
	case err := <-ended:
		if err != nil {
			t.Errorf("the relay behind the socket: %v", err)
		}
	case <-time.After(time.Minute):
		t.Fatal("the relay behind the socket still runs")
	}
	if e := onlyEvent(t, filepath.Join(filepath.Dir(cfg), "audit.jsonl")); e.Tool != "list_vpn_tunnels" || !strings.Contains(e.Client, "through") {
		t.Errorf("the record: %+v", e)
	}
}

// Every byte arrives as the relay sent it. The messages are for a program, so nothing is made readable for a
// terminal on the way, also not where a long answer is cut in the middle of a letter.
func TestSocketChangesNothing(t *testing.T) {
	want := strings.Repeat("Zürich 東京 \x1b[31m \u202e \x00", 20_000)
	path := listen(t, func(c *net.UnixConn) {
		_, _ = io.WriteString(c, want[:70_001])
		_, _ = io.WriteString(c, want[70_001:])
	})
	var out, errOut bytes.Buffer
	run([]string{"mcp", "--socket", path}, strings.NewReader(""), &out, &errOut)
	if out.String() != want {
		t.Errorf("%d bytes arrived of %d, or others: %s", out.Len(), len(want), errOut.String())
	}
}

// Whoever stops the program ends the relay behind the socket with it.
func TestSocketStops(t *testing.T) {
	ctx, stop := context.WithCancel(t.Context())
	path := listen(t, func(c *net.UnixConn) {
		_, _ = io.ReadFull(c, make([]byte, 1)) // only then the program is surely through with connecting
		stop()
		_, _ = io.ReadAll(c)
	})
	still, end := io.Pipe() // a client that says one thing and then waits
	defer end.Close()
	done := make(chan error, 1)
	go func() { done <- cmdSocket(ctx, path, still, io.Discard) }()
	_, _ = io.WriteString(end, "{")
	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(time.Minute):
		t.Error("it still runs")
	}
}

// A client shows its person only what the relay writes to stderr, so each way to fail says what to look at.
func TestSocketThatDoesNotAnswer(t *testing.T) {
	silent := listen(t, func(c *net.UnixConn) {})
	half := listen(t, func(c *net.UnixConn) { _, _ = io.WriteString(c, "{}\n") })
	closed := filepath.Join(t.TempDir(), "s")
	if err := os.WriteFile(closed, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		silent:                             "stopped before it said anything",
		half:                               "error: the relay stopped. Why",
		filepath.Join(t.TempDir(), "none"): "no relay listens at",
	}
	if runtime.GOOS != "windows" {
		cases[closed] = "no relay listens at"
	}
	for path, want := range cases {
		keep, w := io.Pipe() // a client that stays
		var out, errOut bytes.Buffer
		code := run([]string{"mcp", "--socket", path}, keep, &out, &errOut)
		_ = w.Close()
		if code != 1 || !strings.Contains(errOut.String(), want) {
			t.Errorf("%s: %d %s, want %s", path, code, errOut.String(), want)
		}
	}
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		return // root may ask everywhere
	}
	mine := listen(t, func(c *net.UnixConn) {})
	if err := os.Chmod(mine, 0); err != nil {
		t.Fatal(err)
	}
	if _, errOut, code := runCLI(t, "mcp", "--socket", mine); code != 1 || !strings.Contains(errOut, "may not ask the relay") {
		t.Errorf("%d %s", code, errOut)
	}
}

// The relay hears that its client is gone, and what it still says arrives.
func TestSocketAfterTheLastQuestion(t *testing.T) {
	path := listen(t, func(c *net.UnixConn) {
		b, _ := io.ReadAll(c)
		_, _ = c.Write(append(b, "last\n"...))
	})
	var out, errOut bytes.Buffer
	if code := run([]string{"mcp", "--socket", path}, strings.NewReader("first\n"), &out, &errOut); code != 0 || out.String() != "first\nlast\n" {
		t.Errorf("%d %q %s", code, out.String(), errOut.String())
	}
}

func TestArgumentsOfMCP(t *testing.T) {
	for _, args := range []string{"mcp x", "mcp --socket", "mcp --socket=", "mcp --socket a b", "mcp --config x"} {
		if out, errOut, code := runCLI(t, strings.Fields(args)...); code != 2 || out != "" || errOut == "" {
			t.Errorf("%s: %d %s %s", args, code, out, errOut)
		}
	}
}

// Both services keep the relay equally far from the rest of the computer. Only their beginnings differ.
func TestServicesAreEquallyClosed(t *testing.T) {
	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join("..", "..", "service", name))
		if err != nil {
			t.Fatal(err)
		}
		return strings.ReplaceAll(string(b), "\r\n", "\n")
	}
	server, client := read("besfort.service"), read("besfort-mcp@.service")
	_, closed, ok := strings.Cut(server, "CapabilityBoundingSet=")
	closed, _, ok2 := strings.Cut(closed, "\n\n[Install]")
	if !ok || !ok2 || strings.Count(closed, "\n") < 20 || !strings.HasSuffix(client, "\nCapabilityBoundingSet="+closed+"\n") {
		t.Errorf("not the same:\n%s\n%s", closed, client)
	}
	for _, line := range []string{"User=besfort", "Group=besfort", "StateDirectory=besfort", "StateDirectoryMode=0700", "UMask=0077"} {
		if !strings.Contains(client, "\n"+line+"\n") || !strings.Contains(server, "\n"+line+"\n") {
			t.Errorf("%s is missing", line)
		}
	}
	if socket := read("besfort-mcp.socket"); !strings.Contains(socket, "\nSocketMode=0600\n") || strings.Contains(socket, "\nSocketUser=") {
		t.Errorf("who may ask is open from the start:\n%s", socket)
	}
}

// On a Mac too, only root and the relay's own user get to the key, and nobody may ask before the guide says who.
// TestMacGuide runs all of it, but only on a Mac of GitHub.
func TestMacServiceIsClosed(t *testing.T) {
	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join("..", "..", name))
		if err != nil {
			t.Fatal(err)
		}
		return strings.ReplaceAll(string(b), "\r\n", "\n")
	}
	plist := strings.Join(strings.Fields(read("service/ai.besfort.mcp.plist")), "")
	for _, want := range []string{"<key>UserName</key><string>_besfort</string>", "<key>SockPathOwner</key><integer>0</integer>", "<key>SockPathMode</key><integer>384</integer>",
		"<key>Umask</key><integer>63</integer>", "<array><string>/Library/Besfort/besfort</string><string>--config</string><string>/Library/Besfort/private/config.json</string><string>mcp</string></array>"} {
		if strings.Count(plist, want) != 1 {
			t.Errorf("the file for launchd without %s", want)
		}
	}
	guide := read("docs/mac-ai-client.md")
	for _, want := range []string{"sudo chown -R root:wheel /Library/Besfort", "sudo chmod 755 /Library/Besfort /Library/Besfort/private/keys", "sudo chmod 700 /Library/Besfort/private /Library/Besfort/record",
		"sudo dscl . -delete /Users/_besfort AuthenticationAuthority", `sudo dscl . -create /Users/_besfort Password "*"`,
		`sudo chmod +a "_besfort allow search" /Library/Besfort/private`, "sudo chown _besfort /Library/Besfort/record",
		"sudo install -m 755 -o root -g wheel /Library/Besfort/new/besfort /Library/Besfort/besfort"} {
		if strings.Count(guide, "\n"+want+"\n") != 1 {
			t.Errorf("the guide without the line %s", want)
		}
	}
	for line := range strings.Lines(guide) {
		if strings.HasPrefix(line, "sudo ") && strings.Contains(line, "/usr/local/") {
			t.Errorf("root takes something from where a person can write: %s", line)
		}
	}
	// Root never opens what a person can swap for a link to the key, and the folder is closed before the key is in it.
	const download = "cat ~/Downloads/FILE | sudo tee /Library/Besfort/new.tar.gz > /dev/null"
	if strings.Count(guide, "Downloads/") != 1 || !strings.Contains(guide, "\n"+download+"\n") {
		t.Errorf("the guide touches the downloads in another way than %s", download)
	}
	closes, key := strings.Index(guide, "\nsudo chmod 700 /Library/Besfort/private"), strings.Index(guide, "keys/fortigate-fw1\n")
	if closes < 0 || key < closes {
		t.Errorf("the key comes at %d, before the folder is closed at %d", key, closes)
	}
	if n := strings.Count(guide, "sudo chmod "); n != 4 {
		t.Errorf("%d lines change rights, want the three above and the one of the file for launchd", n)
	}
}

// The messages name what is there on this system, with the names that its files and its guide have.
func TestWhereToLook(t *testing.T) {
	for system, files := range map[string][]string{"linux": {"../../docs/linux-ai-client.md"}, "windows": {"../../docs/windows-ai-client.md"}, "darwin": {"../../docs/mac-ai-client.md", "../../service/ai.besfort.mcp.plist"}} {
		var all string
		for _, name := range files {
			b, err := os.ReadFile(name)
			if err != nil {
				t.Fatal(err)
			}
			all += string(b)
		}
		look := whereToLook(system)
		_, on, _ := strings.Cut(look.on, "? ")
		_, why, _ := strings.Cut(look.why, "Why: ")
		who, _, _ := strings.Cut(look.who, " ")
		for _, part := range []string{on, why, strings.TrimSuffix(who, "=")} {
			if part == "" || !strings.Contains(all, part) {
				t.Errorf("%s: %q is not in its guide", system, part)
			}
		}
	}
}

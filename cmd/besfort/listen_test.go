// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// guarded is a text that one side writes while the other one reads it.
type guarded struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (g *guarded) Write(b []byte) (int, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.b.Write(b)
}

func (g *guarded) String() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.b.String()
}

// shortDir is a closed folder with a short name, because the path of a socket has little room.
func shortDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "s")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// waitFor waits until a relay listens at path.
func waitFor(t *testing.T, path string, said fmt.Stringer) {
	t.Helper()
	for start := time.Now(); ; time.Sleep(20 * time.Millisecond) {
		c, err := net.Dial("unix", path)
		if err == nil {
			_ = c.Close()
			return
		}
		if time.Since(start) > time.Minute {
			t.Fatalf("it does not listen: %v\n%s", err, said)
		}
	}
}

// listening is a relay that listens at path, as a program of its own.
func listening(t *testing.T, cfg, path string) *exec.Cmd {
	t.Helper()
	relay := exec.Command(os.Args[0], "--config", cfg, "mcp", "--listen", path)
	relay.Env = append(os.Environ(), "BESFORT_RELAY_RUN_MAIN=1")
	said := &guarded{}
	relay.Stderr = said
	if err := relay.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = relay.Process.Kill(); _ = relay.Wait() })
	waitFor(t, path, said)
	return relay
}

// through is an AI client that asks the relay at path.
func through(t *testing.T, path string) (*mcp.ClientSession, error) {
	t.Helper()
	client := exec.Command(os.Args[0], "--config", filepath.Join(t.TempDir(), "none.json"), "mcp", "--socket", path)
	client.Env = append(os.Environ(), "BESFORT_RELAY_RUN_MAIN=1", "BESFORT_LAB_TOKEN=")
	return mcp.NewClient(&mcp.Implementation{Name: "through", Version: "1"}, nil).Connect(t.Context(), &mcp.CommandTransport{Command: client}, nil)
}

// One relay answers several clients at the same time. One more than it takes is sent away, and gets in when another one
// goes. A client that goes ends nothing for the others.
func TestListenForManyClients(t *testing.T) {
	path := filepath.Join(shortDir(t), "s")
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	var said guarded
	ended := make(chan error, 1)
	cfg := labConfig(t)
	edit(t, cfg, `{"fortigate"`, `{"calls_per_minute":600,"fortigate"`) // or most calls below wait for their turn
	go func() { ended <- cmdMCP(ctx, cfg, path, &said) }()
	waitFor(t, path, &said)
	var clients []*mcp.ClientSession
	ask := func(cs *mcp.ClientSession) {
		t.Helper()
		res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "list_vpn_tunnels"})
		if err != nil || res.IsError || !strings.Contains(res.Content[0].(*mcp.TextContent).Text, "to_datacenter") {
			t.Fatalf("call: %v, %+v", err, res)
		}
	}
	for range maxClients {
		cs, err := through(t, path)
		if err != nil {
			t.Fatal(err)
		}
		clients = append(clients, cs)
		ask(cs)
	}
	if cs, err := through(t, path); err == nil {
		_ = cs.Close()
		t.Error("one client too many got in")
	}
	// Whoever may ask can try without end, but that must not fill the disk.
	for range 200 {
		c, err := net.Dial("unix", path)
		if err != nil {
			continue
		}
		_, _ = c.Read(make([]byte, 1)) // until the relay closes it
		_ = c.Close()
	}
	if n := strings.Count(said.String(), "a client was sent away"); n != 1 {
		t.Errorf("%d lines about clients that were sent away, want 1", n)
	}
	if err := clients[0].Close(); err != nil {
		t.Error(err)
	}
	ask(clients[1])
	for start := time.Now(); ; time.Sleep(50 * time.Millisecond) { // the relay may still be busy with the one that left
		cs, err := through(t, path)
		if err == nil {
			ask(cs)
			break
		}
		if time.Since(start) > time.Minute {
			t.Fatal("no place after a client left:", err)
		}
	}
	stop() // with clients that are still there
	select {
	case err := <-ended:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(time.Minute):
		t.Fatal("it still runs")
	}
	if !strings.Contains(said.String(), "a client was sent away") {
		t.Errorf("the relay said: %s", &said)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Errorf("the socket is still there: %v", err)
	}
}

// The library puts what a client sent into its error. Neither one long text nor many clients may fill the disk.
func TestListenKeepsItsLogShort(t *testing.T) {
	path := filepath.Join(shortDir(t), "s")
	ctx, stop := context.WithCancel(t.Context())
	var said guarded
	ended, cfg := make(chan error, 1), labConfig(t)
	go func() { ended <- cmdMCP(ctx, cfg, path, &said) }()
	waitFor(t, path, &said)
	for range maxClients - 1 { // there is a place for each, also when the relay is still busy with the one before
		c, err := net.Dial("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.WriteString(c, `{"jsonrpc":"`+strings.Repeat("9", 100_000)+`"}`+"\n")
		_, _ = io.Copy(io.Discard, c) // until the relay closes it
		_ = c.Close()
	}
	stop()
	if err := <-ended; err != nil {
		t.Error(err)
	}
	if s := said.String(); strings.Count(s, "a client is gone") != 1 || strings.Contains(s, "sent away") || len(s) > 4000 {
		t.Errorf("%d lines about clients that are gone, want 1, and %d bytes in all: %.500s", strings.Count(s, "a client is gone"), len(s), s)
	}
}

// A relay that was killed leaves its socket behind. The next one takes the place, but never that of one that runs, and
// never that of another file.
func TestListenAfterACrash(t *testing.T) {
	cfg, dir := labConfig(t), shortDir(t)
	path := filepath.Join(dir, "s")
	first := listening(t, cfg, path)
	if err := func() error { l, err := listenAt(t.Context(), path); closeIt(l); return err }(); err == nil || !strings.Contains(err.Error(), "another relay listens") {
		t.Errorf("beside one that runs: %v", err)
	}
	_ = first.Process.Kill()
	for start := time.Now(); time.Since(start) < time.Minute; time.Sleep(10 * time.Millisecond) {
		c, err := net.Dial("unix", path)
		if err != nil {
			break
		}
		_ = c.Close()
	}
	if _, err := os.Lstat(path); err != nil {
		t.Fatalf("the trial needs the old socket: %v", err)
	}
	listening(t, cfg, path)

	file := filepath.Join(dir, "notes")
	if err := os.WriteFile(file, []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	l, err := listenAt(t.Context(), file)
	closeIt(l)
	if b, _ := os.ReadFile(file); err == nil || !strings.Contains(err.Error(), "is no socket") || string(b) != "mine" {
		t.Errorf("another file: %v, %q", err, b)
	}
}

// Only a socket that surely nobody listens at goes away. Here the question ends before there is an answer.
func TestListenKeepsWhatItCannotAsk(t *testing.T) {
	path := filepath.Join(shortDir(t), "s")
	other, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	ctx, stop := context.WithCancel(t.Context())
	stop()
	l, err := listenAt(ctx, path)
	closeIt(l)
	if err == nil {
		t.Error("it took the place of another relay")
	}
	if c, err := net.Dial("unix", path); err != nil {
		t.Errorf("the other relay lost its socket: %v", err)
	} else {
		_ = c.Close()
	}
}

// One message in a minute, and the next one says how many there were in between.
func TestSeldom(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var s seldom
		var said []int
		message := func(left int) { said = append(said, left) }
		for range 3 * 60 * 10 {
			s.say(message)
			time.Sleep(100 * time.Millisecond)
		}
		if want := []int{0, 599, 599}; !slices.Equal(said, want) {
			t.Errorf("messages %v, want %v", said, want)
		}
	})
}

func closeIt(l net.Listener) {
	if l != nil {
		_ = l.Close()
	}
}

// Everybody who gets to the socket can ask, so the relay doesn't listen in an open folder.
func TestListenOnlyInAClosedFolder(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has other rights")
	}
	for mode, fine := range map[os.FileMode]bool{0o700: true, 0o750: true, 0o770: true, 0o701: false, 0o755: false, 0o1777: false} {
		dir := shortDir(t)
		if err := os.Chmod(dir, mode); err != nil {
			t.Fatal(err)
		}
		l, err := listenAt(context.Background(), filepath.Join(dir, "s"))
		if info, e := os.Lstat(filepath.Join(dir, "s")); fine && (e != nil || info.Mode().Perm() != 0o600) {
			t.Errorf("%o: the socket itself: %v %v", mode, info, e)
		}
		closeIt(l)
		if !fine { // one that was there stays, too
			old, e := net.Listen("unix", filepath.Join(dir, "s"))
			if e != nil {
				t.Fatal(e)
			}
			old.(*net.UnixListener).SetUnlinkOnClose(false)
			closeIt(old)
			again, e := listenAt(context.Background(), filepath.Join(dir, "s"))
			closeIt(again)
			if _, gone := os.Lstat(filepath.Join(dir, "s")); e == nil || gone != nil {
				t.Errorf("%o: refused, but the old socket is gone: %v, %v", mode, e, gone)
			}
		}
		if (err == nil) != fine || err != nil && !strings.Contains(err.Error(), "everybody on this computer can open the folder") {
			t.Errorf("%o: %v", mode, err)
		}
	}
}

// Both ways at once would mean nothing.
func TestSocketOrListen(t *testing.T) {
	for _, args := range [][]string{{"--socket", "a", "--listen", "b"}, {"--listen"}, {"--listen", ""}, {"--listen", "a", "b"}, {"--log"}, {"--socket", "a", "--log"}} {
		var out, errOut bytes.Buffer
		if code := run(append([]string{"mcp"}, args...), strings.NewReader(""), &out, &errOut); code != 2 || !strings.Contains(errOut.String(), "--socket PATH, or --listen PATH") {
			t.Errorf("%v: %d %s", args, code, errOut.String())
		}
	}
}

// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"maps"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/connectors/entra"
	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/config"
	"github.com/besfort-ai/besfort/internal/secrets"
	"github.com/besfort-ai/besfort/mock/fortios"
	"github.com/besfort-ai/besfort/pkg/link"
)

// folderStore stands in for the keychain, DPAPI or systemd.
type folderStore string

func (f folderStore) Get(_ context.Context, key string) (string, error) {
	b, err := os.ReadFile(filepath.Join(string(f), key))
	if err != nil {
		return "", secrets.ErrNotFound
	}
	return string(b), nil
}

func (f folderStore) Set(_ context.Context, key, value string) error {
	return os.WriteFile(filepath.Join(string(f), key), []byte(value), 0o600)
}

func (f folderStore) Has(_ context.Context, key string) (bool, error) {
	_, err := os.Stat(filepath.Join(string(f), key))
	return err == nil, nil
}

func (f folderStore) Delete(_ context.Context, key string) error {
	return os.RemoveAll(filepath.Join(string(f), key))
}

// useFolder makes this process, also a started one, keep its keys in a folder.
func useFolder(folder string) {
	openStores = func() *secrets.Resolver {
		r := secrets.NewResolver()
		for _, backend := range []string{"keychain", "dpapi", "systemd"} {
			r.With(backend, folderStore(folder))
		}
		return r
	}
	beat = 100 * time.Millisecond
}

// besfortServer is the real other end of the connection, with one code.
type besfortServer struct {
	t        *testing.T
	url      string
	ca       string // file with its certificate authority
	cfg      string
	keys     string // folder
	conns    chan *link.Conn
	requests atomic.Int32
	slow     atomic.Bool   // the FortiGate lists its VPN tunnels after a minute
	down     atomic.Bool   // the server answers with an error
	asked    chan struct{} // it got a request and is slow
	gone     chan int64    // and the request with this number ended early
	slowOnes atomic.Int64  // how many there were

	mu   sync.Mutex
	code string
	made int // relays
	key  ed25519.PublicKey
	name string
}

func (s *besfortServer) Enroll(_ context.Context, code string, key ed25519.PublicKey, name string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.code == "" || code != s.code {
		return "", link.ErrBadCode
	}
	s.code, s.key, s.name = "", key, name
	s.made++
	return fmt.Sprintf("relay-%d", s.made), nil
}

func (s *besfortServer) Key(context.Context, string) (ed25519.PublicKey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.key == nil {
		return nil, link.ErrUnknownRelay
	}
	return s.key, nil
}

func newBesfortServer(t *testing.T) *besfortServer {
	t.Helper()
	s := &besfortServer{t: t, keys: t.TempDir(), conns: make(chan *link.Conn, 10), code: "good-code", asked: make(chan struct{}, 9), gone: make(chan int64, 9)}
	m, err := fortios.New("lab-token")
	if err != nil {
		t.Fatal(err)
	}
	fortigate := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.slow.Load() || !strings.Contains(r.URL.Path, "/vpn/") { // the relay also asks for the status by itself
			m.ServeHTTP(w, r)
			return
		}
		n := s.slowOnes.Add(1)
		s.asked <- struct{}{}
		select {
		case <-r.Context().Done():
			s.gone <- n
		case <-time.After(time.Minute):
		}
	}))
	fortigate.Config.ErrorLog = log.New(io.Discard, "", 0) // the standard log belongs to the relay
	fortigate.StartTLS()
	t.Cleanup(fortigate.Close)
	s.cfg = writeConfig(t, fortigate, "lab")
	var h http.Handler
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.requests.Add(1)
		if s.down.Load() {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		h.ServeHTTP(w, r)
	}))
	ts.Config.ErrorLog = fortigate.Config.ErrorLog
	ts.StartTLS()
	t.Cleanup(ts.Close)
	s.url = ts.URL
	srv := &link.Server{Address: ts.URL, Directory: s, Connected: func(ctx context.Context, c *link.Conn) { s.conns <- c; <-ctx.Done() }}
	if h, err = srv.Handler(); err != nil {
		t.Fatal(err)
	}
	s.ca = filepath.Join(t.TempDir(), "ca.pem")
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ts.Certificate().Raw})
	ca = append(ca, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("not for the relay")})...)
	if err := os.WriteFile(s.ca, ca, 0o600); err != nil {
		t.Fatal(err)
	}
	before, beatBefore, serviceOnlyBefore := openStores, beat, serviceOnly
	serviceOnly = func() string { return "" }
	useFolder(s.keys)
	t.Cleanup(func() { openStores, beat, serviceOnly = before, beatBefore, serviceOnlyBefore })
	return s
}

func (s *besfortServer) next() *link.Conn {
	s.t.Helper()
	select {
	case c := <-s.conns:
		return c
	case <-time.After(20 * time.Second):
		s.t.Fatal("the relay did not connect")
		return nil
	}
}

// ask calls a tool like the app does for somebody.
func ask(c *link.Conn, ctx context.Context, tool, args string) (link.Result, error) {
	return c.Call(ctx, link.Call{Tool: tool, Args: json.RawMessage(args), Person: link.Party{ID: "p1", Name: "Alice"}, Connection: link.Party{ID: "c1", Name: "Claude"}})
}

// objects asks for the review as the page of a server does, and returns what the findings are about.
func objects(t *testing.T, c *link.Conn) map[string]string {
	t.Helper()
	res, err := c.Call(t.Context(), link.Call{Tool: "review_firewall", Args: json.RawMessage(`{"limit":200}`), Person: link.Party{ID: "p1", Name: "Alice"}, Connection: link.Party{ID: "c1", Name: "Claude"}, Objects: true})
	if err != nil || res.Failed {
		t.Fatalf("a review: %v %+v", err, res)
	}
	var page struct {
		Findings []struct {
			ID      string            `json:"id"`
			Objects map[string]string `json:"objects"`
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(res.Texts[0]), &page); err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, f := range page.Findings {
		for name, mark := range f.Objects {
			out[f.ID+" "+name] = mark
		}
	}
	if len(out) == 0 {
		t.Fatalf("no finding says what it is about: %s", res.Texts[0])
	}
	return out
}

// lines waits for the audit file to have this many lines and returns the last one.
func (s *besfortServer) lines(want int) (last audit.Event) {
	s.t.Helper()
	n := 0
	for end := time.Now().Add(5 * time.Second); n < want && time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		b, _ := os.ReadFile(filepath.Join(filepath.Dir(s.cfg), "audit.jsonl"))
		all := strings.Split(strings.TrimSpace(string(b)), "\n")
		if n = len(all); json.Unmarshal([]byte(all[n-1]), &last) != nil {
			n = 0 // nothing yet, or half a line
		}
	}
	if n != want {
		s.t.Fatalf("%d audit lines, want %d", n, want)
	}
	if last.Person == nil || last.Person.Name != "Alice" || last.Connection == nil || last.Connection.Name != "Claude" {
		s.t.Errorf("the audit line does not say who asked: %+v", last)
	}
	return last
}

// relay is "besfort run" as a program of its own.
type relay struct {
	*exec.Cmd
	out  bytes.Buffer
	done chan int
}

func (s *besfortServer) start(options ...string) *relay {
	s.t.Helper()
	r := &relay{Cmd: exec.Command(os.Args[0], append([]string{"--config", s.cfg, "run"}, options...)...), done: make(chan int, 1)}
	r.Env = append(os.Environ(), "BESFORT_RELAY_RUN_MAIN=1", "BESFORT_TEST_KEYS="+s.keys,
		"BESFORT_TEST_LOG="+filepath.Join(filepath.Dir(s.cfg), "relay.log"))
	r.Stdout, r.Stderr = &r.out, &r.out
	if err := r.Start(); err != nil {
		s.t.Fatal(err)
	}
	state, ended := s.state(), make(chan struct{})
	s.t.Cleanup(func() { // on Windows the status file isn't in the folder of the test
		_ = r.Process.Kill()
		<-ended
		_ = os.Remove(state)
	})
	go func() { _ = r.Wait(); r.done <- r.ProcessState.ExitCode(); close(ended) }()
	return r
}

// state is where the relay with this config keeps its status file, or "" without a connection.
func (s *besfortServer) state() string {
	c, err := loadConnection(s.cfg)
	if err != nil {
		return ""
	}
	cfg, err := config.Load(s.cfg)
	if err != nil {
		return ""
	}
	return statePath(cfg, c.Relay)
}

func (s *besfortServer) wantEnd(r *relay, code int, says string) {
	s.t.Helper()
	select {
	case got := <-r.done:
		if got != code || !strings.Contains(r.out.String(), says) {
			s.t.Errorf("besfort run ended with %d, want %d and %q: %s", got, code, says, r.out.String())
		}
	case <-time.After(20 * time.Second):
		s.t.Fatal("besfort run did not end")
	}
}

func (s *besfortServer) cli(code int, says string, args ...string) {
	s.t.Helper()
	out, errOut, got := runCLI(s.t, append([]string{"--config", s.cfg}, args...)...)
	if got != code || !strings.Contains(out+errOut, says) {
		s.t.Errorf("besfort %s: %d, want %d and %q: %s%s", args[0], got, code, says, out, errOut)
	}
}

// status waits until besfort status says something, because the program writes it down now and then.
func (s *besfortServer) status(code int, says string) {
	s.t.Helper()
	s.waits(code, says, "status")
}

// waits asks again until a command says something. On Windows the relay can't replace its status file while somebody reads it,
// and here a relay without news counts as stopped after 0.3 seconds. So one question alone doesn't tell.
func (s *besfortServer) waits(code int, says, command string) {
	s.t.Helper()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if out, errOut, got := runCLI(s.t, "--config", s.cfg, command); got == code && strings.Contains(out+errOut, says) {
			return
		}
	}
	s.cli(code, says, command)
}

func TestConnectRunDisconnect(t *testing.T) {
	s := newBesfortServer(t)
	s.cli(1, "not connected to a server", "status")
	s.wantEnd(s.start(), 4, "run besfort connect")

	s.cli(0, `as "office"`, "connect", "--name", "office", "--ca-file", s.ca, s.url, "good-code")
	if s.name != "office" {
		t.Errorf("the server knows it as %q", s.name)
	}
	s.cli(1, "already connected", "connect", "--ca-file", s.ca, s.url, "other-code")
	if err := os.WriteFile(s.ca, []byte("somebody changed it"), 0o600); err != nil { // the relay has its own copy
		t.Fatal(err)
	}
	s.cli(1, "not running", "status")
	running := "A relay is running. It read the config when it started"
	if out, _, code := runCLI(t, "--config", s.cfg, "check"); code != 0 || strings.Contains(out, running) {
		t.Errorf("check without a running relay: %d %s", code, out)
	}
	// A note from the future is left from a relay that ended while the clock was wrong.
	later := time.Now().Add(time.Hour)
	if err := os.MkdirAll(filepath.Dir(s.state()), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := replaceFile(s.state(), state{Connected: true, Since: later, Written: later}); err != nil {
		t.Fatal(err)
	}
	s.cli(1, "not running", "status")
	// A person who can't see the service hears that, and not that it isn't running.
	serviceOnly = func() string { return "only the service" }
	s.cli(1, "only the service", "status")
	serviceOnly = func() string { return "" }

	first := s.start()
	c := s.next()
	s.status(0, "Connected since")
	s.status(0, " s ago.")
	s.waits(0, running, "check")
	state := s.state()
	if _, err := os.Stat(state); err != nil {
		t.Errorf("the status file: %v", err)
	}
	if beside := filepath.Dir(state) == filepath.Dir(s.cfg); beside == (runtime.GOOS == "windows") {
		t.Errorf("the status file is in %s, the audit file in %s", filepath.Dir(state), filepath.Dir(s.cfg))
	}
	devices, _ := c.Devices()
	for end := time.Now().Add(10 * time.Second); len(devices) == 0 && time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		devices, _ = c.Devices()
	}
	if len(devices) != 1 || devices[0].Name != "lab" || !devices[0].Reachable {
		t.Errorf("the server hears of these devices: %+v", devices)
	}
	if res, err := ask(c, t.Context(), "list_vpn_tunnels", `{}`); err != nil || res.Failed || !strings.Contains(res.Texts[0], "to_datacenter") {
		t.Errorf("a call: %v %+v", err, res)
	}
	if e := s.lines(1); e.Outcome != audit.OK || e.Tool != "list_vpn_tunnels" {
		t.Errorf("audit line %+v", e)
	}
	// Another command writes to the same audit file in between.
	s.cli(0, "Firewall review", "review")
	if res, err := ask(c, t.Context(), "get_device_status", `{}`); err != nil || res.Failed {
		t.Errorf("a call after the review: %v %+v", err, res)
	}
	// The server can keep a call to some of the devices.
	for name, refused := range map[string]bool{"lab": false, "other": true} {
		res, err := c.Call(t.Context(), link.Call{Tool: "get_device_status", Args: json.RawMessage(`{"device":"lab"}`), Only: []string{name},
			Person: link.Party{ID: "p1", Name: "Alice"}, Connection: link.Party{ID: "c1", Name: "Claude"}})
		if err != nil || res.Failed != refused {
			t.Errorf("a call for %s only: %v %+v", name, err, res)
		}
	}
	before := objects(t, c)
	s.cli(0, "", "audit", "verify")

	s.down.Store(true)
	c.Close()
	s.status(1, "not connected since")
	s.down.Store(false)
	s.next()                       // comes back by itself
	if runtime.GOOS == "windows" { // has no signal that asks a program to stop
		_ = first.Process.Kill()
	} else {
		_ = first.Process.Signal(syscall.SIGTERM)
		s.wantEnd(first, 0, "")
	}
	s.status(1, "not running")

	killed := s.start() // leaves its last state behind
	s.next()
	s.status(0, "Connected since")
	_ = killed.Process.Kill()
	s.status(1, "not running")

	last := s.start("--log")
	c = s.next()
	if res, err := ask(c, t.Context(), "get_device_status", `{}`); err != nil || res.Failed {
		t.Errorf("a call after a restart: %v %+v", err, res)
	}
	// What somebody accepted stays accepted when the relay starts again.
	if after := objects(t, c); !maps.Equal(before, after) {
		t.Errorf("after a restart the findings are about %v, before %v", after, before)
	}
	s.lines(8)
	key, err := os.ReadFile(filepath.Join(s.keys, "besfort-relay"))
	if err != nil {
		t.Fatal(err)
	}
	var files string
	_ = filepath.WalkDir(filepath.Dir(s.cfg), func(path string, d fs.DirEntry, _ error) error {
		if !d.IsDir() {
			b, _ := os.ReadFile(path)
			files += string(b)
		}
		return nil
	})
	s.cli(0, "Disconnected from "+s.url, "disconnect")
	s.wantEnd(last, 1, "was disconnected")
	messages, err := os.ReadFile(filepath.Join(filepath.Dir(s.cfg), "relay.log"))
	for _, want := range []string{"connected to the server", `"msg":"besfort started","version":"` + version + `"`, `"level":"INFO","msg":"the relay ended","why":"this relay was disconnected`} {
		if err != nil || !bytes.Contains(messages, []byte(want)) {
			t.Errorf("relay.log without %q: %v %s", want, err, messages)
		}
	}
	s.cli(1, "not connected to a server", "status")
	if left, _ := os.ReadDir(s.keys); len(left) != 0 {
		t.Error("the relay's key is still there")
	}
	if len(key) < 40 || !strings.Contains(files, "relay-1") || strings.Contains(files+first.out.String()+last.out.String(), string(key)) {
		t.Error("the relay's key is in the log or in a file next to the config")
	}
	if strings.Contains(files, "PRIVATE KEY") {
		t.Error("the relay copied a private key from the file with the certificate")
	}
}

// What the server may not do is refused on the relay, also when the server does not check it.
func TestRunRefusesCalls(t *testing.T) {
	s := newBesfortServer(t)
	b, err := os.ReadFile(s.cfg)
	if err != nil {
		t.Fatal(err)
	}
	limited := strings.Replace(string(b), "{", `{"calls_per_minute":1,`, 1) // the next one would wait for a minute, and that is too long
	if err := os.WriteFile(s.cfg, []byte(limited), 0o600); err != nil {
		t.Fatal(err)
	}
	s.cli(0, "is now known", "connect", "--ca-file", s.ca, s.url, "good-code")
	r := s.start()
	c := s.next()
	c.Tools = append(c.Tools, link.Tool{Name: "delete_firewall_rule", Access: link.ReadOnly})
	_, _ = ask(c, t.Context(), "delete_firewall_rule", `{}`)
	if e := s.lines(1); e.Decision != audit.Denied || e.Tool != "delete_firewall_rule" {
		t.Errorf("a tool that does not exist: %+v", e)
	}
	if res, err := ask(c, t.Context(), "list_firewall_rules", `{"bogus":1}`); err != nil || !res.Failed || s.lines(2).Outcome != audit.Failed {
		t.Errorf("wrong arguments: %v %+v", err, res)
	}
	if res, err := ask(c, t.Context(), "list_devices", `{}`); err != nil || !res.Failed || s.lines(3).Decision != audit.Denied {
		t.Errorf("too many calls: %v %+v", err, res)
	}
	// Of many refused calls the file holds the first 20, and at the end how many more there were.
	for range 20 {
		_, _ = ask(c, t.Context(), "delete_firewall_rule", `{}`)
	}
	s.cli(0, "Disconnected", "disconnect")
	s.wantEnd(r, 1, "was disconnected")
	file, err := os.ReadFile(filepath.Join(filepath.Dir(s.cfg), "audit.jsonl"))
	if n := bytes.Count(file, []byte("\n")); err != nil || n != 22 || !bytes.Contains(file, []byte(`"left_out":2`)) {
		t.Errorf("%d audit lines after many refused calls (%v): %s", n, err, file)
	}
}

// Whoever ends a call is free at once, and the audit line says that they stopped it. One request at most goes on
// to the device, up to its time limit. All others end with their call, and a relay that stops ends every one.
func TestTheEndOfACallReachesTheDevice(t *testing.T) {
	s := newBesfortServer(t)
	s.cli(0, "is now known", "connect", "--ca-file", s.ca, s.url, "good-code")
	r := s.start()
	c := s.next()
	for i, end := range []struct {
		how  string
		do   func(cancel func())
		gone []int64 // the requests that end with it, by their number
	}{
		{"the first cancel", func(cancel func()) { cancel() }, nil},
		{"a second cancel", func(cancel func()) { cancel() }, []int64{2}},
		{"a cut line", func(func()) { c.Close() }, []int64{3}},
		{"a normal stop", func(func()) { _ = r.Process.Signal(syscall.SIGTERM) }, []int64{1, 4}},
	} {
		if end.how == "a normal stop" {
			if runtime.GOOS == "windows" {
				return // has no signal that asks a program to stop
			}
			c = s.next() // the one after the cut line
		}
		// An answer first: after too many questions without one, the relay waits before it asks again.
		s.slow.Store(false)
		if res, err := ask(c, t.Context(), "list_vpn_tunnels", `{}`); err != nil || res.Failed {
			t.Fatalf("before %s: %v %+v", end.how, err, res)
		}
		s.lines(2*i + 1)
		s.slow.Store(true)
		ctx, cancel := context.WithCancel(t.Context())
		go func() { _, _ = ask(c, ctx, "list_vpn_tunnels", `{}`) }()
		select {
		case <-s.asked:
		case <-time.After(10 * time.Second):
			t.Fatal("the device got no request")
		}
		began := time.Now()
		end.do(cancel)
		if e := s.lines(2*i + 2); e.Outcome != audit.Canceled {
			t.Errorf("after %s: %+v", end.how, e)
		}
		var gone []int64
		for range end.gone {
			select {
			case n := <-s.gone:
				gone = append(gone, n)
			case <-time.After(10 * time.Second):
				t.Fatalf("after %s a request to the device goes on, only these ended: %v", end.how, gone)
			}
		}
		if took := time.Since(began); took > 2*time.Second {
			t.Errorf("after %s it took %s until the call and its request ended", end.how, took)
		}
		if slices.Sort(gone); !slices.Equal(gone, end.gone) {
			t.Errorf("after %s the requests %v ended, want %v", end.how, gone, end.gone)
		}
		cancel()
	}
	s.wantEnd(r, 0, "")
}

// Without a place for the audit lines there is no connection.
func TestRunNeedsTheAuditFile(t *testing.T) {
	s := newBesfortServer(t)
	s.cli(0, "is now known", "connect", "--ca-file", s.ca, s.url, "good-code")
	if err := os.Mkdir(filepath.Join(filepath.Dir(s.cfg), "audit.jsonl"), 0o700); err != nil {
		t.Fatal(err)
	}
	before := s.requests.Load()
	s.wantEnd(s.start(), 1, "audit")
	if s.requests.Load() != before {
		t.Error("the relay connected without an audit file")
	}
}

// The server can end it for good. The program then says so and does not try again and again.
func TestRunAfterTheServerForgetsTheRelay(t *testing.T) {
	s := newBesfortServer(t)
	s.cli(0, "is now known", "connect", "--ca-file", s.ca, s.url, "good-code")
	r := s.start()
	c := s.next()
	s.mu.Lock()
	s.key = nil
	s.mu.Unlock()
	c.Close()
	s.wantEnd(r, 4, link.ErrUnknownRelay.Error())
}

// A relay that was connected anew must not go on as the old one.
func TestRunAfterConnectingAnew(t *testing.T) {
	s := newBesfortServer(t)
	s.cli(0, "is now known", "connect", "--ca-file", s.ca, s.url, "good-code")
	r := s.start()
	s.next()
	c, err := loadConnection(s.cfg)
	if err != nil {
		t.Fatal(err)
	}
	c.Relay, c.Name = "relay-2", "office\nConnected"
	if err := replaceFile(connectionPath(s.cfg), c); err != nil {
		t.Fatal(err)
	}
	s.wantEnd(r, 1, "connected anew")
	s.cli(1, `Relay:  "office\nConnected"`+"\n", "status") // the name on one line, and nothing behind it
	if out, errOut, _ := runCLI(t, "--config", s.cfg, "status"); strings.Contains(out+errOut, c.Relay) {
		t.Errorf("besfort status shows the id: %s%s", out, errOut)
	}

	// As an older relay wrote it.
	older := fmt.Sprintf(`{"server": %q, "ca_file": "/etc/ca.pem", "relay": "relay-1", "name": "office", "key": %q}`, s.url, c.Key)
	if err := os.WriteFile(connectionPath(s.cfg), []byte(older), 0o600); err != nil {
		t.Fatal(err)
	}
	s.wantEnd(s.start(), 4, "kept no copy of the server's certificate authority")

	c.CA = "damaged"
	if err := replaceFile(connectionPath(s.cfg), c); err != nil {
		t.Fatal(err)
	}
	s.wantEnd(s.start(), 4, "certificate authority of the server is damaged") // starting again does not help
}

// A second relay on the same computer leaves the first one alone, also with the same audit file.
func TestConnectASecondRelay(t *testing.T) {
	s := newBesfortServer(t)
	s.cli(0, "is now known", "connect", "--ca-file", s.ca, s.url, "good-code")
	path := filepath.Join(s.keys, secrets.RelayKey)
	first, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	s.start()
	before := objects(t, s.next())
	firstCfg, second := s.cfg, filepath.Join(t.TempDir(), "config.json")
	config, _ := os.ReadFile(firstCfg)
	audit, _ := json.Marshal(filepath.Join(filepath.Dir(firstCfg), "audit.jsonl"))
	if err := os.WriteFile(second, append([]byte(`{"audit_file":`+string(audit)+`,`), config[1:]...), 0o600); err != nil {
		t.Fatal(err)
	}
	s.cfg = second
	s.cli(1, link.ErrBadCode.Error(), "connect", "--ca-file", s.ca, s.url, "wrong-code")
	s.mu.Lock()
	s.code = "next-code"
	s.mu.Unlock()
	s.cli(0, "is now known", "connect", "--ca-file", s.ca, s.url, "next-code")
	s.status(1, "not running")
	r := s.start()
	// The same firewall, but nobody can compare what the two relays say about it.
	for name, mark := range objects(t, s.next()) {
		if before[name] == "" || before[name] == mark {
			t.Errorf("%s: %q from the first relay, %q from the second one", name, before[name], mark)
		}
	}
	s.status(0, "Connected since")
	s.cfg = firstCfg
	s.status(0, "Connected since")
	s.cfg = second
	s.cli(0, "Disconnected", "disconnect")
	s.wantEnd(r, 1, "was disconnected")
	s.cfg = firstCfg
	s.status(0, "Connected since")
	if after, _ := os.ReadFile(path); !bytes.Equal(first, after) {
		t.Error("the key of the first relay has changed")
	}
}

type brokenStore struct{ folderStore }

func (brokenStore) Set(context.Context, string, string) error { return errors.New("no room") }

// A code works once, so nothing may use it up in vain or show it to somebody else.
func TestConnectSparesTheCode(t *testing.T) {
	s := newBesfortServer(t)
	s.cli(1, `. The certificate names "O=Acme Co" as its authority`, "connect", s.url, "good-code")
	s.cli(1, "https", "connect", "http://besfort.example", "good-code")
	s.cli(1, "holds no certificate", "connect", "--ca-file", s.cfg, s.url, "good-code")
	working := openStores
	openStores = func() *secrets.Resolver {
		r := secrets.NewResolver()
		for _, backend := range []string{"keychain", "dpapi", "systemd"} {
			r.With(backend, brokenStore{})
		}
		return r
	}
	s.cli(1, "the code was not used", "connect", "--ca-file", s.ca, s.url, "good-code")
	if n := s.requests.Load(); n != 0 {
		t.Errorf("the server got %d requests", n)
	}
	openStores = working

	// Without a config that can be read, the relay could not start afterwards.
	config, err := os.ReadFile(s.cfg)
	if err != nil {
		t.Fatal(err)
	}
	broken := func(old, wrong string) []byte {
		text := regexp.MustCompile(old).ReplaceAllString(string(config), wrong)
		if text == string(config) {
			t.Fatalf("%q is not in %s", old, config)
		}
		return []byte(text)
	}
	_, certificate, _, err := entra.NewKey(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(s.cfg), "entra.cer"), certificate, 0o600); err != nil {
		t.Fatal(err)
	}
	directory := func(id, credential, file string) string {
		return fmt.Sprintf(`"entra":[{"name":"cloud","directory_id":%q,"application_id":"0a990000-0000-4000-8000-000000000002","credential":%q,"certificate_file":%q}],`, id, credential, file)
	}
	const id = "0d1ec702-0000-4000-8000-000000000001"
	for want, content := range map[string][]byte{
		`line 1: the relay doesn't know the setting "fortigates"`: broken(`"fortigate"`, `"fortigates"`),
		"pin_sha256 must be":               broken(`"pin_sha256":"[^"]*"`, `"pin_sha256":"zz"`),
		"no-such.pem":                      broken(`"pin_sha256":"[^"]*"`, `"ca_file":"no-such.pem"`),
		"url must start with https://":     broken(`"url":"[^"]*"`, `"url":"192.0.2.1"`),
		"no-such-authority.pem":            broken(`^{`, `{"openbao":{"url":"https://192.0.2.1","role_id":"a","credential":"env:B","ca_file":"no-such-authority.pem"},`),
		"no-such-list.pem":                 broken(`^{`, `{"infisical":{"url":"https://192.0.2.1","client_id":"a","project_id":"b","environment":"c","credential":"env:B","ca_file":"no-such-list.pem"},`),
		"entra cloud: the credential":      broken(`^{`, "{"+directory(id, "abcdef0123456789", "entra.cer")),
		"entra cloud: the certificate":     broken(`^{`, "{"+directory(id, "env:A", "no-such.cer")),
		"entra cloud: the directory ID":    broken(`^{`, "{"+directory("example.com", "env:A", "entra.cer")),
		"lab: the credential must begin":   broken(`"credential":"[^"]*"`, `"credential":"abcdef0123456789"`),
		"the server with the keys: the cr": broken(`^{`, `{"openbao":{"url":"https://192.0.2.1","role_id":"a","credential":"vault:b"},`),
		"with the keys: the credential":    broken(`^{`, `{"infisical":{"url":"https://192.0.2.1","client_id":"a","project_id":"b","environment":"c","credential":"vault:b"},`),
		"switch sw1: the credential":       broken(`^{`, `{"switches":[{"name":"sw1","address":"192.0.2.7","user":"u","auth_credential":"env:A","priv_credential":"abcdef0123456789"}],`),
		"(setting priv_credential)":        broken(`^{`, `{"switches":[{"name":"sw1","address":"192.0.2.7","user":"u","auth_credential":"env:A","priv_credential":"vault:b"}],`),
		"switch sw1: the sign-in must be":  broken(`^{`, `{"switches":[{"name":"sw1","address":"192.0.2.7","user":"u","auth":"md5","auth_credential":"env:A","priv_credential":"env:B"}],`),
		"Active Directory ad: the cred":    broken(`^{`, `{"active_directory":[{"name":"ad","url":"ldaps://dc.example.com","user":"u@example.com","credential":"abcdef0123456789"}],`),
		"no-such-domain.pem":               broken(`^{`, `{"active_directory":[{"name":"ad","url":"ldaps://dc.example.com","user":"u@example.com","credential":"env:A","ca_file":"no-such-domain.pem"}],`),
		"OPNsense edge: the credential":    broken(`^{`, `{"opnsense":[{"name":"edge","url":"https://192.0.2.9","user":"k","credential":"abcdef0123456789"}],`),
		"Veeam backup: the credential":     broken(`^{`, `{"veeam":[{"name":"backup","url":"https://192.0.2.10:9419","user":"k","credential":"abcdef0123456789"}],`),
		"no-such-server.pem":               broken(`^{`, `{"veeam":[{"name":"backup","url":"https://192.0.2.10:9419","user":"k","credential":"env:A","ca_file":"no-such-server.pem"}],`),
		"no-such-firewall.pem":             broken(`^{`, `{"opnsense":[{"name":"edge","url":"https://192.0.2.9","user":"k","credential":"env:A","ca_file":"no-such-firewall.pem"}],`),
		"UniFi home: the credential":       broken(`^{`, `{"unifi":[{"name":"home","url":"https://192.0.2.9","credential":"abcdef0123456789"}],`),
		"in your own network":              broken(`^{`, `{"unifi":[{"name":"home","url":"https://api.ui.com","credential":"env:A"}],`),
	} {
		if err := os.WriteFile(s.cfg, content, 0o600); err != nil {
			t.Fatal(err)
		}
		out, errOut, code := runCLI(t, "--config", s.cfg, "connect", "--ca-file", s.ca, s.url, "good-code")
		if code != 1 || !strings.Contains(errOut, "the code was not used: ") || !strings.Contains(errOut, want) {
			t.Errorf("%d %s%s, want %q", code, out, errOut, want)
		}
	}
	// The config of a computer with another system names a place that isn't there.
	other := map[string]string{"linux": "dpapi", "darwin": "systemd", "windows": "keychain"}[runtime.GOOS]
	openStores = func() *secrets.Resolver {
		r, theirs := working(), secrets.NewResolver()
		store, _ := theirs.Store(other)
		return r.With(other, store)
	}
	if err := os.WriteFile(s.cfg, broken(`"credential":"[^"]*"`, `"credential":"`+other+`:fw1"`), 0o600); err != nil {
		t.Fatal(err)
	}
	s.cli(1, "the code was not used: config "+s.cfg+": FortiGate lab: credential in "+other+": "+secrets.ErrUnsupported.Error(), "connect", "--ca-file", s.ca, s.url, "good-code")
	openStores = working
	if err := os.Remove(s.cfg); err != nil {
		t.Fatal(err)
	}
	s.cli(1, "there is no config at "+s.cfg+" yet: run besfort init", "connect", "--ca-file", s.ca, s.url, "good-code")
	s.cli(0, "Wrote", "init") // the example still has to be filled in
	s.cli(1, "the code was not used: ", "connect", "--ca-file", s.ca, s.url, "good-code")
	if n := s.requests.Load(); n != 0 {
		t.Errorf("without a config, the server got %d requests", n)
	}
	right := broken(`^{`, `{"switches":[{"name":"sw1","address":"192.0.2.7","user":"u","auth_credential":"env:A","priv_credential":"env:B"},{"name":"sw2","address":"192.0.2.8","allow_unencrypted_snmp_v2c":true,"community_credential":"env:C"}],
		"active_directory":[{"name":"ad","url":"ldaps://dc.example.com","user":"u@example.com","credential":"env:D"}],"opnsense":[{"name":"edge","url":"https://192.0.2.9","user":"k","credential":"env:E"}],
		"veeam":[{"name":"backup","url":"https://192.0.2.10:9419","user":"k","credential":"env:F"}],"unifi":[{"name":"home","url":"https://192.0.2.11","credential":"env:G"}],`+directory(id, "env:H", "entra.cer"))
	if err := os.WriteFile(s.cfg, right, 0o600); err != nil {
		t.Fatal(err)
	}
	s.cli(1, link.ErrBadCode.Error(), "connect", "--ca-file", s.ca, s.url, "wrong-code")
	if err := os.WriteFile(s.cfg, config, 0o600); err != nil {
		t.Fatal(err)
	}
	s.cli(1, "not connected to a server", "status")
	s.cli(0, "is now known", "connect", "--ca-file", s.ca, s.url, "good-code")
}

// Without the code behind the address, the command asks for it, and only when everything else is right.
func TestConnectAsksForTheCode(t *testing.T) {
	s := newBesfortServer(t)
	connect := func(typed string, args ...string) (string, int) {
		var out, errOut bytes.Buffer
		code := run(append([]string{"--config", s.cfg, "connect", "--ca-file", s.ca}, args...), strings.NewReader(typed), &out, &errOut)
		return out.String() + errOut.String(), code
	}
	for typed, want := range map[string]string{"": "there was no code", " \n": "there was no code", "wrong-code\n": link.ErrBadCode.Error()} {
		if said, code := connect(typed, s.url); code != 1 || !strings.Contains(said, want) {
			t.Errorf("%q: %d %s", typed, code, said)
		}
	}
	for _, args := range [][]string{{}, {s.url, "good-code", "more"}} {
		if said, code := connect("good-code\n", args...); code != 1 || !strings.Contains(said, "https://SERVER [CODE]") {
			t.Errorf("%q: %d %s", args, code, said)
		}
	}
	s.cli(1, "not connected to a server", "status")
	if said, code := connect(" good-code\r\n", s.url); code != 0 || !strings.Contains(said, "is now known") || strings.Contains(said, "good-code") {
		t.Errorf("%d %s", code, said)
	}
}

// stoppedLate is a context where the answer comes first, and right after it the stop.
type stoppedLate struct{ context.Context }

func (stoppedLate) Done() <-chan struct{} { return nil }

// An answer that comes after the stop counts for nothing.
func TestStoppedQuestions(t *testing.T) {
	stopped, stop := context.WithCancel(t.Context())
	stop()
	for _, ctx := range []context.Context{stopped, stoppedLate{stopped}} {
		if text, err := readSecret(ctx, "The word", strings.NewReader("made-up\n"), io.Discard); text != "" || !errors.Is(err, errNoAnswer) {
			t.Errorf("%q %v", text, err)
		}
	}
	never, writer := io.Pipe()
	defer writer.Close()
	ctx, end := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer end()
	if text, err := readSecret(ctx, "The word", never, io.Discard); text != "" || !errors.Is(err, errNoAnswer) {
		t.Errorf("%q %v", text, err)
	}
	s := newBesfortServer(t)
	var out bytes.Buffer
	if err := cmdConnect(stopped, s.cfg, []string{"--ca-file", s.ca, s.url}, strings.NewReader("good-code\n"), &out, &out); !errors.Is(err, errNoAnswer) || err.Error() != errNoAnswer.Error() {
		t.Errorf("connect: %v\n%s", err, &out)
	}
	s.cli(1, "not connected to a server", "status")
}

// Somebody copied the whole folder from another computer, or the folder of the keys isn't mounted.
// disconnect is the way out, but it must not say that it deleted the key.
func TestDisconnectWhenTheKeyIsNotThere(t *testing.T) {
	s := newBesfortServer(t)
	other := map[string]string{"linux": "keychain", "darwin": "dpapi", "windows": "systemd"}[runtime.GOOS]
	working := openStores
	t.Cleanup(func() { openStores = working })
	openStores = func() *secrets.Resolver {
		store, _ := secrets.NewResolver().Store(other)
		return working().With(other, store)
	}
	mine := filepath.Join(s.keys, secrets.RelayKey) // of another relay on this computer
	if err := os.WriteFile(mine, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	empty := t.TempDir()
	t.Setenv("BESFORT_SECRETS", empty)
	own := map[string]string{"linux": "systemd", "darwin": "keychain", "windows": "dpapi"}[runtime.GOOS]
	const gone = secrets.RelayKey + "-gone"
	for place, want := range map[string]string{
		other:  "Its key is kept in " + other + ", which this system doesn't have, so it is on another computer.",
		own:    "But there was no key " + gone + " in " + own + " here.",
		"file": "But there was no key " + gone + " in the folder " + empty + ". Is it in another folder?",
	} {
		if err := replaceFile(connectionPath(s.cfg), connection{Server: s.url, Relay: "r", Name: "n", Key: place + ":" + gone}); err != nil {
			t.Fatal(err)
		}
		s.cli(0, "Disconnected from "+s.url+". "+want, "disconnect")
		s.cli(1, "not connected to a server", "status")
	}
	if _, err := os.Stat(mine); err != nil {
		t.Errorf("the key of another relay is gone: %v", err)
	}
}

// In a container no system keeps the relay's key. It becomes a file, only when somebody asks for it.
func TestKeyInAFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no such files on Windows")
	}
	s := newBesfortServer(t)
	folder := t.TempDir()
	t.Setenv("BESFORT_SECRETS", folder)
	if err := os.Chmod(folder, 0o755); err != nil {
		t.Fatal(err)
	}
	s.cli(1, "the code was not used, because this computer cannot keep the connection: others on this computer can open the folder "+folder, "connect", "--key-in-file", "--ca-file", s.ca, s.url, "good-code")
	if n := s.requests.Load(); n != 0 {
		t.Errorf("the server got %d requests", n)
	}
	if err := os.Chmod(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	s.cli(1, "the relay only reads there", "secret", "set", "file:fw1")
	key := filepath.Join(folder, secrets.RelayKey)
	s.cli(0, "in the file "+key+", and nothing encrypts it", "connect", "--key-in-file", "--ca-file", s.ca, s.url, "good-code")
	if left, err := os.ReadDir(s.keys); len(left) != 0 || err != nil {
		t.Errorf("a key is in the place of this system too: %v, %v", left, err)
	}
	s.start()
	if res, err := ask(s.next(), t.Context(), "get_device_status", `{}`); err != nil || res.Failed {
		t.Errorf("a call: %v %+v", err, res)
	}
	s.cli(0, "Disconnected from "+s.url+". The relay's key is deleted", "disconnect")
	if _, err := os.Stat(key); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the key after the end: %v", err)
	}

	// Without the option it goes to the place of this system.
	s.code = "next-code"
	s.cli(0, "is now known", "connect", "--ca-file", s.ca, s.url, "next-code")
	if left, err := os.ReadDir(folder); len(left) != 0 || err != nil {
		t.Errorf("a key in the folder that nobody asked for: %v, %v", left, err)
	}
}

// newCertificate is signed by parent, or by itself when parent is nil.
func newCertificate(t *testing.T, name string, end time.Time, parent *x509.Certificate, by ed25519.PrivateKey) (*x509.Certificate, ed25519.PrivateKey) {
	t.Helper()
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, NotBefore: end.Add(-48 * time.Hour), NotAfter: end, IsCA: parent == nil, BasicConstraintsValid: true}
	if parent == nil {
		parent, by = c, key
	}
	raw, err := x509.CreateCertificate(rand.Reader, c, parent, public, by)
	if err != nil {
		t.Fatal(err)
	}
	if c, err = x509.ParseCertificate(raw); err != nil {
		t.Fatal(err)
	}
	return c, key
}

// When the relay's copy of the authority is the reason, the text says what to do about it, and only then.
func TestAnAuthorityThatNoLongerFits(t *testing.T) {
	const hint = "run besfort disconnect"
	later, before := time.Now().Add(time.Hour), time.Now().Add(-time.Hour)
	good, goodKey := newCertificate(t, "good", later, nil, nil)
	other, _ := newCertificate(t, "other", later, nil, nil)
	old, oldKey := newCertificate(t, "old", before, nil, nil)
	server, _ := newCertificate(t, "server", later, good, goodKey)
	oldServer, _ := newCertificate(t, "server", before, good, goodKey)
	serverOfOld, _ := newCertificate(t, "server", later, old, oldKey)
	text := func(c *x509.Certificate) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
	}
	for name, c := range map[string]struct {
		kept   string
		root   *x509.Certificate
		server *x509.Certificate
		hint   bool
	}{
		"another authority":                    {text(other), other, server, true},
		"the authority has expired":            {text(good) + text(old), old, serverOfOld, true},
		"the server's certificate has expired": {text(good), good, oldServer, false},
		"no authority of its own":              {"", other, server, false},
	} {
		roots := x509.NewCertPool()
		roots.AddCert(c.root)
		_, err := c.server.Verify(x509.VerifyOptions{Roots: roots})
		if err == nil {
			t.Fatalf("%s: the certificate is good", name)
		}
		if got := (connection{CA: c.kept}).explain(fmt.Errorf("dial: %w", err)); strings.Contains(got, hint) != c.hint || !strings.HasPrefix(got, "dial: "+err.Error()) {
			t.Errorf("%s: %s", name, got)
		}
	}

	s := newBesfortServer(t)
	s.cli(0, "is now known", "connect", "--ca-file", s.ca, s.url, "good-code")
	conn, err := loadConnection(s.cfg)
	if err != nil {
		t.Fatal(err)
	}
	conn.CA = text(other)
	if err := replaceFile(connectionPath(s.cfg), conn); err != nil {
		t.Fatal(err)
	}
	s.start()
	s.status(1, hint)
}

// The Windows service has no other place for its messages.
func TestLogFile(t *testing.T) {
	path, before := filepath.Join(t.TempDir(), "relay", "relay.log"), logPath
	logPath = func() string { return path }
	t.Cleanup(func() { logPath = before })
	run := func(starts int) {
		t.Helper()
		if _, errOut, code := runCLI(t, "--config", labConfig(t), "run", "--log"); code != 4 || !strings.Contains(errOut, "run besfort connect") {
			t.Fatalf("besfort run --log: %d %s", code, errOut)
		}
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		lines := bytes.Split(bytes.TrimSpace(b), []byte("\n"))
		var last struct{ Time, Error string }
		if err := json.Unmarshal(lines[len(lines)-1], &last); err != nil || last.Time == "" || !strings.Contains(last.Error, "run besfort connect") || len(lines) != starts {
			t.Errorf("the log after %d starts: %v %s", starts, err, b)
		}
	}
	run(1)
	run(2)
	if err := os.Truncate(path, maxLog+1); err != nil {
		t.Fatal(err)
	}
	run(1)
	if old, err := os.Stat(path + ".old"); err != nil || old.Size() != maxLog+1 {
		t.Errorf("the log before: %v %v", old, err)
	}
	// When the long file can't get another name, the relay goes on in it.
	if err := errors.Join(os.Remove(path+".old"), os.MkdirAll(filepath.Join(path+".old", "x"), 0o700), os.Truncate(path, maxLog+1)); err != nil {
		t.Fatal(err)
	}
	if _, errOut, code := runCLI(t, "--config", labConfig(t), "run", "--log"); code != 4 {
		t.Errorf("with a log that stays: %d %s", code, errOut)
	}
	if now, err := os.Stat(path); err != nil || now.Size() <= maxLog+1 {
		t.Errorf("the log that stays: %v %v", now, err)
	}
	if _, errOut, code := runCLI(t, "run", "--logs"); code != 1 || !strings.Contains(errOut, "not defined") {
		t.Errorf("a wrong option: %d %s", code, errOut)
	}
	if _, errOut, code := runCLI(t, "run", "now"); code != 1 || !strings.Contains(errOut, "usage") {
		t.Errorf("a word too many: %d %s", code, errOut)
	}
}

// The key that proves who the relay is stays out of the fingerprints. The one made from it never
// changes for the same relay: another one would open every accepted finding again.
func TestFindingKey(t *testing.T) {
	own := bytes.Repeat([]byte{7}, 32)
	key, err := findingKey(own)
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(key); got != "64dbcd0b42744d2fc3799c7316eae39b9c43f4805377d8fcf81058e2af1e70a3" || bytes.Equal(key, own) {
		t.Errorf("%s", got)
	}
	if other, err := findingKey(bytes.Repeat([]byte{8}, 32)); err != nil || bytes.Equal(other, key) {
		t.Errorf("two relays have the same: %v", err)
	}
}

// The log tells a stop that somebody wanted from a fault.
func TestTheLogSaysWhyTheRelayEnded(t *testing.T) {
	for want, err := range map[string]error{
		`"level":"INFO","msg":"the relay was stopped"`:                                     nil,
		`"level":"INFO","msg":"the relay ended","why":"this relay was disconnected`:        errDisconnected,
		`"level":"ERROR","msg":"the relay ended","error":"the relay's own key is damaged"`: errStay{errors.New("the relay's own key is damaged")},
	} {
		path := filepath.Join(t.TempDir(), "relay.log")
		if got := withLog(path, io.Discard, func(io.Writer) error { return err }); !errors.Is(got, err) {
			t.Errorf("%v became %v", err, got)
		}
		if text, err := os.ReadFile(path); err != nil || !strings.Contains(string(text), want) {
			t.Errorf("without %s: %v %s", want, err, text)
		}
	}
}

// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Command try-upgrade takes an older version of the relay, uses it with made-up devices and a small server on this
// computer, and goes on with the version of this folder: the same config, the same keys, the same record of all calls and
// the same connection. Then it goes back, as docs/update.md says.
//
//	go run ./scripts/try-upgrade              # from the newest release
//	go run ./scripts/try-upgrade -from v0.3.0 # the oldest one that knows all these devices
//
// Go builds the older version from its public source, which git gets. Everything lies in a new folder, which it removes at the
// end. It reads no config and no key of a relay on this computer. On Windows, the key for the made-up server is for a while where
// each relay keeps its own there, under a name that is free, and "besfort disconnect" deletes it at the end.
package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/besfort-ai/besfort/internal/devicetls"
	"github.com/besfort-ai/besfort/mock/fortios"
	"github.com/besfort-ai/besfort/mock/opnsense"
	"github.com/besfort-ai/besfort/mock/snmp"
	"github.com/besfort-ai/besfort/pkg/link"
)

const module = "github.com/besfort-ai/besfort"

func main() {
	from := flag.String("from", "", "the older version, such as v0.3.1. Without it: the newest release")
	flag.Parse()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	if err := try(ctx, *from); err != nil {
		fmt.Fprintln(os.Stderr, "NOT GOOD:", err)
		os.Exit(1)
	}
	fmt.Println("Good: up and back again.")
}

func try(ctx context.Context, from string) (err error) {
	dir, err := os.MkdirTemp("", "try-upgrade-")
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(dir)) }()
	l := &lab{ctx: ctx, dir: dir, cfg: filepath.Join(dir, "relay", "config.json"), record: filepath.Join(dir, "relay", "audit.jsonl")}
	older, newer, err := build(ctx, dir, from)
	if err != nil {
		return err
	}
	if err := l.devices(); err != nil {
		return err
	}
	defer l.close()

	fmt.Println("1. The older version, for the first time")
	before, err := l.use(older)
	if err != nil {
		return err
	}
	connect := []string{"connect", "--name", "try-upgrade", "--ca-file", l.ca}
	if runtime.GOOS != "windows" { // there, the relay writes its key into no file that isn't encrypted
		connect = append(connect, "--key-in-file")
	}
	if out, err := l.run(older, append(connect, l.server.URL, l.code)...); err != nil {
		return fmt.Errorf("connect: %w\n%s", err, out)
	}
	defer func() {
		l.ctx = context.WithoutCancel(ctx) // also when the time is over
		if out, gone := l.run(older, "disconnect"); gone != nil || !strings.Contains(out, "The relay's key is deleted") {
			err = errors.Join(err, fmt.Errorf("the key for the made-up server may still be there: %w\n%s", cmp.Or(gone, errors.New("disconnect says something else")), out))
		}
	}()
	if err := l.connected(older); err != nil {
		return err
	}
	kept, err := os.ReadFile(l.record)
	if err != nil {
		return err
	}

	fmt.Println("2. The newer version, with everything that the older one left")
	after, err := l.use(newer)
	if err != nil {
		return err
	}
	if err := l.connected(newer); err != nil {
		return err
	}
	now, err := os.ReadFile(l.record)
	if err != nil {
		return err
	}
	if !bytes.HasPrefix(now, kept) || len(now) == len(kept) {
		return errors.New("the newer version changed lines in the record of the older one, or wrote none")
	}
	if err := compare(before, after); err != nil {
		return err
	}

	fmt.Println("3. Back to the older version, with a new record, as the guide says")
	if err := os.Rename(l.record, l.record+".newer"); err != nil {
		return err
	}
	if _, err := l.use(older); err != nil {
		return err
	}
	return l.connected(older)
}

// build makes both programs.
func build(ctx context.Context, dir, from string) (older, newer string, err error) {
	name := "besfort"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	older, newer = filepath.Join(dir, "older", name), filepath.Join(dir, "newer", name)
	command := func(in, program string, args ...string) (string, error) {
		c := exec.CommandContext(ctx, program, args...) //nolint:gosec // only the commands below
		c.Dir, c.Stderr = in, os.Stderr
		out, err := c.Output()
		return strings.TrimSpace(string(out)), err
	}
	if from == "" {
		if from, err = command(dir, "go", "list", "-m", "-f", "{{.Version}}", module+"@latest"); err != nil {
			return "", "", fmt.Errorf("asking for the newest release: %w", err)
		}
	}
	// Not with "go install": v0.12.0 and older have another path in their go.mod, and Go refuses them under this one.
	source := filepath.Join(dir, "source")
	if _, err := command(dir, "git", "-c", "advice.detachedHead=false", "clone", "--quiet", "--depth=1", "--branch="+from, "https://"+module, source); err != nil {
		return "", "", fmt.Errorf("getting the source of %s: %w", from, err)
	}
	if _, err := command(source, "go", "build", "-o", older, "./cmd/besfort"); err != nil {
		return "", "", fmt.Errorf("building %s: %w", from, err)
	}
	if _, err := command("", "go", "build", "-o", newer, "./cmd/besfort"); err != nil {
		return "", "", fmt.Errorf("building this folder: %w", err)
	}
	fmt.Printf("From %s to the version of this folder, on %s %s\n", from, runtime.GOOS, runtime.GOARCH)
	return older, newer, nil
}

// lab is the made-up network, with one relay in it.
type lab struct {
	ctx              context.Context
	dir, cfg, record string
	ends             []func()

	server   *httptest.Server
	ca, code string
	conns    chan *link.Conn
	mu       sync.Mutex
	used     bool
	key      ed25519.PublicKey
}

func (l *lab) close() {
	for _, end := range l.ends {
		end()
	}
}

// names of the devices, one of each kind that needs no more than this program.
var names = []string{"fw1", "edge", "sw1"}

func (l *lab) devices() error {
	secret := map[string]string{"fw1": rand.Text(), "edge": rand.Text(), "sw1-auth": rand.Text(), "sw1-priv": rand.Text()}
	for name, value := range secret {
		if err := write(filepath.Join(l.dir, "secrets", name), []byte(value)); err != nil {
			return err
		}
	}
	quiet := log.New(io.Discard, "", 0)
	start := func(h http.Handler) *httptest.Server {
		s := httptest.NewUnstartedServer(h)
		s.Config.ErrorLog = quiet
		s.StartTLS()
		l.ends = append(l.ends, s.Close)
		return s
	}
	pin := func(s *httptest.Server) string {
		sum := sha256.Sum256(s.Certificate().Raw)
		return devicetls.FormatPin(sum[:])
	}
	fw, err := fortios.New(secret["fw1"])
	if err != nil {
		return err
	}
	fortigate, edge := start(fw), start(opnsense.New(secret["edge"], 0))
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	l.ends = append(l.ends, func() { _ = conn.Close() })
	agent := &snmp.Agent{User: "besfort", Auth: "sha256", AuthPassword: secret["sw1-auth"], Priv: "aes128", PrivPassword: secret["sw1-priv"], Engine: "try-upgrade"}
	go agent.Serve(conn, snmp.Switch().Handler())

	type object = map[string]any
	text, err := json.MarshalIndent(object{
		"calls_per_minute": 600, // more than a person asks
		"fortigate":        []object{{"name": "fw1", "url": fortigate.URL, "credential": "file:fw1", "pin_sha256": pin(fortigate)}},
		"opnsense":         []object{{"name": "edge", "url": edge.URL, "user": opnsense.Key, "credential": "file:edge", "pin_sha256": pin(edge)}},
		"switches":         []object{{"name": "sw1", "address": conn.LocalAddr().String(), "user": "besfort", "auth_credential": "file:sw1-auth", "priv_credential": "file:sw1-priv"}}, //nolint:gosec // the name of a file with a made-up key
	}, "", "  ")
	if err != nil {
		return err
	}
	if err := write(l.cfg, text); err != nil {
		return err
	}

	// The server only takes the connection and asks through it, with the part of the relay that a Besfort server has too.
	l.code, l.conns = rand.Text(), make(chan *link.Conn, 9)
	var h http.Handler
	l.server = start(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h.ServeHTTP(w, r) }))
	if h, err = (&link.Server{Address: l.server.URL, Directory: l, Connected: func(ctx context.Context, c *link.Conn) { l.conns <- c; <-ctx.Done() }}).Handler(); err != nil {
		return err
	}
	l.ca = filepath.Join(l.dir, "ca.pem")
	return write(l.ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: l.server.Certificate().Raw}))
}

func write(path string, b []byte) error {
	return errors.Join(os.MkdirAll(filepath.Dir(path), 0o700), os.WriteFile(path, b, 0o600))
}

// Enroll takes the code once. So the newer version can only come in with the key that the older one left.
func (l *lab) Enroll(_ context.Context, code string, key ed25519.PublicKey, _ string) (string, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.used || code != l.code {
		return "", link.ErrBadCode
	}
	l.used, l.key = true, key
	return "relay-1", nil
}

// Key is the one that came with the code.
func (l *lab) Key(context.Context, string) (ed25519.PublicKey, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.key == nil {
		return nil, link.ErrUnknownRelay
	}
	return l.key, nil
}

// command starts a version. Its home is the folder of this program.
func (l *lab) command(program string, args ...string) *exec.Cmd {
	c := exec.CommandContext(l.ctx, program, append([]string{"--config", l.cfg}, args...)...) //nolint:gosec // one of the two programs that it built itself
	c.Dir = l.dir
	c.Env = append(os.Environ(), "BESFORT_SECRETS="+filepath.Join(l.dir, "secrets"), "HOME="+l.dir, "XDG_CONFIG_HOME="+l.dir, "LOCALAPPDATA="+l.dir, "APPDATA="+l.dir)
	return c
}

func (l *lab) run(program string, args ...string) (string, error) {
	out, err := l.command(program, args...).CombinedOutput()
	return string(out), err
}

// asked is what an AI client sees: the tools, and their answers for each device.
type asked struct {
	tools   map[string]*mcp.Tool
	answers map[string]string
}

// use does what a person does with a version: check, a review of each device, an AI client, and the check of the record.
func (l *lab) use(program string) (*asked, error) {
	out, err := l.run(program, "check")
	if err != nil {
		return nil, fmt.Errorf("check: %w\n%s", err, out)
	}
	for _, name := range names {
		if !strings.Contains(out, name+": ok") {
			return nil, fmt.Errorf("check doesn't say ok for %s:\n%s", name, out)
		}
		out, err := l.run(program, "review", "--device", name)
		var exit *exec.ExitError
		if err != nil && (!errors.As(err, &exit) || exit.ExitCode() != 3) { // 3: some checks have no answer
			return nil, fmt.Errorf("review of %s: %w\n%s", name, err, out)
		}
	}
	a, err := l.ask(program)
	if err != nil {
		return nil, err
	}
	if out, err := l.run(program, "audit", "verify"); err != nil {
		return nil, fmt.Errorf("audit verify: %w\n%s", err, out)
	}
	fmt.Printf("   check, reviews, %d tools with %d answers, record: fine\n", len(a.tools), len(a.answers))
	return a, nil
}

func (l *lab) ask(program string) (*asked, error) {
	s, err := mcp.NewClient(&mcp.Implementation{Name: "try-upgrade", Version: "1"}, nil).Connect(l.ctx, &mcp.CommandTransport{Command: l.command(program, "mcp")}, nil)
	if err != nil {
		return nil, fmt.Errorf("mcp: %w", err)
	}
	defer s.Close()
	a := &asked{tools: map[string]*mcp.Tool{}, answers: map[string]string{}}
	for tool, err := range s.Tools(l.ctx, nil) {
		if err != nil {
			return nil, fmt.Errorf("the list of tools: %w", err)
		}
		a.tools[tool.Name] = tool
	}
	for name := range a.tools {
		for _, device := range names {
			args := map[string]any{"device": device}
			switch name {
			case "list_devices", "list_end_dates":
				args = nil
			case "find_device_port":
				args = map[string]any{"mac": "00:1b:21:00:00:01"}
			case "find_object_uses":
				args["name"] = "all"
				if device == "edge" {
					args["name"] = "Web_servers"
				}
			case "explain_vpn_tunnel":
				args["tunnel"] = "to_branch"
				if device == "edge" {
					args["tunnel"] = "Branch"
				}
			case "read_settings":
				args["kind"] = "system/ntp"
				if device == "edge" {
					args["kind"] = "firewall/alias"
				}
			case "find_hardware_address":
				args["ip_address"] = "192.168.10.47"
			case "find_deciding_rule":
				args["source_ip"], args["destination_ip"], args["port"] = "192.168.10.41", "172.16.10.20", 443
				if device == "edge" { // it has other networks
					args["source_ip"], args["destination_ip"] = "192.0.2.41", "198.51.100.20"
				}
			}
			res, err := s.CallTool(l.ctx, &mcp.CallToolParams{Name: name, Arguments: args})
			if err != nil {
				return nil, fmt.Errorf("%s: %w", name, err)
			}
			text, ok := res.Content[0].(*mcp.TextContent)
			switch {
			case !ok:
				return nil, fmt.Errorf("%s: an answer that is no text", name)
			case !res.IsError:
				a.answers[name+" for "+device] = text.Text
			case !strings.Contains(text.Text, "does not work for "+device): // a question for another kind of device
				return nil, fmt.Errorf("%s for %s: %s", name, device, text.Text)
			}
		}
	}
	if len(a.answers) < len(names) {
		return nil, fmt.Errorf("only %d answers", len(a.answers))
	}
	return a, nil
}

// connected starts besfort run and asks through the server.
func (l *lab) connected(program string) error {
	c := l.command(program, "run")
	var out bytes.Buffer
	c.Stdout, c.Stderr = &out, &out
	if err := c.Start(); err != nil {
		return err
	}
	ended := make(chan struct{})
	go func() { _ = c.Wait(); close(ended) }()
	defer func() { _ = c.Process.Kill(); <-ended }()
	select {
	case conn := <-l.conns:
		person := link.Party{ID: "1", Name: "try-upgrade"}
		res, err := conn.Call(l.ctx, link.Call{Tool: "get_device_status", Args: json.RawMessage(`{"device":"fw1"}`), Person: person, Connection: person})
		if err == nil && res.Failed {
			err = errors.New(strings.Join(res.Texts, " "))
		}
		if err != nil {
			return fmt.Errorf("a question through the server: %w", err)
		}
		fmt.Println("   through the server: fine")
		return nil
	case <-ended:
		return fmt.Errorf("besfort run ended:\n%s", out.String())
	case <-time.After(time.Minute):
		_ = c.Process.Kill()
		<-ended
		return fmt.Errorf("besfort run didn't reach the server in a minute:\n%s", out.String())
	}
}

// compare says what somebody who used the older version would miss. A tool, a setting of one, or an answer that is gone is
// an error. Fields that are gone from an answer are only named: a person decides whether the text of the release says so.
func compare(before, after *asked) error {
	var gone []string
	for name, old := range before.tools {
		tool := after.tools[name]
		if tool == nil {
			gone = append(gone, "the tool "+name)
			continue
		}
		had, err := schema(old)
		has, err2 := schema(tool)
		if err := errors.Join(err, err2); err != nil {
			return err
		}
		for field := range had.Properties {
			if _, ok := has.Properties[field]; !ok {
				gone = append(gone, name+": the setting "+field)
			}
		}
		for _, field := range has.Required {
			if !slices.Contains(had.Required, field) {
				gone = append(gone, name+": it doesn't work without "+field+" any more")
			}
		}
	}
	for question, old := range before.answers {
		text, ok := after.answers[question]
		if !ok {
			gone = append(gone, "the answer of "+question)
			continue
		}
		has := fields(text)
		for field := range fields(old) {
			if !has[field] {
				fmt.Printf("   PLEASE LOOK: %s has no %s any more\n", question, field)
			}
		}
	}
	if len(gone) > 0 {
		slices.Sort(gone)
		return errors.New("the newer version lacks:\n  " + strings.Join(gone, "\n  "))
	}
	return nil
}

type inputs struct {
	Type       string         `json:"type"`
	Properties map[string]any `json:"properties"`
	Required   []string       `json:"required"`
}

func schema(t *mcp.Tool) (in inputs, err error) {
	b, err := json.Marshal(t.InputSchema)
	if err = cmp.Or(err, json.Unmarshal(b, &in)); err == nil && in.Type != "object" {
		err = fmt.Errorf("the settings of %s are not in the usual form", t.Name)
	}
	return in, err
}

// fields are the names in an answer, each with the ones above it.
func fields(text string) map[string]bool {
	all := map[string]bool{}
	var walk func(v any, above string)
	walk = func(v any, above string) {
		switch v := v.(type) {
		case map[string]any:
			for k, x := range v {
				all[above+k] = true
				walk(x, above+k+".")
			}
		case []any:
			for _, x := range v {
				walk(x, above)
			}
		}
	}
	var v any
	if json.Unmarshal([]byte(text), &v) == nil {
		walk(v, "")
	}
	return all
}

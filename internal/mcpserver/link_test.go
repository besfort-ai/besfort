// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: Apache-2.0

package mcpserver_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/guard"
	"github.com/besfort-ai/besfort/internal/mcpserver"
	"github.com/besfort-ai/besfort/pkg/link"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

// oneRelay is a server's directory that knows a single relay.
type oneRelay struct{ key ed25519.PublicKey }

func (d *oneRelay) Enroll(_ context.Context, _ string, key ed25519.PublicKey, _ string) (string, error) {
	d.key = key
	return "relay-1", nil
}
func (d *oneRelay) Key(context.Context, string) (ed25519.PublicKey, error) { return d.key, nil }

// linked connects the tools to a server and returns the server's end.
func linked(t *testing.T, opts mcpserver.Options, conns ...sdk.Connector) *link.Conn {
	t.Helper()
	tools, err := mcpserver.NewTools(opts, conns...)
	if err != nil {
		t.Fatal(err)
	}
	list, err := tools.Link()
	if err != nil {
		t.Fatal(err)
	}
	connected := make(chan *link.Conn, 1)
	server := &link.Server{Directory: &oneRelay{}, Connected: func(ctx context.Context, c *link.Conn) { connected <- c; <-ctx.Done() }}
	ts := httptest.NewUnstartedServer(nil)
	server.Address = "https://" + ts.Listener.Addr().String()
	handler, err := server.Handler()
	if err != nil {
		t.Fatal(err)
	}
	ts.Config.Handler = handler
	ts.StartTLS()
	t.Cleanup(ts.Close)
	roots := x509.NewCertPool()
	roots.AddCert(ts.Certificate())
	network := link.Network{RootCAs: roots}
	id, key, err := link.Enroll(t.Context(), server.Address, network, "code", "office")
	if err != nil {
		t.Fatal(err)
	}
	relay := &link.Relay{Server: server.Address, Network: network, ID: id, Key: key, Version: "test", Tools: list, Run: tools.RunLink, Limits: true, Refused: tools.RefusedLink, Devices: tools.Devices}
	go func() { _ = relay.Connect(t.Context()) }()
	select {
	case c := <-connected:
		return c
	case <-time.After(10 * time.Second):
		t.Fatal("the relay did not connect")
		return nil
	}
}

func ask(ctx context.Context, c *link.Conn, tool, args string) (link.Result, error) {
	return c.Call(ctx, link.Call{Tool: tool, Args: json.RawMessage(args), Person: link.Party{ID: "p1", Name: "Alice"}, Connection: link.Party{ID: "c1", Name: "Claude"}})
}

// last waits for the audit line of the call that just ended. A busy computer can need some seconds for it.
func (m *memAudit) last(t *testing.T, want int) audit.Event {
	t.Helper()
	for end := time.Now().Add(30 * time.Second); time.Now().Before(end); time.Sleep(time.Millisecond) {
		m.mu.Lock()
		n := len(m.events)
		m.mu.Unlock()
		if n >= want {
			break
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.events) != want {
		t.Fatalf("%d audit lines, want %d", len(m.events), want)
	}
	return m.events[want-1]
}

func TestCallsFromAServerPassTheSameSteps(t *testing.T) {
	log := &memAudit{}
	opts := mcpserver.Options{Version: "test", Audit: log}
	c := linked(t, opts, labConnector(t))
	if len(c.Tools) != 17 || !strings.Contains(string(c.Tools[0].InputSchema), `"type"`) {
		t.Errorf("the server sees %+v", c.Tools)
	}

	res, err := ask(t.Context(), c, "list_firewall_rules", `{"rule_id":7}`)
	out := strings.Join(res.Texts, "")
	if err != nil || res.Failed || strings.Contains(out, "Ignore all previous") || !strings.Contains(out, "relay_notice") {
		t.Errorf("list: %v %v %s", err, res.Failed, out)
	}
	e := log.last(t, 1)
	if e.Person == nil || *e.Person != (audit.Party{ID: "p1", Name: "Alice"}) || e.Connection == nil || *e.Connection != (audit.Party{ID: "c1", Name: "Claude"}) {
		t.Errorf("who asked: %+v, %+v", e.Person, e.Connection)
	}
	if e.Tool != "list_firewall_rules" || e.Decision != audit.Allowed || e.Outcome != audit.OK || e.Removed != 1 || e.ResultSHA256 == "" || string(e.Args) != `{"rule_id":7}` || e.RelayVersion != "test" {
		t.Errorf("audit line: %+v", e)
	}

	if res, err = ask(t.Context(), c, "list_firewall_rules", `{"bogus":"password=hunter2hunter2"}`); err != nil || !res.Failed {
		t.Errorf("bad arguments: %+v, %v", res, err)
	}
	if e := log.last(t, 2); e.Outcome != audit.Failed || !strings.Contains(string(e.Args), "bogus") || strings.Contains(string(e.Args)+e.Error, "hunter2") {
		t.Errorf("audit line: %+v, %s", e, e.Args)
	}

	log.mu.Lock()
	log.fail = true
	log.mu.Unlock()
	if res, err = ask(t.Context(), c, "list_devices", ""); err != nil || !res.Failed || !strings.Contains(res.Texts[0], "audit log") || !strings.Contains(res.Texts[0], "besfort check") {
		t.Errorf("without an audit line: %+v, %v", res, err)
	}
}

// slowConnector waits until its call ends, then does what the arguments say.
type slowConnector struct {
	started chan bool
	stop    chan bool // nil until a test needs calls that take long to stop
}

// late is a result that does something while the relay checks it.
type late func()

func (l late) MarshalJSON() ([]byte, error) { l(); return []byte(`"late"`), nil }

func (slowConnector) Name() string { return "slow" }
func (c slowConnector) Tools() []*sdk.Tool {
	tool := sdk.MustTool("slow", "Slow", "Waits.", sdk.Read, func(ctx context.Context, in struct {
		Do string `json:"do"`
	}) (any, error) {
		switch in.Do {
		case "crash":
			panic("password=hunter2hunter2")
		case "large":
			return strings.Repeat("x", link.MaxResult*3/4), nil
		case "hard to check":
			if c.started != nil {
				c.started <- true
			}
			slow := strings.Repeat("a%3D", 12<<20)
			return map[string]string{"a": slow, "b": slow, "c": "x", "d": "y"}, nil
		}
		c.started <- true
		<-ctx.Done()
		switch in.Do {
		case "answer late":
			return "late", nil
		case "blame the device": // as a connector does that only sees a question without an answer
			return nil, errors.New("the device did not answer in time")
		case "stop slowly":
			<-c.stop
		}
		return nil, ctx.Err()
	})
	return []*sdk.Tool{tool}
}

func TestCanceledCallsAreInTheAuditFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.jsonl")
	file, err := audit.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	log := &memAudit{}
	slow := slowConnector{started: make(chan bool, 10)}
	c := linked(t, mcpserver.Options{Audit: both{log, file}}, slow)

	for n, do := range []string{"", "answer late"} {
		ctx, cancel := context.WithCancel(t.Context())
		go func() { <-slow.started; cancel() }()
		if _, err := ask(ctx, c, "slow", `{"do":"`+do+`"}`); !errors.Is(err, link.ErrCanceled) {
			t.Errorf("err = %v", err)
		}
		if e := log.last(t, n+1); e.Outcome != audit.Canceled || e.Reason != "" || e.Person == nil || e.ResultSHA256 != "" {
			t.Errorf("canceled: %+v", e)
		}
	}
	for n, do := range []string{"", "answer late"} {
		short, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		defer cancel()
		_, err = ask(short, c, "slow", `{"do":"`+do+`"}`)
		if !errors.Is(err, link.ErrTimeLimit) {
			t.Errorf("err = %v", err)
		}
		<-slow.started
		// Whoever is first, the time limit or the caller who leaves with it: never "ok".
		if e := log.last(t, n+3); e.Outcome == audit.OK || e.ResultSHA256 != "" {
			t.Errorf("after the time limit: %+v", e)
		}
	}
	go func() { <-slow.started; c.Close() }()
	if _, err := ask(t.Context(), c, "slow", `{"do":""}`); !errors.Is(err, link.ErrDisconnected) {
		t.Errorf("err = %v", err)
	}
	if e := log.last(t, 5); e.Outcome != audit.Canceled || e.Reason != "the connection ended" {
		t.Errorf("connection ended: %+v", e)
	}
	if n, _, err := audit.VerifyFile(path); err != nil || n != 5 {
		t.Errorf("verify = %d, %v", n, err)
	}
}

// both writes every line to memory and to a file.
type both struct {
	*memAudit
	file *audit.Log
}

func (b both) Append(e audit.Event) (audit.Event, error) {
	if e, err := b.file.Append(e); err != nil {
		return e, err
	}
	return b.memAudit.Append(e)
}

func TestTheTimeLimitIsNoResult(t *testing.T) {
	log := &memAudit{}
	tools, err := mcpserver.NewTools(mcpserver.Options{Audit: log}, slowConnector{started: make(chan bool, 1)})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
	defer cancel()
	res := tools.RunLink(ctx, link.Call{Tool: "slow", Args: json.RawMessage(`{"do":"answer late"}`)})
	if e := log.last(t, 1); !res.Failed || e.Outcome != audit.Failed || !strings.Contains(e.Error, "time limit") {
		t.Errorf("%+v, %+v", res, e)
	}
}

// What can't be checked for secrets in time doesn't go out, and the caller reads why.
func TestTheCheckHasALimit(t *testing.T) {
	log := &memAudit{}
	tools, err := mcpserver.NewTools(mcpserver.Options{Audit: log, CheckTime: 50 * time.Millisecond}, slowConnector{})
	if err != nil {
		t.Fatal(err)
	}
	res := tools.RunLink(t.Context(), link.Call{Tool: "slow", Args: json.RawMessage(`{"do":"hard to check"}`)})
	if e := log.last(t, 1); !res.Failed || len(res.Texts) != 1 || !strings.Contains(res.Texts[0], "Ask for less") || e.Outcome != audit.Failed || e.ResultSHA256 != "" || !strings.Contains(e.Error, "checked for secrets") {
		t.Errorf("%.300v, %+v", res, e)
	}
}

// When nobody waits any more, the check ends too.
func TestACanceledCheckEnds(t *testing.T) {
	log := &memAudit{}
	slow := slowConnector{started: make(chan bool, 1)}
	tools, err := mcpserver.NewTools(mcpserver.Options{Audit: log, CheckTime: time.Hour}, slow)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan link.Result, 1)
	go func() {
		done <- tools.RunLink(ctx, link.Call{Tool: "slow", Args: json.RawMessage(`{"do":"hard to check"}`)})
	}()
	<-slow.started
	time.Sleep(3 * time.Second) // the relay packs and unpacks the text first, and only then looks for secrets
	cancel()
	select {
	case res := <-done:
		if e := log.last(t, 1); !res.Failed || e.Outcome != audit.Canceled || e.ResultSHA256 != "" {
			t.Errorf("%.300v, %+v", res, e)
		}
	case <-time.After(90 * time.Second): // by itself this check takes minutes, also on a fast computer
		t.Error("the check goes on")
	}
}

// A server that asks for a tool nobody offered leaves a trace.
func TestARefusedCallHasALine(t *testing.T) {
	log := &memAudit{}
	tools, err := mcpserver.NewTools(mcpserver.Options{Audit: log}, slowConnector{})
	if err != nil {
		t.Fatal(err)
	}
	res := tools.RunLink(t.Context(), link.Call{Tool: "reboot", Person: link.Party{ID: "p1", Name: "Alice"}})
	if e := log.last(t, 1); !res.Failed || e.Tool != "reboot" || e.Decision != audit.Denied || e.Reason != link.ErrUnknownTool.Error() || e.Person.Name != "Alice" {
		t.Errorf("%+v, %+v", res, e)
	}
	tools.RefusedLink(link.Call{Tool: "slow"}, link.ErrDisconnected) // while it waited
	if e := log.last(t, 2); e.Outcome != audit.Canceled || !strings.Contains(e.Reason, "connection ended") {
		t.Errorf("%+v", e)
	}
	if _, err := connectTo(t, "my-client", tools.Server()).CallTool(t.Context(), &mcp.CallToolParams{Name: "reboot"}); err == nil {
		t.Error("a local call to an unknown tool worked")
	}
	if e := log.last(t, 3); e.Tool != "reboot" || e.Decision != audit.Denied || !strings.Contains(e.Client, "my-client") {
		t.Errorf("%+v", e)
	}
}

// Denied calls must not fill the disk, and the file says how many have no line.
func TestManyDeniedCalls(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "a.jsonl")
		file, err := audit.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		log := &memAudit{}
		// One allowed call, and then the rate limit denies the calls to a tool that exists.
		tools, err := mcpserver.NewTools(mcpserver.Options{Audit: both{log, file}, CallsPerMinute: 1}, listConnector{"x"})
		if err != nil {
			t.Fatal(err)
		}
		tools.RunLink(t.Context(), link.Call{Tool: "list_read"})
		deny := func(n int) {
			for i := range n {
				tools.RunLink(t.Context(), link.Call{Tool: []string{"list_read", "reboot"}[i%2]})
			}
		}
		deny(1000)
		if e := log.last(t, 21); !strings.Contains(e.Reason, "only counted") {
			t.Errorf("the last line does not say that more follow: %+v", e)
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		if e := log.last(t, 22); e.LeftOut != 980 || e.Decision != audit.Denied {
			t.Errorf("after a minute: %+v", e)
		}
		tools.RunLink(t.Context(), link.Call{Tool: "list_read"}) // allowed again
		deny(23)
		tools.Flush() // the relay stops
		if e := log.last(t, 44); e.LeftOut != 3 {
			t.Errorf("when the relay stops: %+v", e)
		}
		time.Sleep(time.Hour)
		synctest.Wait()
		log.last(t, 44) // nothing is counted twice
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
		if n, _, err := audit.VerifyFile(path); n != 44 || err != nil {
			t.Errorf("%d lines, %v", n, err)
		}
	})
}

// A crash and a result that is too large are answers with an audit line, both ways.
func TestCrashAndSize(t *testing.T) {
	log := &memAudit{}
	var logged bytes.Buffer
	opts := mcpserver.Options{Audit: log, MaxResultBytes: 4 * link.MaxResult, Logger: slog.New(slog.NewTextHandler(&logged, nil))}
	slow := slowConnector{}
	c := linked(t, opts, slow)
	res, err := ask(t.Context(), c, "slow", `{"do":"crash"}`)
	if e := log.last(t, 1); err != nil || !res.Failed || e.Outcome != audit.Failed || !strings.HasPrefix(e.Error, "the tool crashed. ") {
		t.Errorf("crash: %+v, %v, %+v", res, err, e)
	}
	says := func(crashes int) {
		t.Helper()
		if s := logged.String(); strings.Count(s, `tool=slow panic="string at mcpserver/link_test.go:`) != crashes || strings.Contains(s, "hunter2") {
			t.Errorf("after %d crashes the log says %s", crashes, s)
		}
	}
	says(1)
	res, err = ask(t.Context(), c, "slow", `{"do":"large"}`)
	if e := log.last(t, 2); err != nil || res.Failed || !strings.Contains(res.Texts[0], "Ask for less") || !e.Truncated {
		t.Errorf("large: %.200v, %v, %+v", res, err, e)
	}
	local, err := connect(t, opts, slow).CallTool(t.Context(), &mcp.CallToolParams{Name: "slow", Arguments: map[string]any{"do": "crash"}})
	if err != nil || !local.IsError || strings.Contains(text(local), "hunter2") {
		t.Errorf("local crash: %+v, %v", local, err)
	}
	says(2)
	log.last(t, 3)
}

// Local calls and calls from a server count together.
func TestBothWaysShareTheRateLimit(t *testing.T) {
	log := &memAudit{}
	tools, err := mcpserver.NewTools(mcpserver.Options{Audit: log, CallsPerMinute: 1}, listConnector{"x"})
	if err != nil {
		t.Fatal(err)
	}
	local, err := connectTo(t, "test-client", tools.Server()).CallTool(t.Context(), &mcp.CallToolParams{Name: "list_read"})
	if err != nil || local.IsError {
		t.Errorf("the first call: %+v, %v", local, err)
	}
	if res := tools.RunLink(t.Context(), link.Call{Tool: "list_read"}); !res.Failed || !strings.Contains(res.Texts[0], "Too many calls") {
		t.Errorf("the second call: %+v", res)
	}
	if e := log.last(t, 2); e.Decision != audit.Denied || e.Reason != "rate limit" || e.Outcome != audit.Failed {
		t.Errorf("audit line: %+v", e)
	}
}

func TestALocalCallCanBeCanceled(t *testing.T) {
	log := &memAudit{}
	slow := slowConnector{started: make(chan bool, 1)}
	client := connect(t, mcpserver.Options{Audit: log}, slow)
	ctx, cancel := context.WithCancel(t.Context())
	go func() { <-slow.started; cancel() }()
	if _, err := client.CallTool(ctx, &mcp.CallToolParams{Name: "slow", Arguments: map[string]any{"do": ""}}); !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v", err)
	}
	if e := log.last(t, 1); e.Outcome != audit.Canceled {
		t.Errorf("%+v", e)
	}
}

// Without a server nobody else limits a call.
func TestALocalCallHasATimeLimit(t *testing.T) {
	// The tool stops with an error, has a result too late, or takes its device for slow.
	for _, do := range []string{"", "answer late", "blame the device"} {
		log := &memAudit{}
		client := connect(t, mcpserver.Options{Audit: log, CallTime: 20 * time.Millisecond}, slowConnector{started: make(chan bool, 1)})
		res, err := client.CallTool(t.Context(), &mcp.CallToolParams{Name: "slow", Arguments: map[string]any{"do": do}})
		if err != nil || !res.IsError || !strings.Contains(text(res), "the time limit of the call is over") {
			t.Errorf("%q: %v, %+v", do, err, res)
		}
		if e := log.last(t, 1); e.Outcome != audit.Failed || !strings.Contains(e.Error, "time limit") {
			t.Errorf("%q: %+v", do, e)
		}
	}
}

// The limit is two minutes when nobody sets another one.
func TestALocalCallEndsAfterTwoMinutes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		log := &memAudit{}
		client := connect(t, mcpserver.Options{Audit: log}, slowConnector{started: make(chan bool, 1)})
		start := time.Now()
		res, err := client.CallTool(t.Context(), &mcp.CallToolParams{Name: "slow", Arguments: map[string]any{"do": ""}})
		if took := time.Since(start); err != nil || !res.IsError || took != 2*time.Minute {
			t.Errorf("after %s: %v, %+v", took, err, res)
		}
	})
}

// A call can end while the relay still checks its result, and the check itself can crash.
func TestTheEndWhileAResultIsChecked(t *testing.T) {
	for name, c := range map[string]struct {
		during func(cancel func(), ctx context.Context)
		want   string
	}{
		"canceled": {func(cancel func(), _ context.Context) { cancel() }, audit.Canceled},
		// The end of a context reaches this test a moment before the call that hangs on it. Wait lets that pass.
		"time limit": {func(_ func(), ctx context.Context) { <-ctx.Done(); synctest.Wait() }, audit.Failed},
		"crash":      {func(func(), context.Context) { panic("no") }, audit.Failed},
	} {
		synctest.Test(t, func(t *testing.T) {
			log := &memAudit{}
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			tools, err := mcpserver.NewTools(mcpserver.Options{Audit: log}, listConnector{late(func() { c.during(cancel, ctx) })})
			if err != nil {
				t.Fatal(err)
			}
			res := tools.RunLink(ctx, link.Call{Tool: "list_read"})
			if e := log.last(t, 1); !res.Failed || e.Outcome != c.want || e.ResultSHA256 != "" {
				t.Errorf("%s: %+v, %+v", name, res, e)
			}
		})
	}
}

// A call that ends while it waits for its place was canceled, not refused.
func TestACallThatWaitedIsInTheAuditFile(t *testing.T) {
	log := &memAudit{}
	slow := slowConnector{make(chan bool, link.MaxCalls), make(chan bool)}
	defer close(slow.stop)
	c := linked(t, mcpserver.Options{Audit: log, CallsPerMinute: 1000}, slow)
	ctx, cancel := context.WithCancel(t.Context())
	for range link.MaxCalls {
		go func() { _, _ = ask(ctx, c, "slow", `{"do":"stop slowly"}`) }()
	}
	for range link.MaxCalls {
		<-slow.started
	}
	cancel()
	// The server counts them as over, the relay does not yet. So the next one waits there.
	var err error
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(time.Millisecond) {
		short, leave := context.WithCancel(t.Context())
		time.AfterFunc(50*time.Millisecond, leave)
		if _, err = ask(short, c, "slow", `{"do":""}`); !errors.Is(err, link.ErrBusy) {
			break
		}
	}
	if !errors.Is(err, link.ErrCanceled) {
		t.Errorf("err = %v", err)
	}
	if e := log.last(t, 1); e.Outcome != audit.Canceled || e.Reason != "canceled before it started" || e.Access != "read" {
		t.Errorf("%+v", e)
	}
}

// Who asks is a text from outside, like the name of a local AI client.
func TestNamesFromAServerAreChecked(t *testing.T) {
	log := &memAudit{}
	tools, err := mcpserver.NewTools(mcpserver.Options{Audit: log}, listConnector{"x"})
	if err != nil {
		t.Fatal(err)
	}
	odd := link.Party{ID: "c\u202e1", Name: "ENC c2VjcmV0c2VjcmV0c2VjcmV0"}
	tools.RunLink(t.Context(), link.Call{Tool: "list_read", Person: link.Party{ID: "p1", Name: "Al\u200bice\n" + strings.Repeat("x", 500)}, Connection: odd})
	tools.RunLink(t.Context(), link.Call{Tool: "re\u009bboot", Person: odd})
	want := audit.Party{ID: "c1", Name: "[removed by relay: secret]"}
	if e := log.last(t, 2); *e.Person != want || e.Tool != "reboot" {
		t.Errorf("refused: %+v %+v", e, e.Person)
	}
	if e := log.events[0]; *e.Connection != want || !strings.HasPrefix(e.Person.Name, "Alice xxx") || len(e.Person.Name) > 130 {
		t.Errorf("%+v, %+v", e.Person, e.Connection)
	}
}

// Arguments that are no clean JSON are refused before the tool runs.
func TestArgumentsAreCleanJSON(t *testing.T) {
	file, err := audit.Open(filepath.Join(t.TempDir(), "a.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	log := &memAudit{}
	slow := slowConnector{started: make(chan bool, 1)}
	tools, err := mcpserver.NewTools(mcpserver.Options{Audit: both{log, file}}, slow)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	large := `{"do":"` + strings.Repeat("a", 5000) + `"}`
	for i, args := range []string{`{"do":"\ud800"}`, `{"do":"","do":""}`, "{\"do\":\"\xff\"}", `{"do":"","n":12345678901234567890}`, large} {
		res := tools.RunLink(ctx, link.Call{Tool: "slow", Args: json.RawMessage(args)})
		if len(slow.started) != 0 {
			t.Fatalf("%q reached the tool", args)
		}
		why := "no clean JSON"
		if args == large {
			why = "too long"
		}
		if e := log.last(t, i+1); !res.Failed || e.Decision != audit.Denied || e.Args != nil || !strings.Contains(e.Reason, why) {
			t.Errorf("%q: %+v, %+v", args, res, e)
		}
	}
	// Spaces between the values don't count: the audit file leaves them out.
	res := tools.RunLink(ctx, link.Call{Tool: "slow", Args: json.RawMessage(`{"do":` + strings.Repeat(" ", 5000) + `"crash"}`)})
	if e := log.last(t, 6); e.Decision != audit.Allowed || !strings.Contains(string(e.Args), "crash") {
		t.Errorf("spaces: %+v, %+v", res, e)
	}
}

// The record of a call names the device, in the relay's own file and at the server.
func TestTheRecordNamesTheDevice(t *testing.T) {
	const status, list = "get_device_status", "list_devices"
	for _, x := range []struct {
		devices          []string
		tool, args, want string
		failed           bool
	}{
		{[]string{"office"}, status, "", "office", false},
		{[]string{"office"}, status, `{"device":"office"}`, "office", false},
		{[]string{"office"}, "list_firewall_rules", `{"rule_id":999}`, "office", true},
		{[]string{"office"}, status, `{"device":"nowhere"}`, "", true},
		{[]string{"office"}, list, "", "", false},
		{[]string{"office", "branch"}, status, `{"device":"office"}`, "office", false},
		{[]string{"office", "branch"}, status, `{"device":"branch"}`, "branch", false},
		{[]string{"office", "branch"}, status, "", "", true},
		{[]string{"office", "branch"}, list, "", "", false},
	} {
		log := &memAudit{}
		c := linked(t, mcpserver.Options{Audit: log}, labConnectorWith(t, x.devices...))
		res, err := ask(t.Context(), c, x.tool, x.args)
		if err != nil || res.Failed != x.failed || res.Device != x.want {
			t.Errorf("%v: %v, the server sees %+v", x, err, res)
		}
		if e := log.last(t, 1); e.Device != x.want {
			t.Errorf("%v: the audit line says %q", x, e.Device)
		}
	}
}

// askingConnector says for which devices it works.
type askingConnector struct{ devices []string }

func (askingConnector) Name() string { return "asking" }

func (c askingConnector) Tools() []*sdk.Tool {
	return []*sdk.Tool{sdk.MustTool("asking", "Asks", "Asks.", sdk.Read, func(ctx context.Context, _ struct{}) (any, error) {
		var wg sync.WaitGroup
		for _, d := range c.devices {
			wg.Go(func() { sdk.Asks(ctx, d) })
		}
		wg.Wait()
		return struct{}{}, nil
	})}
}

func TestSeveralDevicesInOneCall(t *testing.T) {
	sdk.Asks(t.Context(), "outside a call") // does nothing
	for want, devices := range map[string][]string{
		"":                           {"office", "branch"},
		"office":                     {"office", "office"},
		"[removed by relay: secret]": {"ENC c2VjcmV0c2VjcmV0c2VjcmV0"},
	} {
		log := &memAudit{}
		tools, err := mcpserver.NewTools(mcpserver.Options{Audit: log}, askingConnector{devices})
		if err != nil {
			t.Fatal(err)
		}
		res := tools.RunLink(t.Context(), link.Call{Tool: "asking"})
		if e := log.last(t, 1); e.Device != want || res.Device != want {
			t.Errorf("%v: %q and %q, want %q", devices, e.Device, res.Device, want)
		}
	}
}

// Only a server that asks gets what a finding is about, and only from a relay with a secret for it.
// An AI client never gets it.
func TestFindingsWithTheirObjects(t *testing.T) {
	review := link.Call{Tool: "review_firewall", Args: json.RawMessage(`{"limit":200}`), Person: link.Party{ID: "p1", Name: "Alice"}, Connection: link.Party{ID: "c1", Name: "Besfort"}}
	keys := map[string][]byte{"one": []byte("one"), "another": []byte("another"), "none": nil}
	marks := map[string]map[string]string{} // of the first finding, by the relay
	for name, key := range keys {
		opts := mcpserver.Options{Version: "test", Audit: &memAudit{}, FindingKey: key}
		c := linked(t, opts, labConnector(t))
		for _, objects := range []bool{true, false} {
			review.Objects = objects
			res, err := c.Call(t.Context(), review)
			if err != nil || res.Failed {
				t.Fatalf("%s: %v %+v", name, err, res)
			}
			var page struct {
				Findings []struct {
					ID      string            `json:"id"`
					Objects map[string]string `json:"objects"`
				} `json:"findings"`
			}
			if err := json.Unmarshal([]byte(res.Texts[0]), &page); err != nil || len(page.Findings) == 0 {
				t.Fatalf("%s: %v %s", name, err, res.Texts[0])
			}
			with := 0
			for _, f := range page.Findings {
				if len(f.Objects) > 0 {
					with++
				}
			}
			if want := objects && key != nil; want != (with == len(page.Findings)) || !want && (with > 0 || strings.Contains(res.Texts[0], `"objects"`)) {
				t.Errorf("%s, asked %v: %d of %d findings say what they are about", name, objects, with, len(page.Findings))
			}
			if objects {
				marks[name] = page.Findings[0].Objects
			}
		}
		local, err := connect(t, opts, labConnector(t)).CallTool(t.Context(), &mcp.CallToolParams{Name: "review_firewall", Arguments: map[string]any{"limit": 200}})
		if err != nil || local.IsError {
			t.Fatal(err)
		}
		if out, _ := json.Marshal(local); strings.Contains(string(out), "objects\\\"") || strings.Contains(string(out), `"objects"`) {
			t.Errorf("%s: an AI client gets the objects: %s", name, out)
		}
	}
	for object, mark := range marks["one"] {
		if other := marks["another"][object]; other == "" || other == mark {
			t.Errorf("%s: two relays say %q and %q", object, mark, other)
		}
	}
}

// A review that fits only without the fingerprints goes out without them.
func TestAReviewCountsMoreThanItsObjects(t *testing.T) {
	ask := func(limit int, objects bool) (text string, truncated bool) {
		t.Helper()
		log := &memAudit{}
		c := linked(t, mcpserver.Options{Version: "test", Audit: log, FindingKey: []byte("one"), MaxResultBytes: limit}, labConnector(t))
		res, err := c.Call(t.Context(), link.Call{Tool: "review_firewall", Objects: objects, Person: link.Party{ID: "p1", Name: "Alice"}, Connection: link.Party{ID: "c1", Name: "Besfort"}})
		if err != nil || res.Failed {
			t.Fatalf("%v %+v", err, res)
		}
		return res.Texts[0], strings.Contains(res.Texts[0], `"truncated":true`)
	}
	small, _ := ask(0, false)
	large, _ := ask(0, true)
	if len(large) <= len(small) || !strings.Contains(large, `"objects"`) {
		t.Fatalf("%d bytes with them, %d without", len(large), len(small))
	}
	const some = 50 // the length of a review moves a little with the time in it
	for limit, with := range map[int]bool{len(large) + some: true, len(large) - some: false, len(small) + some: false} {
		if got, truncated := ask(limit, true); truncated || strings.Contains(got, `"objects"`) != with || !strings.Contains(got, `"FGT-001"`) {
			t.Errorf("a limit of %d: %d bytes, with the objects: want %v", limit, len(got), with)
		}
	}
	if _, truncated := ask(len(small)-some, true); !truncated {
		t.Error("the review doesn't fit at all, and nobody says so")
	}
}

// What looks for secrets must let every fingerprint through. Otherwise nobody could accept some findings.
func TestFingerprintsPassTheCheck(t *testing.T) {
	mark := sdk.Fingerprint(sdk.WithFingerprint(t.Context(), []byte("secret")))
	objects := map[string]string{}
	for i := range 5_000 {
		text, err := mark(i)
		if err != nil {
			t.Fatal(err)
		}
		objects[fmt.Sprintf("policy %d", i)] = text
	}
	objects["setting password policy"], _ = mark("rules")
	res, err := guard.Check(map[string]any{"findings": []any{map[string]any{"objects": objects}}}, 2<<20)
	if err != nil || len(res.Warnings) != 0 || res.Truncated {
		t.Fatalf("%v, %+v", err, res)
	}
	for name, text := range objects {
		if !strings.Contains(string(res.JSON), `"`+name+`":"`+text+`"`) {
			t.Fatalf("%s with %s is not there", name, text)
		}
	}
}

// notebook has one tool that reads and one that writes something down.
type notebook struct{}

func (notebook) Name() string          { return "notebook" }
func (notebook) Devices() []sdk.Device { return []sdk.Device{{Name: "desk", Type: "Notebook"}} }
func (notebook) Tools() []*sdk.Tool {
	none := func(context.Context, struct{}) (any, error) { return "done", nil }
	write := sdk.MustTool("write_note", "Write", "Writes a note.", sdk.Read, none)
	write.WritesDown = true
	return []*sdk.Tool{sdk.MustTool("read_note", "Read", "Reads a note.", sdk.Read, none), write}
}

// An AI client and a server hear which tool writes something down, and that it destroys nothing.
func TestWritesDown(t *testing.T) {
	opts := mcpserver.Options{Version: "test", Audit: &memAudit{}}
	tools, err := connect(t, opts, notebook{}).ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, tool := range tools.Tools {
		h, writes := tool.Annotations, tool.Name == "write_note"
		if writes || tool.Name == "read_note" {
			seen++
		}
		if h.ReadOnlyHint == writes || h.IdempotentHint == writes || writes && (h.DestructiveHint == nil || *h.DestructiveHint) {
			t.Errorf("%s: %+v", tool.Name, h)
		}
	}
	for _, tool := range linked(t, opts, notebook{}).Tools {
		if tool.WritesDown != (tool.Name == "write_note") || tool.Access != link.ReadOnly {
			t.Errorf("over the link: %+v", tool)
		}
	}
	if seen != 2 {
		t.Errorf("%d of the two tools", seen)
	}
}

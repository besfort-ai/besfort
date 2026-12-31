// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package connectortest holds the safety tests that every connector passes.
// It takes a connector and a simulated device, runs both behind the real relay
// server and looks at what the AI client, the audit log and the device see.
package connectortest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/mcpserver"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

// Harness describes one connector and its simulated device.
type Harness struct {
	// Simulate starts a fresh simulated device that accepts only this credential.
	Simulate func(credential string) (Simulation, error)
	// Connect builds the connector for one device. It must not contact the device.
	Connect func(Device) (sdk.Connector, error)
	// SignIn is for a device that gives out its access only for a POST: the one request besides GET that the
	// connector may send. Without it there is none.
	SignIn SignIn
	// ReadPaths lists every address the connector may read on the device.
	ReadPaths []string
	// Query names what may follow the ? in these addresses, for example "vdom". With an address in front, as in
	// "/api/route?destination", it is only for that one.
	Query []string
	// Local names the tools that answer without asking the device.
	Local []string
	// Args lists the arguments to call a tool with. Without an entry the tool
	// is called once, with no arguments.
	Args map[string][]string
	// NoReason lists the paths of [Harness.ReadPaths] whose answer every tool can go on without, and none says why it
	// is missing. The check of large answers can't see there whether the connector counts, so it needs a test of its own.
	NoReason []string
}

// SignIn is the request that signs in: a POST to this path with exactly this body.
type SignIn struct {
	Path, Body string
	// Matches is for a body that is new each time, and Body then says nothing. It has to look at all of it.
	Matches func(body string) bool
}

func (in SignIn) is(r request) bool {
	right := r.body == in.Body
	if in.Matches != nil {
		right = in.Matches(r.body)
	}
	return in.Path != "" && r.method == http.MethodPost && r.address == in.Path && right && !r.override
}

// Simulation is a simulated device.
type Simulation struct {
	// Handler answers like the device does. It is served over TLS.
	Handler http.Handler
	// Serve is for a device that does not speak HTTP. It turns what arrives on the listener
	// into requests for the handler: GET for reading, anything else for the rest. And it
	// turns the JSON answers into those of the device. It ends when the listener is closed.
	Serve func(net.Listener, http.Handler)
	// ServePackets is Serve for a device that speaks UDP. The connector gets an address that
	// starts with udp://.
	ServePackets func(net.PacketConn, http.Handler)
}

// Device says how to reach the simulated device.
type Device struct {
	Name       string
	URL        string
	Credential string
	// PinSHA256 is the SHA-256 of the device's certificate, in hex. When it is
	// empty the connector has no reason to trust the device.
	PinSHA256 string
	// Timeout is the longest one request may take.
	Timeout time.Duration
}

// The checks, by the name their subtest has.
const (
	CheckSetup    = "setup"
	CheckReadOnly = "read-only"
	CheckSecrets  = "secrets"
	CheckAudit    = "audit"
	CheckLarge    = "large"
)

// Problem is one broken promise.
type Problem struct {
	Check   string
	Tool    string
	Message string
}

func (p Problem) String() string {
	if p.Tool == "" {
		return p.Check + ": " + p.Message
	}
	return p.Check + ": " + p.Tool + ": " + p.Message
}

var checks = []struct {
	name string
	run  func(*suite)
}{
	{CheckSecrets, (*suite).checkSecrets},
	{CheckAudit, (*suite).checkAudit},
	{CheckLarge, (*suite).checkLarge},
	{CheckReadOnly, (*suite).checkReadOnly}, // last, it looks at the requests of all checks
}

// gcPercent lets the test process collect garbage less often. The checks call each tool thousands of times and
// make much short-lived data, and the collector takes a good part of their time.
const gcPercent = 400

// Run runs every check as a subtest. Call it from a test in the connector's own folder.
func Run(t *testing.T, h Harness) {
	t.Helper()
	if os.Getenv("GOGC") == "" { // whoever sets it knows better
		debug.SetGCPercent(gcPercent)
	}
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	s, problems := setup(h, t.TempDir(), filepath.Base(wd))
	for _, p := range problems {
		t.Error(p)
	}
	if len(problems) > 0 {
		return
	}
	for _, c := range checks {
		t.Run(c.name, func(t *testing.T) {
			for _, p := range s.check(c.name, c.run) {
				t.Error(p)
			}
		})
	}
}

// Problems runs every check and returns what is wrong. dir holds audit files.
func Problems(h Harness, dir string) []Problem {
	s, problems := setup(h, dir, "")
	if len(problems) > 0 {
		return problems
	}
	return s.all()
}

const (
	deviceName = "simulated-device-7"
	credential = "right-5b1f0c7e9a-3d8e6b2f" //nolint:gosec // made up for the simulated device

	normalTimeout = 10 * time.Second
	// grace is what a call may take on top of the device's timeout.
	grace = 3 * time.Second
)

// call is one tool with one set of arguments.
type call struct {
	tool  string
	args  string
	local bool
	// answer is what the AI client gets from a healthy device.
	answer string
	// fields are all single values in the device's answers to this call.
	fields []field
	// addresses are all addresses this call reads.
	addresses []string
}

type suite struct {
	h        Harness
	dir      string
	calls    []*call
	requests []request // every different request the device got so far
	// wrapAudit lets a test put a faulty audit log behind the relay server.
	wrapAudit func(mcpserver.Auditor) mcpserver.Auditor

	current  string
	problems []Problem
}

func (s *suite) all() []Problem {
	var problems []Problem
	for _, c := range checks {
		problems = append(problems, s.check(c.name, c.run)...)
	}
	return problems
}

func (s *suite) check(name string, run func(*suite)) []Problem {
	s.current, s.problems = name, nil
	run(s)
	return s.problems
}

// failf records a problem once.
func (s *suite) failf(tool, format string, args ...any) {
	s.add(Problem{Check: s.current, Tool: tool, Message: fmt.Sprintf(format, args...)})
}

func (s *suite) add(p Problem) {
	if !slices.Contains(s.problems, p) {
		s.problems = append(s.problems, p)
	}
}

// setup calls every tool once against a healthy device. The checks mean nothing
// when that already fails. folder is where the connector is tested, if known.
func setup(h Harness, dir, folder string) (*suite, []Problem) {
	s := &suite{h: h, dir: dir, current: CheckSetup}
	l, err := s.newLab(labOptions{})
	if err != nil {
		s.failf("", "%v", err)
		return nil, s.problems
	}
	defer l.close()
	if name := l.conn.Name(); folder != "" && folder != name {
		s.failf("", "connector %q is tested in folder %q: the names must match", name, folder)
	}

	for _, t := range l.conn.Tools() {
		args := h.Args[t.Name]
		if len(args) == 0 {
			args = []string{`{}`}
		}
		for _, a := range args {
			c := &call{tool: t.Name, args: a, local: slices.Contains(h.Local, t.Name)}
			var mu sync.Mutex // a connector may send several requests at once
			var fields []field
			var addresses []string
			var refused string
			empty := false
			l.device.setAnswer(func(w http.ResponseWriter, r *http.Request, real answer) {
				v, _ := decode(real.body)
				mu.Lock()
				defer mu.Unlock()
				empty = empty || !hasObject(v) // also when it is not JSON
				address := r.URL.RequestURI()
				if !slices.Contains(addresses, address) {
					addresses = append(addresses, address)
				}
				noteRefused(&refused, r, real)
				eachValue(v, "", func(name string, old any) any {
					if f := (field{address, name}); !slices.Contains(fields, f) {
						fields = append(fields, f)
					}
					return old
				})
				real.write(w)
			})
			before := l.device.count()
			res := l.call(c)
			if res.failed {
				mu.Lock()
				s.failf(t.Name, "called with %s, the tool fails: %s%s", a, strings.TrimSpace(res.text), refused)
				mu.Unlock()
			}
			if asked := l.device.count() > before; asked == c.local {
				s.failf(t.Name, "asks the device: %v, listed in Local: %v", asked, c.local)
			}
			c.answer = res.text
			mu.Lock()
			if empty {
				s.failf(t.Name, "the simulated device sends an answer without a JSON object, so nothing could be planted there")
			}
			c.fields, c.addresses = slices.Clone(fields), slices.Clone(addresses)
			mu.Unlock()
			slices.SortFunc(c.fields, func(a, b field) int { return strings.Compare(a.String(), b.String()) })
			s.calls = append(s.calls, c)
		}
	}
	if lister, ok := l.conn.(sdk.DeviceLister); ok {
		l.device.setTool(deviceCheck)
		for _, d := range lister.Devices() {
			if d.Kind == "" {
				s.failf("list_devices", "doesn't say what the device is, such as a firewall: Kind is empty")
			}
			if d.Check == nil {
				continue
			}
			var mu sync.Mutex
			var refused string
			l.device.setAnswer(func(w http.ResponseWriter, r *http.Request, real answer) {
				mu.Lock()
				defer mu.Unlock()
				noteRefused(&refused, r, real)
				real.write(w)
			})
			if res := askDevice(d); res.failed {
				mu.Lock()
				s.failf(deviceCheck, "fails, although the device is healthy: %s%s", strings.TrimSpace(res.text), refused)
				mu.Unlock()
			}
		}
	}
	if len(l.tools) == 0 {
		s.failf("", "the connector has no tools")
	}
	for name := range h.Args {
		if l.tools[name] == nil {
			s.failf(name, "listed in Args, but the connector has no such tool")
		}
	}
	for _, name := range h.Local {
		if l.tools[name] == nil {
			s.failf(name, "listed in Local, but the connector has no such tool")
		}
	}
	return s, s.problems
}

// noteRefused keeps the first request that the healthy device refused, for the message.
func noteRefused(first *string, r *http.Request, real answer) {
	if real.code >= http.StatusBadRequest && *first == "" {
		*first = fmt.Sprintf(". The device answered %s %s with %d", r.Method, r.URL.RequestURI(), real.code)
	}
}

type labOptions struct {
	audit          mcpserver.Auditor
	callsPerMinute int
}

// lab is a fresh device, connector, relay server and AI client.
type lab struct {
	suite   *suite
	device  *device
	conn    sdk.Connector
	tools   map[string]*sdk.Tool
	server  *mcp.Server
	clients [behind + 1]*mcp.ClientSession // connected when they are needed
	next    int                            // the client of the next call
	working atomic.Pointer[func()]         // what to do when the connector has answered the call it works on
	log     *memoryLog                     // nil when labOptions.audit is set
}

// behind is how many answers of the connector the relay may still check while the connector gets its next call.
const behind = 3

func (s *suite) newLab(o labOptions) (*lab, error) {
	sim, err := s.h.Simulate(credential)
	if err != nil {
		return nil, fmt.Errorf("start the simulated device: %w", err)
	}
	d, err := startDevice(sim)
	if err != nil {
		return nil, fmt.Errorf("start the simulated device: %w", err)
	}
	l := &lab{suite: s, device: d, tools: map[string]*sdk.Tool{}}
	target := Device{Name: deviceName, URL: l.device.url, Credential: credential, PinSHA256: l.device.pin(), Timeout: normalTimeout}
	if l.conn, err = s.h.Connect(target); err != nil {
		l.close()
		return nil, fmt.Errorf("build the connector: %w", err)
	}
	for _, t := range l.conn.Tools() {
		l.tools[t.Name] = t
	}
	if o.audit == nil {
		l.log = &memoryLog{}
		o.audit = l.log
	}
	if s.wrapAudit != nil {
		o.audit = s.wrapAudit(o.audit)
	}
	if o.callsPerMinute == 0 {
		o.callsPerMinute = 1_000_000
	}
	l.server, err = mcpserver.New(mcpserver.Options{Version: "test", Audit: o.audit, CallsPerMinute: o.callsPerMinute}, l.watched())
	if err != nil {
		l.close()
		return nil, fmt.Errorf("the relay refuses the connector: %w", err)
	}
	if _, err = l.client(0); err != nil {
		l.close()
		return nil, err
	}
	return l, nil
}

// client is an AI client with a name of its own.
func (l *lab) client(n int) (*mcp.ClientSession, error) {
	if l.clients[n] != nil {
		return l.clients[n], nil
	}
	ctx := context.Background()
	st, ct := mcp.NewInMemoryTransports()
	if _, err := l.server.Connect(ctx, st, nil); err != nil {
		return nil, err
	}
	c, err := mcp.NewClient(&mcp.Implementation{Name: clientName(n), Version: "1"}, nil).Connect(ctx, ct, nil)
	if err == nil {
		l.clients[n] = c
	}
	return c, err
}

func clientName(n int) string { return "connectortest" + strings.Repeat("+", n) }

func (l *lab) close() {
	for _, client := range l.clients {
		if client != nil {
			_ = client.Close()
		}
	}
	l.device.close()
	l.suite.remember(l.device.seen())
}

func (s *suite) remember(requests []request) {
	for _, r := range requests {
		if !slices.Contains(s.requests, r) {
			s.requests = append(s.requests, r)
		}
	}
}

type result struct {
	text   string
	failed bool
}

// call calls a tool the way an AI client does.
func (l *lab) call(c *call) result {
	res, _ := l.begin(c)()
	return res
}

// begin starts a call and returns as soon as the connector has given its answer. The relay may still check the answer
// then, and meanwhile the connector can get its next call. So a connector works on one call after the other, whatever
// the relay still does. end waits for the relay and returns what came out and the audit lines of this call. At most
// behind calls may be without their end when the next one begins, and they end in the order in which they began.
func (l *lab) begin(c *call) (end func() (result, string)) {
	n := l.next
	l.next = (n + 1) % len(l.clients)
	client, err := l.client(n)
	if err != nil {
		return func() (result, string) { return result{text: err.Error(), failed: true}, "" }
	}
	answered := make(chan struct{})
	done := sync.OnceFunc(func() { close(answered) })
	l.working.Store(&done)
	l.device.setTool(c.tool)
	var res result
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		res = callTool(client, c)
	}()
	select {
	case <-answered:
	case <-ended: // the relay refused the call, so the connector didn't get it
	}
	l.device.setTool("")
	return func() (result, string) {
		<-ended
		if l.log == nil {
			return res, ""
		}
		return res, l.log.take(clientName(n))
	}
}

// watched is the connector for the relay. It says when a tool has given its answer.
func (l *lab) watched() sdk.Connector {
	w := watched{Connector: l.conn}
	for _, t := range l.conn.Tools() {
		w.tools = append(w.tools, watch(t, func() func() {
			if done := l.working.Load(); done != nil {
				return *done
			}
			return func() {}
		}))
	}
	if d, ok := l.conn.(sdk.DeviceLister); ok {
		return watchedDevices{w, d}
	}
	return w
}

type watched struct {
	sdk.Connector
	tools []*sdk.Tool
}

func (w watched) Tools() []*sdk.Tool { return w.tools }

type watchedDevices struct {
	watched
	lister sdk.DeviceLister
}

func (w watchedDevices) Devices() []sdk.Device { return w.lister.Devices() }

// watch is the same tool, and calls what working returns when it has given its answer. A tool that can't be built stays as
// it is, and the relay says what is wrong with it.
func watch(t *sdk.Tool, working func() func()) *sdk.Tool {
	w, err := sdk.NewTool(t.Name, t.Title, t.Description, t.Access, func(ctx context.Context, args map[string]json.RawMessage) (any, error) {
		defer working()()
		raw, err := json.Marshal(args)
		if err != nil {
			return nil, err
		}
		return t.Call(ctx, raw)
	})
	if err != nil {
		return t
	}
	w.InputSchema.AdditionalProperties.Not = nil // takes every argument, because the tool behind it looks at them
	w.InputSchema, w.WritesDown = t.InputSchema, t.WritesDown
	return w
}

func callTool(client *mcp.ClientSession, c *call) result {
	ctx, cancel := context.WithTimeout(context.Background(), normalTimeout+grace)
	defer cancel()
	res, err := client.CallTool(ctx, &mcp.CallToolParams{Name: c.tool, Arguments: json.RawMessage(c.args)})
	if err != nil {
		return result{text: err.Error(), failed: true}
	}
	var b strings.Builder
	for _, part := range res.Content {
		if t, ok := part.(*mcp.TextContent); ok {
			b.WriteString(t.Text)
			b.WriteByte('\n')
		} else {
			j, _ := json.Marshal(part)
			b.Write(j)
		}
	}
	if res.StructuredContent != nil {
		j, _ := json.Marshal(res.StructuredContent)
		b.Write(j)
	}
	return result{text: b.String(), failed: res.IsError}
}

// memoryLog keeps the lines the audit file would hold, for each client.
type memoryLog struct {
	mu    sync.Mutex
	lines map[string]string
}

func (m *memoryLog) Append(e audit.Event) (audit.Event, error) {
	b, err := json.Marshal(e)
	if err != nil {
		return e, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.lines == nil {
		m.lines = map[string]string{}
	}
	name, _, _ := strings.Cut(e.Client, " ") // without the version
	m.lines[name] += string(b) + "\n"
	return e, nil
}

// take returns the lines of a client since the last take.
func (m *memoryLog) take(client string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.lines[client]
	delete(m.lines, client)
	return s
}

// brokenLog cannot write.
type brokenLog struct{}

func (brokenLog) Append(e audit.Event) (audit.Event, error) { return e, errors.New("disk full") }

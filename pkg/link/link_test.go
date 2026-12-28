// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package link

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
)

var fast = times{
	first: time.Second, write: time.Second, ping: 50 * time.Millisecond, silence: 400 * time.Millisecond, place: 100 * time.Millisecond,
	pause: 20 * time.Millisecond, maxPause: 200 * time.Millisecond, noAnswer: 200 * time.Millisecond, stable: time.Hour, devices: 30 * time.Millisecond,
}

// directory keeps relays and codes in memory.
type directory struct {
	mu    sync.Mutex
	codes map[string]bool
	keys  map[string]ed25519.PublicKey
	down  chan bool // set while the database is away; gets a value for every question
}

func (d *directory) Enroll(_ context.Context, code string, key ed25519.PublicKey, name string) (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.down != nil {
		return "", errors.New("database away")
	}
	if !d.codes[code] {
		return "", ErrBadCode
	}
	delete(d.codes, code)
	d.keys["relay-"+name] = key
	return "relay-" + name, nil
}

func (d *directory) set(relay string, key ed25519.PublicKey) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.keys[relay] = key
}

func (d *directory) Key(_ context.Context, relay string) (ed25519.PublicKey, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.down != nil {
		d.down <- true
		return nil, errors.New("database away")
	}
	if key, ok := d.keys[relay]; ok {
		return key, nil
	}
	return nil, ErrUnknownRelay
}

// site is a server and what a relay needs to reach it.
type site struct {
	url     string
	dir     *directory
	network Network
	conns   chan *Conn
	gone    chan *Conn
}

func newSite(t *testing.T, change ...func(*Server)) *site {
	t.Helper()
	s := &site{dir: &directory{codes: map[string]bool{"code": true}, keys: map[string]ed25519.PublicKey{}}, conns: make(chan *Conn, 100), gone: make(chan *Conn, 100)}
	var h http.Handler
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Like a server that gives every request a time limit. A connection outlives it.
		ctx, cancel := context.WithTimeout(r.Context(), 2*fast.silence)
		defer cancel()
		h.ServeHTTP(w, r.WithContext(ctx))
	}))
	t.Cleanup(ts.Close)
	s.url = ts.URL
	srv := &Server{Address: ts.URL, Directory: s.dir, times: fast,
		Connected: func(ctx context.Context, c *Conn) { s.conns <- c; <-ctx.Done(); s.gone <- c }}
	for _, c := range change {
		c(srv)
	}
	var err error
	if h, err = srv.Handler(); err != nil {
		t.Fatal(err)
	}
	s.network.RootCAs = x509.NewCertPool()
	s.network.RootCAs.AddCert(ts.Certificate())
	return s
}

func (s *site) next(t *testing.T) *Conn {
	t.Helper()
	return soon(t, s.conns)
}

var readTools = []Tool{{Name: "echo", Access: ReadOnly}, {Name: "slow", Access: ReadOnly, Description: strings.Repeat("x", firstBytes)}} // more than a stranger may send

// relay enrolls a relay and keeps it connected until the test ends. The channel gets what
// Connect returns.
func (s *site) relay(t *testing.T, change ...func(*Relay)) chan error {
	t.Helper()
	id, key, err := Enroll(t.Context(), s.url, s.network, "code", "office")
	if err != nil {
		t.Fatal(err)
	}
	r := &Relay{Server: s.url, Network: s.network, ID: id, Key: key, Version: "1.2.3", Tools: readTools, Run: (&tools{}).run, times: fast}
	for _, f := range change {
		f(r)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.Connect(ctx) }()
	t.Cleanup(cancel)
	return done
}

func wantErr(t *testing.T, got, want error) {
	t.Helper()
	if !errors.Is(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func soon[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(5 * time.Second):
		t.Fatal("nothing happened within 5 seconds")
		panic("unreachable")
	}
}

func TestConnectsThroughAProxy(t *testing.T) {
	s := newSite(t)
	var tunnels atomic.Int64
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tunnels.Add(1)
		out, err := net.Dial("tcp", r.Host)
		if err != nil {
			t.Error(err)
			return
		}
		in, _, _ := w.(http.Hijacker).Hijack()
		_, _ = io.WriteString(in, "HTTP/1.1 200 OK\r\n\r\n")
		go func() { _, _ = io.Copy(out, in); _ = out.Close() }()
		go func() { _, _ = io.Copy(in, out); _ = in.Close() }()
	}))
	t.Cleanup(proxy.Close)
	s.network.Proxy, _ = url.Parse(proxy.URL)
	s.relay(t)
	c := s.next(t)
	if c.Relay != "relay-office" || c.Version != "1.2.3" || len(c.Tools) != 2 {
		t.Errorf("the server sees %+v", c)
	}
	time.Sleep(3 * fast.silence) // the signs of life keep a quiet connection
	if len(s.gone) != 0 || len(s.conns) != 0 {
		t.Error("the quiet connection was lost")
	}
	if n := tunnels.Load(); n != 2 { // one for the code, one for the connection
		t.Errorf("%d tunnels through the proxy", n)
	}
	// A server on the same computer can do without HTTPS, and then the proxy could read the code.
	local := httptest.NewServer(http.NotFoundHandler())
	defer local.Close()
	_, _, _ = Enroll(t.Context(), local.URL, s.network, "code", "office")
	if n := tunnels.Load(); n != 2 {
		t.Error("the proxy got a code without HTTPS")
	}
}

func TestEnroll(t *testing.T) {
	s := newSite(t)
	if _, _, err := Enroll(t.Context(), s.url, s.network, "code", "office"); err != nil {
		t.Fatal(err)
	}
	_, _, err := Enroll(t.Context(), s.url, s.network, "code", "office")
	wantErr(t, err, ErrBadCode) // it is used up
	if _, _, err := Enroll(t.Context(), s.url, Network{}, "code", "office"); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Errorf("an unknown certificate: %v", err)
	}
	other := newSite(t)
	redirect := httptest.NewTLSServer(http.RedirectHandler(other.url+EnrollPath, http.StatusTemporaryRedirect))
	defer redirect.Close()
	other.network.RootCAs.AddCert(redirect.Certificate())
	if _, _, err := Enroll(t.Context(), redirect.URL, other.network, "code", "office"); err == nil || len(other.dir.keys) != 0 {
		t.Errorf("a code must not follow a redirect: %v", err)
	}
	// None of these may use up the code.
	fresh := newSite(t)
	if _, _, err := Enroll(t.Context(), fresh.url, fresh.network, "code", ""); err == nil || !strings.Contains(err.Error(), "name") {
		t.Errorf("a relay without a name: %v", err)
	}
	client := fresh.network.client()
	key := strings.Repeat("A", 43) + "="
	for body, want := range map[string]string{
		`{"protocol":2,"code":"code","name":"x","public_key":"` + key + `"}`:  "version",
		`{"protocol":1,"code":"code","name":"x","public_key":"AAAA"}`:         "bad_code",
		`{"protocol":1,"code":"code","public_key":"` + key + `"}`:             "bad_code",
		`{"protocol":1,"code":"other","name":"x","public_key":"` + key + `"}`: "bad_code",
		`[`: "failed", `{"code":"` + strings.Repeat("x", 5000) + `"}`: "failed",
	} {
		r, err := client.Post(fresh.url+EnrollPath, "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		answer, _ := io.ReadAll(r.Body)
		if r.StatusCode < 400 || !strings.Contains(string(answer), `"reason":"`+want+`"`) {
			t.Errorf("%.60s = %d %s", body, r.StatusCode, answer)
		}
	}
	if len(fresh.dir.keys) != 0 || !fresh.dir.codes["code"] {
		t.Error("a refused request used up the code")
	}
	fresh.dir.mu.Lock()
	fresh.dir.down = make(chan bool)
	fresh.dir.mu.Unlock()
	if _, _, err := Enroll(t.Context(), fresh.url, fresh.network, "code", "office"); err == nil || !strings.Contains(err.Error(), "at the other end: try again later") {
		t.Errorf("with the server's database away: %v", err)
	}
}

func TestAddress(t *testing.T) {
	for in, want := range map[string]string{
		"https://Besfort.Example.com": "https://besfort.example.com", "https://a.example:443/": "https://a.example", "https://a.example:8443": "https://a.example:8443",
		"http://localhost:8080": "http://localhost:8080", "http://127.0.0.1": "http://127.0.0.1", "https://[::1]:9": "https://[::1]:9",
		"http://a.example": "", "a.example": "", "https://a.example/x": "", "https://u:p@a.example": "", "https://a.example?x=1": "", "ftp://localhost": "", "": "",
	} {
		if got, err := Address(in); got != want || (err == nil) != (want != "") {
			t.Errorf("%q = %q, %v, want %q", in, got, err, want)
		}
	}
}

// raw is one end that sends whatever a test wants.
func raw(t *testing.T, s *site) wire {
	t.Helper()
	ws, _, err := websocket.Dial(t.Context(), s.url+LinkPath, &websocket.DialOptions{HTTPClient: s.network.client()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ws.CloseNow() })
	return newWire(ws, fast)
}

// connect is a relay that does only the first steps by itself.
func (s *site) connect(t *testing.T, id string, key ed25519.PrivateKey) wire {
	t.Helper()
	w := raw(t, s)
	s.firstSteps(t, w, id, key)
	return w
}

func (s *site) firstSteps(t *testing.T, w wire, id string, key ed25519.PrivateKey) {
	t.Helper()
	ch := w.want(t, kindChallenge).Challenge
	_ = w.send(t.Context(), message{Kind: kindAuth, Protocol: 1, Relay: id, Signature: sign(key, s.url, id, ch)})
	w.want(t, kindWelcome)
	_ = w.send(t.Context(), message{Kind: kindHello, Version: "1", Tools: readTools})
}

func (w wire) want(t *testing.T, kind string) message {
	t.Helper()
	m, err := w.receive(t.Context(), time.Second)
	for err == nil && m.Kind == kindPing && kind != kindPing {
		m, err = w.receive(t.Context(), time.Second)
	}
	if err != nil || m.Kind != kind {
		t.Fatalf("got %+v, %v, want %s", m, err, kind)
	}
	return m
}

func TestOnlyTheRightRelayGetsIn(t *testing.T) {
	s := newSite(t)
	id, key, err := Enroll(t.Context(), s.url, s.network, "code", "office")
	if err != nil {
		t.Fatal(err)
	}
	_, stranger, _ := ed25519.GenerateKey(nil)
	s.dir.set("twin", key.Public().(ed25519.PublicKey)) // the id counts, also with the same key
	old := raw(t, s).want(t, kindChallenge).Challenge
	for name, c := range map[string]struct {
		relay   string
		version int
		sign    func(challenge []byte) []byte
		want    string
	}{
		"right":          {id, 1, func(ch []byte) []byte { return sign(key, s.url, id, ch) }, ""},
		"another key":    {id, 1, func(ch []byte) []byte { return sign(stranger, s.url, id, ch) }, "signature"},
		"old answer":     {id, 1, func([]byte) []byte { return sign(key, s.url, id, old) }, "signature"},
		"another server": {id, 1, func(ch []byte) []byte { return sign(key, "https://other.example", id, ch) }, "signature"},
		"another relay":  {"twin", 1, func(ch []byte) []byte { return sign(key, s.url, id, ch) }, "signature"},
		"no signature":   {id, 1, func([]byte) []byte { return nil }, "signature"},
		"unknown relay":  {"x", 1, func(ch []byte) []byte { return sign(key, s.url, "x", ch) }, "unknown_relay"},
		"no relay":       {"", 1, func([]byte) []byte { return nil }, "unknown_relay"},
		"other version":  {id, 2, func(ch []byte) []byte { return sign(key, s.url, id, ch) }, "version"},
	} {
		w := raw(t, s)
		signature := c.sign(w.want(t, kindChallenge).Challenge)
		if err := w.send(t.Context(), message{Kind: kindAuth, Protocol: c.version, Relay: c.relay, Signature: signature}); err != nil {
			t.Fatal(err)
		}
		if c.want == "" {
			w.want(t, kindWelcome)
		} else if got := w.want(t, kindRefused); got.Reason != c.want {
			t.Errorf("%s: %q, want %q", name, got.Reason, c.want)
		}
	}
	if len(s.conns) != 0 {
		t.Error("connected without a hello")
	}
}

func TestARefusedRelayStopsAndSaysWhy(t *testing.T) {
	s := newSite(t)
	stopped := s.relay(t)
	c := s.next(t)
	s.dir.mu.Lock()
	clear(s.dir.keys) // an administrator disconnects it
	s.dir.mu.Unlock()
	c.Close()
	wantErr(t, soon(t, stopped), ErrUnknownRelay)

	elsewhere := newSite(t, func(s *Server) { s.Address = "https://other.example" })
	stopped = elsewhere.relay(t)
	wantErr(t, soon(t, stopped), ErrSignature)

	newer := fake(t, func(_ int, w wire) {
		_ = w.send(t.Context(), message{Kind: kindChallenge, Protocol: 2, Challenge: make([]byte, challengeSize)})
		_, _ = w.receive(t.Context(), time.Second)
		_ = w.send(t.Context(), message{Kind: kindRefused, Reason: "version"})
	})
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	wantErr(t, newer.Connect(ctx), ErrVersion)
}

// fake is a relay whose server does what the test says.
func fake(t *testing.T, meet func(try int, w wire)) *Relay {
	t.Helper()
	var tries atomic.Int64
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		try := int(tries.Add(1))
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer ws.CloseNow()
		meet(try, newWire(ws, fast))
	}))
	t.Cleanup(ts.Close)
	roots := x509.NewCertPool()
	roots.AddCert(ts.Certificate())
	_, key, _ := ed25519.GenerateKey(nil)
	return &Relay{Server: ts.URL, Network: Network{RootCAs: roots}, ID: "x", Key: key, Version: "1", Run: (&tools{}).run, times: fast}
}

func TestALostConnection(t *testing.T) {
	s := newSite(t)
	s.relay(t)
	for range 3 { // the relay comes back by itself, every time
		c := s.next(t)
		c.Close()
		if soon(t, s.gone) != c {
			t.Error("another connection ended")
		}
	}
	// A server that has a problem of its own does not stop the relay for good.
	c := s.next(t)
	asked := make(chan bool, 100)
	s.dir.mu.Lock()
	s.dir.down = asked
	s.dir.mu.Unlock()
	c.Close()
	soon(t, asked)
	soon(t, asked)
	s.dir.mu.Lock()
	s.dir.down = nil
	s.dir.mu.Unlock()
	s.next(t)
}

// Both ends notice when the other one is there but says nothing any more.
func TestSilence(t *testing.T) {
	s := newSite(t)
	id, key, err := Enroll(t.Context(), s.url, s.network, "code", "office")
	if err != nil {
		t.Fatal(err)
	}
	s.connect(t, id, key)
	c := s.next(t)
	if soon(t, s.gone) != c {
		t.Error("another connection ended")
	}

	ended := make(chan error, 1)
	r := fake(t, func(_ int, server wire) {
		_ = server.send(t.Context(), message{Kind: kindChallenge, Protocol: 1, Challenge: make([]byte, challengeSize)})
		_, err := server.receive(t.Context(), time.Second)
		_ = server.send(t.Context(), message{Kind: kindWelcome})
		for err == nil {
			_, err = server.receive(t.Context(), 3*time.Second)
		}
		ended <- err
	})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() { _ = r.Connect(ctx) }()
	soon(t, ended)
}

func TestTheRelayWaitsLongerEachTime(t *testing.T) {
	r := fake(t, func(try int, w wire) {
		if try != 9 {
			return // away
		}
		_ = w.send(t.Context(), message{Kind: kindChallenge, Protocol: 1, Challenge: make([]byte, challengeSize)})
		_, _ = w.receive(t.Context(), time.Second)
		_ = w.send(t.Context(), message{Kind: kindWelcome})
		time.Sleep(1500 * time.Millisecond)
	})
	// A failed try is over long before a second, also on a slow computer. And as in a real relay, the
	// longest pause is longer than a connection has to last: a pause must not count as a good connection.
	r.times.stable, r.times.silence = time.Second, time.Minute
	r.times.pause, r.times.maxPause = 150*time.Millisecond, 1500*time.Millisecond
	r.times.noAnswer = 300 * time.Millisecond // this server answers
	// Twice as long every time, up to the limit, and short again after a good connection.
	waitsAre(t, r, 150, 300, 600, 1200, 1500, 1500, 1500, 1500, 150, 300)
}

// Without a network, the relay soon tries again: nobody is there whom a long pause would spare.
func TestTheRelayComesBackSoonWithTheNetwork(t *testing.T) {
	r := fake(t, func(int, wire) {})
	r.times.pause, r.times.maxPause, r.times.noAnswer = 100*time.Millisecond, time.Minute, 200*time.Millisecond
	r.Server = "http://127.0.0.1:1" // nobody listens there
	waitsAre(t, r, 100, 200, 200, 200)
}

// waitsAre looks at the pauses before the next tries. Each has a random part, so it lasts at least half as
// long as in want, in milliseconds.
func waitsAre(t *testing.T, r *Relay, want ...time.Duration) {
	t.Helper()
	waits := make(chan time.Duration, 100)
	r.Log = slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
		if a.Key == "next_try_in" {
			wait, err := time.ParseDuration(a.Value.String())
			if err != nil || a.Value.Kind() != slog.KindString {
				t.Errorf("%v isn't written for people", a.Value)
			}
			waits <- wait
		}
		return a
	}}))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() { _ = r.Connect(ctx) }()
	for n, most := range want {
		most *= time.Millisecond
		if wait := soon(t, waits); wait < most/2 || wait > most {
			t.Errorf("pause %d was %v, want %v to %v", n+1, wait, most/2, most)
		}
	}
}

func TestTheListOfTools(t *testing.T) {
	many := make([]Tool, MaxTools+1)
	for i := range many {
		many[i] = Tool{Name: fmt.Sprintf("tool_%d", i), Access: ReadOnly}
	}
	if err := checkTools(many[:MaxTools]); err != nil {
		t.Errorf("%d tools: %v", MaxTools, err)
	}
	s := newSite(t)
	for name, c := range map[string]struct {
		tools []Tool
		want  string
	}{
		"writes":      {[]Tool{{Name: "reboot", Access: "write"}}, "does not only read"},
		"no access":   {[]Tool{{Name: "reboot"}}, "does not only read"},
		"another way": {[]Tool{{Name: "reboot", Access: "Read"}}, "does not only read"},
		"too many":    {many, "501 tools"},
		"twice":       {[]Tool{many[0], many[0]}, "there twice"},
		"odd name":    {[]Tool{{Name: "a b", Access: ReadOnly}}, "not valid"},
		"too large":   {[]Tool{{Name: "echo", Access: ReadOnly, Description: strings.Repeat("x", toServer)}}, "too large"},
		"no schema":   {[]Tool{{Name: "echo", Access: ReadOnly, InputSchema: json.RawMessage("{")}}, "not valid"},
	} {
		r := &Relay{Server: s.url, ID: "x", Key: make([]byte, ed25519.PrivateKeySize), Version: "1", Run: (&tools{}).run, Tools: c.tools}
		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		if err := r.Connect(ctx); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
		cancel()
	}
}

// The relay does not even start with such a tool, see TestTheListOfTools. One that offers it
// anyway is not connected.
func TestNothingThatWrites(t *testing.T) {
	logs := make(chan string, 100)
	s := newSite(t, func(s *Server) { s.Log = slog.New(slog.NewTextHandler(lines(logs), nil)) })
	id, key, _ := Enroll(t.Context(), s.url, s.network, "code", "office")
	for _, silent := range []bool{false, true} { // one that says nothing about itself does not stay either
		w := raw(t, s)
		ch := w.want(t, kindChallenge).Challenge
		_ = w.send(t.Context(), message{Kind: kindAuth, Protocol: 1, Relay: id, Signature: sign(key, s.url, id, ch)})
		w.want(t, kindWelcome)
		if !silent {
			_ = w.send(t.Context(), message{Kind: kindHello, Version: "1", Tools: []Tool{{Name: "reboot", Access: "write"}}})
			if m := w.want(t, kindRefused); m.Reason != "message" { // and hears why
				t.Errorf("the relay hears %q", m.Reason)
			}
		}
		start := time.Now()
		if _, err := w.receive(t.Context(), 3*time.Second); err == nil || len(s.conns) != 0 || time.Since(start) >= 3*time.Second {
			t.Errorf("silent %v: accepted, or not cut off: %v", silent, err)
		}
		if line := soon(t, logs); !strings.Contains(line, "a relay was refused") || !strings.Contains(line, "relay="+id) {
			t.Errorf("silent %v: the log says %s", silent, line)
		}
	}
}

// send sends what no honest end would.
func send(t *testing.T, w wire, what string) {
	t.Helper()
	large := map[string]string{"huge": `{"kind":"auth","protocol":2,"reason":"` + strings.Repeat("x", toServer) + `"}`,
		"5 KB": `{"kind":"auth","protocol":2,"reason":"` + strings.Repeat("x", 5000) + `"}`, "deep": strings.Repeat("[", 60<<10)}
	switch what {
	case "endless":
		out, err := w.ws.Writer(t.Context(), websocket.MessageText)
		for err == nil { // one byte at a time, and never an end
			_, err = out.Write([]byte("x"))
			time.Sleep(20 * time.Millisecond)
		}
	case "binary":
		_ = w.ws.Write(t.Context(), websocket.MessageBinary, []byte{0, 1, 2})
	default:
		if text := large[what]; text != "" {
			what = text
		}
		_ = w.ws.Write(t.Context(), websocket.MessageText, []byte(what))
	}
}

func TestBrokenMessages(t *testing.T) {
	// Only the message may end a connection here, and not a computer that stands still for a moment.
	const silence = 20 * time.Second
	s := newSite(t, func(s *Server) { s.times.silence = silence })
	s.relay(t, func(r *Relay) { r.times.silence = silence })
	good := s.next(t)
	for _, what := range []string{"endless", "binary", "huge", "5 KB", "deep", "", "null", `{"kind":"auth"}`, `{"kind":"hello","version":"1"}`} {
		// From a stranger to the server.
		w := raw(t, s)
		w.want(t, kindChallenge)
		go send(t, w, what)
		if m, err := w.receive(t.Context(), 3*time.Second); err == nil || errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("the server answers %q with %+v, or does not cut it off: %v", what, m, err)
		}
	}
	if len(s.gone) != 0 || good == nil {
		t.Error("another relay noticed it")
	}
	for _, what := range []string{"binary", "huge", "deep", "", "null", `{"kind":"hello"}`} {
		// From the server to the relay, which then connects again.
		send(t, good.wire, what)
		good = s.next(t)
	}
	// From a known relay to the server.
	id, key := "relay-second", ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	s.dir.set(id, key.Public().(ed25519.PublicKey))
	for _, what := range []string{"binary", "huge", "deep", "null", `{"kind":"hello"}`, "", `{"kind":"something new"}`} {
		w := s.connect(t, id, key)
		go w.keepAlive(t.Context()) // so that only the message can end the connection
		c := s.next(t)
		for len(s.gone) > 0 {
			<-s.gone
		}
		go send(t, w, what)
		if what == `{"kind":"something new"}` { // a later version may add kinds
			time.Sleep(200 * time.Millisecond)
			if len(s.gone) != 0 {
				t.Error("an unknown kind ended the connection")
			}
		} else if soon(t, s.gone) != c {
			t.Errorf("%.20q ended another connection", what)
		}
	}
}

// A small text must not become a lot of memory, whatever kind it says it is.
func TestManyEmptyEntriesTakeNoMemory(t *testing.T) {
	tools := `"tools":[{}` + strings.Repeat(",{}", 600_000) + `]}`
	texts := `"id":1,"result":{"texts":[""` + strings.Repeat(`,""`, 600_000) + `]}}`
	for _, start := range []string{`{"kind":"hello","version":"1",` + tools, `{"kind":"ping",` + tools, `{"kind":"result",` + texts, `{"kind":"ping",` + texts} {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		_, err := parse([]byte(start))
		runtime.ReadMemStats(&after)
		wantErr(t, err, ErrMessage)
		if used := after.TotalAlloc - before.TotalAlloc; used > 5<<20 {
			t.Errorf("%.40s: a message of %d KB took %d KB", start, len(start)>>10, used>>10)
		}
	}
}

func TestARelayHasOneConnection(t *testing.T) {
	s := newSite(t)
	id, key := "relay-second", ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	s.dir.set(id, key.Public().(ed25519.PublicKey))
	go s.connect(t, id, key).keepAlive(t.Context())
	old := s.next(t)
	for range 2 {
		go s.connect(t, id, key).keepAlive(t.Context())
		now := s.next(t)
		if gone := soon(t, s.gone); gone != old {
			t.Error("the new connection must end the one before")
		}
		old = now
	}
	time.Sleep(2 * fast.silence)
	if len(s.gone) != 0 {
		t.Error("the new connection ended as well")
	}
}

// Two relays with the same key take the place from each other. Each one's log says so.
func TestARelayHearsThatAnotherTookItsPlace(t *testing.T) {
	server, logs := make(chan string, 100), make(chan string, 100)
	s := newSite(t, func(s *Server) { s.Log = slog.New(slog.NewTextHandler(lines(server), nil)) })
	id, key := "relay-second", ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	s.dir.set(id, key.Public().(ed25519.PublicKey))
	first := &Relay{Server: s.url, ID: id, Key: key, Version: "1", Tools: readTools, Network: s.network, times: fast,
		Run: func(context.Context, Call) Result { return Result{} }, Log: slog.New(slog.NewTextHandler(lines(logs), nil))}
	first.times.pause = time.Minute // so that it doesn't take the place back at once
	go func() { _ = first.Connect(t.Context()) }()
	s.next(t)
	soon(t, logs) // connected
	go s.connect(t, id, key).keepAlive(t.Context())
	if line := soon(t, logs); !strings.Contains(line, "another relay connected with the same key") {
		t.Errorf("the relay's log says %s", line)
	}
	// The server can't tell whether it is the same relay that came back.
	if line := soon(t, server); !strings.Contains(line, "the relay came back, or a second one uses its key") {
		t.Errorf("the server's log says %s", line)
	}
}

// The same is true for a relay that has not said yet what it can do.
func TestAPlaceTakenBeforeTheHello(t *testing.T) {
	logs := make(chan string, 100)
	s := newSite(t, func(s *Server) {
		s.Log, s.times.first = slog.New(slog.NewTextHandler(lines(logs), nil)), time.Minute
	})
	id, key := "relay-second", ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	s.dir.set(id, key.Public().(ed25519.PublicKey))
	first := raw(t, s)
	ch := first.want(t, kindChallenge).Challenge
	_ = first.send(t.Context(), message{Kind: kindAuth, Protocol: 1, Relay: id, Signature: sign(key, s.url, id, ch)})
	first.want(t, kindWelcome)
	go s.connect(t, id, key).keepAlive(t.Context())
	if line := soon(t, logs); !strings.Contains(line, "relay="+id) || !strings.Contains(line, "a newer connection with the same key") {
		t.Errorf("the log says %s", line)
	}
}

// Before a relay is connected the logs are as careful: no text of the other end, and a plain reason.
func TestFirstStepsSayWhyTheyFailed(t *testing.T) {
	const secret = "text of a stranger"
	for name, c := range map[string]struct {
		after func(w wire)
		log   string
	}{
		"a farewell": {func(w wire) { _ = w.ws.Close(websocket.StatusNormalClosure, secret) }, "the other end closed the connection (code 1000)"},
		"nothing":    {func(wire) {}, "nothing came from the other end for too long"},
	} {
		t.Run("server: "+name, func(t *testing.T) {
			logs := make(chan string, 100)
			s := newSite(t, func(s *Server) { s.Log = slog.New(slog.NewTextHandler(lines(logs), nil)) })
			c.after(raw(t, s))
			if line := soon(t, logs); !strings.Contains(line, c.log) || strings.Contains(line, secret) {
				t.Errorf("the log says %s", line)
			}
		})
		t.Run("relay: "+name, func(t *testing.T) {
			logs := make(chan string, 100)
			r := fake(t, func(_ int, server wire) {
				c.after(server)
				<-t.Context().Done()
			})
			r.Log = slog.New(slog.NewTextHandler(lines(logs), nil))
			go func() { _ = r.Connect(t.Context()) }()
			if line := soon(t, logs); !strings.Contains(line, c.log) || strings.Contains(line, secret) {
				t.Errorf("the log says %s", line)
			}
		})
	}
}

// A relay that no longer reads is not dropped in silence, whatever message gets stuck.
func TestARelayThatDoesNotReadIsInTheLog(t *testing.T) {
	for name, fill := range map[string]func(ctx context.Context, c *Conn){
		"calls": func(ctx context.Context, c *Conn) {
			args := `{"a":"` + strings.Repeat("a", MaxArgs-10) + `"}`
			for ctx.Err() == nil {
				short, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
				_, err := call(c, short, readTools[0].Name, args)
				cancel()
				if errors.Is(err, ErrDisconnected) {
					return
				}
			}
		},
		"signs of life": func(ctx context.Context, c *Conn) {
			w := c.wire
			w.times.ping = time.Microsecond
			for range 4 { // so that fewer of the small ones fill the line
				_ = w.sendRaw(ctx, make([]byte, 512<<10))
			}
			w.keepAlive(ctx)
		},
	} {
		t.Run(name, func(t *testing.T) {
			logs := make(chan string, 100)
			s := newSite(t, func(s *Server) {
				s.Log = slog.New(slog.NewTextHandler(lines(logs), nil))
				s.times.write, s.times.silence = 300*time.Millisecond, time.Minute
			})
			id, key := "relay-second", ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
			s.dir.set(id, key.Public().(ed25519.PublicKey))
			go s.connect(t, id, key).keepAlive(t.Context()) // reads nothing
			start := time.Now()
			fill(t.Context(), s.next(t))
			if line := soon(t, logs); !strings.Contains(line, id) || !strings.Contains(line, "does not read what is sent to it") {
				t.Errorf("after %s the log says %s", time.Since(start), line)
			}
		})
	}
}

// A relay that goes away is in the log too when a call is just on its way out. That call can notice
// it before the server does, so one try says little.
func TestARelayThatGoesAwayDuringACallIsInTheLog(t *testing.T) {
	for i := range 5 {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			t.Parallel()
			logs := make(chan string, 100)
			s := newSite(t, func(s *Server) {
				s.Log = slog.New(slog.NewTextHandler(lines(logs), nil))
				s.times.write, s.times.silence, s.times.ping = time.Minute, time.Minute, time.Minute
			})
			var line *net.TCPConn
			client := s.network.client()
			client.Transport.(*http.Transport).DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
				conn, err := new(net.Dialer).DialContext(ctx, network, address)
				line, _ = conn.(*net.TCPConn)
				return conn, err
			}
			ws, _, err := websocket.Dial(t.Context(), s.url+LinkPath, &websocket.DialOptions{HTTPClient: client})
			if err != nil {
				t.Fatal(err)
			}
			defer ws.CloseNow()
			id, key := "relay-second", ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
			s.dir.set(id, key.Public().(ed25519.PublicKey))
			s.firstSteps(t, newWire(ws, fast), id, key) // and then it reads nothing
			c := s.next(t)
			// Calls fill the line. How many it takes depends on the system, so nothing here may wait for
			// one of them to be read.
			args := `{"a":"` + strings.Repeat("a", MaxArgs-10) + `"}`
			for since := time.Now(); time.Since(since) < 200*time.Millisecond; {
				short, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
				_, err := call(c, short, readTools[0].Name, args)
				cancel()
				if errors.Is(err, ErrDisconnected) {
					t.Fatal("the connection ended before the line was full")
				}
				if len(c.wire.turn) == 0 {
					since = time.Now()
				}
			}
			_ = line.SetLinger(0)
			_ = line.Close()
			if got := soon(t, logs); !strings.Contains(got, id) || !strings.Contains(got, errGone.Error()) {
				t.Fatalf("the log says %s", got)
			}
		})
	}
}

// The server's log says in the relay's own words why a connection ended, and so does the relay's.
func TestBothEndsSayWhyTheConnectionEnded(t *testing.T) {
	const secret = "text of the relay"
	id, key := "relay-second", ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	for name, c := range map[string]struct {
		end         func(w wire)
		log, reason string
	}{
		"a list of devices without a time": {func(w wire) { send(t, w, `{"kind":"devices","devices":[{"name":"fw","type":"FortiGate"}]}`) }, `devices\" lacks something`, "message"},
		"a time that is none":              {func(w wire) { send(t, w, `{"kind":"devices","devices":[{"since":"`+secret+`"}]}`) }, "a field does not fit", "message"},
		"too many devices":                 {func(w wire) { send(t, w, `{"kind":"devices","devices":[{}`+strings.Repeat(",{}", MaxDevices)+`]}`) }, "more than 500 entries", "message"},
		"no JSON":                          {func(w wire) { send(t, w, secret) }, "it is not JSON", "message"},
		"a message that is too large":      {func(w wire) { send(t, w, "huge") }, "the message is too large", ""},
		"a farewell":                       {func(w wire) { _ = w.ws.Close(websocket.StatusNormalClosure, secret) }, "the relay stopped, or the network", ""},
		"nothing any more":                 {func(wire) {}, "nothing came from the other end for too long", ""},
	} {
		t.Run(name, func(t *testing.T) {
			logs := make(chan string, 100)
			s := newSite(t, func(s *Server) {
				s.Log = slog.New(slog.NewTextHandler(lines(logs), nil))
				if name != "nothing any more" {
					s.times.silence = 20 * time.Second // for a slow computer
				}
			})
			s.dir.set(id, key.Public().(ed25519.PublicKey))
			w := s.connect(t, id, key)
			s.next(t)
			go c.end(w)
			line := soon(t, logs)
			if !strings.Contains(line, "the connection to a relay ended") || !strings.Contains(line, id) || !strings.Contains(line, c.log) || strings.Contains(line, secret) {
				t.Errorf("the log says %s", line)
			}
			if c.reason != "" {
				if m := w.want(t, kindRefused); m.Reason != c.reason {
					t.Errorf("the relay hears %q, want %q", m.Reason, c.reason)
				}
			}
			soon(t, s.gone)
			if len(logs) != 0 {
				t.Errorf("one more line: %s", <-logs)
			}
		})
	}
	// Whoever ends the connection on the server knows why.
	logs := make(chan string, 100)
	s := newSite(t, func(s *Server) { s.Log = slog.New(slog.NewTextHandler(lines(logs), nil)) })
	s.relay(t)
	c := s.next(t)
	c.Close()
	soon(t, s.gone)
	time.Sleep(100 * time.Millisecond)
	if len(logs) != 0 {
		t.Errorf("the log says %s", <-logs)
	}
}

// A relay that starts with a message the server does not take hears so, and its log says it.
func TestARelayHearsThatItsMessageIsNotValid(t *testing.T) {
	logs := make(chan string, 100)
	r := fake(t, func(try int, server wire) {
		_ = server.send(t.Context(), message{Kind: kindChallenge, Protocol: 1, Challenge: make([]byte, challengeSize)})
		_, _ = server.receive(t.Context(), time.Second)
		_ = server.send(t.Context(), message{Kind: kindWelcome})
		_, _ = server.receive(t.Context(), time.Second)
		if try == 1 {
			_ = server.send(t.Context(), message{Kind: kindRefused, Reason: reasonOf(ErrNotTaken)})
			return
		}
		_ = server.ws.Close(websocket.StatusMessageTooBig, "")
	})
	r.Log = slog.New(slog.NewTextHandler(lines(logs), nil))
	go func() { _ = r.Connect(t.Context()) }()
	for _, why := range []error{ErrNotTaken, ErrTooLarge} {
		soon(t, logs) // connected
		if line := soon(t, logs); !strings.Contains(line, why.Error()) {
			t.Errorf("the log says %s, want %v", line, why)
		}
	}
}

// A relay whose line hangs does not keep the place from its next connection.
func TestAConnectionThatHangsMakesRoom(t *testing.T) {
	s := newSite(t)
	id, key := "relay-second", ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	s.dir.set(id, key.Public().(ed25519.PublicKey))
	go s.connect(t, id, key).keepAlive(t.Context()) // reads nothing
	old := s.next(t)
	full := old.wire
	full.times.write = time.Minute
	go func() { _ = full.sendRaw(t.Context(), make([]byte, 32<<20)) }()
	time.Sleep(100 * time.Millisecond)
	start := time.Now()
	go s.connect(t, id, key).keepAlive(t.Context())
	if gone := soon(t, s.gone); gone != old || time.Since(start) > time.Second {
		t.Errorf("it took %s", time.Since(start))
	}
	s.next(t)
}

type lines chan string

func (l lines) Write(b []byte) (int, error) {
	l <- string(b)
	return len(b), nil
}

// A request that never ends does not stay open. Everybody can send one.
func TestAnEndlessFirstRequest(t *testing.T) {
	s := newSite(t)
	c, err := tls.Dial("tcp", strings.TrimPrefix(s.url, "https://"), &tls.Config{RootCAs: s.network.RootCAs, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = c.Write([]byte("POST " + EnrollPath + " HTTP/1.1\r\nHost: x\r\nContent-Length: 4000\r\n\r\n{"))
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if answer, err := io.ReadAll(c); err != nil || !strings.Contains(string(answer), `"reason":"failed"`) {
		t.Errorf("answer %q, %v", answer, err)
	}
}

// Whoever is refused can't keep the connection, not even with a message that never ends.
func TestARefusedConnectionEnds(t *testing.T) {
	s := newSite(t)
	var line *tls.Conn
	client := s.network.client()
	client.Transport.(*http.Transport).DialTLSContext = func(_ context.Context, network, address string) (net.Conn, error) {
		var err error
		line, err = tls.Dial(network, address, &tls.Config{RootCAs: s.network.RootCAs, MinVersion: tls.VersionTLS12})
		return line, err
	}
	ws, _, err := websocket.Dial(t.Context(), s.url+LinkPath, &websocket.DialOptions{HTTPClient: client})
	if err != nil {
		t.Fatal(err)
	}
	defer ws.CloseNow()
	w := newWire(ws, fast)
	w.want(t, kindChallenge)
	if err := w.send(t.Context(), message{Kind: kindAuth, Protocol: 1, Relay: "x"}); err != nil {
		t.Fatal(err)
	}
	w.want(t, kindRefused)
	// The head of a text of 2^40 bytes, and nothing behind it.
	_, _ = line.Write([]byte{0x81, 0xff, 0, 0, 1, 0, 0, 0, 0, 0, 1, 2, 3, 4})
	_ = line.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.Copy(io.Discard, line); errors.Is(err, os.ErrDeadlineExceeded) {
		t.Error("the server holds the connection of a refused relay")
	}
}

// The environment is read once in a process, so another one takes this test's part of the relay.
func TestTheProxyOfTheEnvironment(t *testing.T) {
	const server = "besfort.example.com"
	if os.Getenv("LINK_TEST_ENROLL") != "" {
		_, _, _ = Enroll(t.Context(), "https://"+server, Network{}, "code", "office")
		return
	}
	asked := make(chan string, 1)
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked <- r.Method + " " + r.Host
		http.Error(w, "no", http.StatusForbidden)
	}))
	defer proxy.Close()
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestTheProxyOfTheEnvironment$")
	cmd.Env = append(os.Environ(), "LINK_TEST_ENROLL=1", "HTTPS_PROXY="+proxy.URL, "NO_PROXY=", "no_proxy=")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if got := soon(t, asked); got != "CONNECT "+server+":443" {
		t.Errorf("the proxy was asked for %q", got)
	}
}

func FuzzParse(f *testing.F) {
	for _, s := range []string{`{"kind":"ping"}`, `{"kind":"hello","version":"1","tools":[{"name":"echo","access":"read"}]}`,
		`{"kind":"auth","protocol":1,"relay":"r","signature":"AAAA"}`, `{"kind":"refused","reason":"version"}`,
		`{"kind":"call","id":1,"tool":"echo","args":{},"limit_ms":5,"person":{"id":"a","name":"b"},"connection":{"id":"c","name":"d"}}`,
		`{"kind":"result","id":1,"result":{"texts":["x"]}}`, `{"kind":"error","id":1,"reason":"busy"}`, `[`, ``} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		m, err := parse(data)
		if err != nil {
			return
		}
		for _, tool := range m.Tools {
			if m.Kind == kindHello && tool.Access != ReadOnly {
				t.Errorf("a tool that writes got through: %s", data)
			}
		}
	})
}

// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package snmp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	mock "github.com/besfort-ai/besfort/mock/snmp"
)

const (
	engineID = "\x80\x00\x1f\x88\x04made-up"
	first    = "a-first-password"
	second   = "a-second-password"
)

func agentV3() *mock.Agent {
	a := &mock.Agent{User: "besfort", Auth: "sha256", AuthPassword: first, Priv: "aes128", PrivPassword: second, Engine: engineID}
	a.SetClock(7, 5000)
	return a
}

func configV3() Config {
	return Config{User: "besfort", Auth: "sha256", AuthPassword: first, Priv: "aes128", PrivPassword: second, Timeout: 3 * time.Second}
}

func TestEveryWayToSignIn(t *testing.T) {
	for _, auth := range []string{"sha1", "sha224", "sha256", "sha384", "sha512"} {
		for _, priv := range []string{"aes128", "aes256"} {
			if (auth == "sha1" || auth == "sha224") && priv == "aes256" {
				continue // the sum is too short to make this key
			}
			t.Run(auth+priv, func(t *testing.T) {
				a, cfg := agentV3(), configV3()
				a.Auth, a.Priv, cfg.Auth, cfg.Priv = auth, priv, auth, priv
				readsEverything(t, a, cfg)
			})
		}
	}
}

// The example in RFC 3414, appendix A.3.2.
func TestKeyWithSHA1(t *testing.T) {
	d := digests["sha1"]
	key := d.stretch("maplesyrup")
	if got := fmt.Sprintf("%x", key); got != "9fb5cc0381497b3793528939ff788d5d79145211" {
		t.Errorf("the key is %s", got)
	}
	if got := fmt.Sprintf("%x", d.localize(key, []byte("\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02"))); got != "6695febc9288e36282235fc7151f128497b38f3f" {
		t.Errorf("the key for one device is %s", got)
	}
	if n := len(d.sum(key, []byte("message"))); n != 12 {
		t.Errorf("%d bytes go into a message, want 12", n)
	}
}

func TestSaysWhatIsWrong(t *testing.T) {
	t.Parallel()
	for want, change := range wrong {
		for _, quiet := range []bool{false, true} {
			a, cfg := agentV3(), configV3()
			a.Quiet = quiet
			change(&cfg)
			_, err := open(t, start(t, a, values().Handler(), cfg)).Get(MustOID("1.3.6.1.2.1.1.5.0"))
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("got %v, want %q", err, want)
			}
			if quiet && cfg.PrivPassword != configV3().PrivPassword && !strings.Contains(err.Error(), "and the addresses that the device lets in") {
				t.Errorf("a wrong address looks the same: %v", err)
			}
		}
	}
	// After a signed answer the error names the passwords no more.
	a := agentV3()
	s := open(t, start(t, a, values().Handler(), configV3()))
	if _, err := s.Get(MustOID("1.3.6.1.2.1.1.5.0")); err != nil {
		t.Fatal(err)
	}
	a.SetChange(func([]byte) []byte { return nil })
	if _, err := s.Get(MustOID("1.3.6.1.2.1.1.5.0")); !errors.Is(err, ErrNoAnswer) || strings.Contains(err.Error(), "password") {
		t.Errorf("a device that went away: %v", err)
	}
}

// wrong is what people get wrong, and what the error has to say about it.
var wrong = map[string]func(*Config){
	"does not know this user":   func(c *Config) { c.User = "somebody" },
	"check the first password":  func(c *Config) { c.AuthPassword = "another-password" },
	"check the second password": func(c *Config) { c.PrivPassword = "another-password" },
}

// Two requests at the same second must not share a salt, or both are encrypted with the same key and
// the same start.
func TestSaltIsNew(t *testing.T) {
	cfg := configV3()
	e, err := newEngine(&cfg, []byte(engineID), 7, 5000)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for range 20 {
		m, err := readV3(e.seal(&cfg, 7, nil))
		if err != nil || len(m.salt) != 8 || seen[string(m.salt)] {
			t.Fatalf("salt %x again, %v", m.salt, err)
		}
		seen[string(m.salt)] = true
	}
}

// Somebody on the network changes answers, sends an old one again or signs with another password.
func TestForgedAnswers(t *testing.T) {
	t.Parallel()
	name := MustOID("1.3.6.1.2.1.1.5.0")
	for what, attack := range map[string]func(a *mock.Agent, old []byte){
		"a changed byte":   func(a *mock.Agent, _ []byte) { a.SetChange(func(b []byte) []byte { b[len(b)-3] ^= 1; return b }) },
		"an old answer":    func(a *mock.Agent, old []byte) { a.SetChange(func([]byte) []byte { return bytes.Clone(old) }) },
		"another password": func(a *mock.Agent, _ []byte) { a.SignWith("a-guessed-password") },
		"no signature":     func(a *mock.Agent, _ []byte) { a.SignWith("") },
	} {
		t.Run(what, func(t *testing.T) {
			a := agentV3()
			s := open(t, start(t, a, values().Handler(), configV3()))
			sent := make(chan []byte, 10)
			a.SetChange(func(b []byte) []byte { sent <- bytes.Clone(b); return b })
			if _, err := s.Get(name); err != nil {
				t.Fatal(err)
			}
			<-sent // the first one only tells the id of the device
			attack(a, <-sent)
			if rows, err := s.Get(name); err == nil {
				t.Errorf("took a forged answer: %v", rows)
			}
		})
	}
}

func device(t *testing.T) *engine {
	t.Helper()
	cfg := configV3()
	e, err := newEngine(&cfg, []byte(engineID), 7, 5000)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// Answers made with the right keys, of which only one is the answer to the question.
func TestSignedAnswersThatDontCount(t *testing.T) {
	cfg := configV3()
	cfg.Address = "192.0.2.1"
	c, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	s := &Session{c: c}
	device := func() *engine { return device(t) }
	pdu := func(kind byte, id int64) []byte {
		row := wrap(tagSequence, MustOID("1.3.6").encode(), integer(1))
		return wrap(kind, integer(id), integer(0), integer(0), wrap(tagSequence, row))
	}
	good := device().seal(&cfg, 7, pdu(tagResponse, 7))
	if rows, err := s.readV3(device(), slices.Clone(good), 7, 7); err != nil || len(rows) != 1 {
		t.Fatalf("a good answer: %+v, %v", rows, err)
	}
	signed := func(flags byte, salt, data []byte) []byte {
		d := digests[cfg.Auth]
		sec := security{engine: []byte(engineID), boots: 7, time: 5000, user: []byte(cfg.User), sum: make([]byte, d.size), salt: salt}
		sec.sum = d.sum(device().auth, v3Message(7, flags, sec, data))
		return v3Message(7, flags, sec, data)
	}
	last := device()
	last.boots = math.MaxInt32
	for name, b := range map[string][]byte{
		"another message":  device().seal(&cfg, 6, pdu(tagResponse, 7)),
		"another request":  device().seal(&cfg, 7, pdu(tagResponse, 6)),
		"a report":         device().seal(&cfg, 7, pdu(tagReport, 7)),
		"without a cipher": signed(flagAuth, nil, scoped([]byte(engineID), pdu(tagResponse, 7))),
		"a short salt":     signed(flagAuth|flagPriv, []byte{1, 2, 3}, octets([]byte("something"))),
		"the last start":   last.seal(&cfg, 7, pdu(tagResponse, 7)),
		"more behind it":   append(slices.Clone(good), 0),
	} {
		if rows, err := s.readV3(device(), b, 7, 7); err == nil {
			t.Errorf("%s: accepted as %+v", name, rows)
		}
	}
	// "The time is wrong" makes the relay ask again, but only with the right signature.
	row := wrap(tagSequence, append(slices.Clone(reports), reportTime, 0).encode(), integer(1))
	report := device().seal(&cfg, 7, wrap(tagReport, integer(0), integer(0), integer(0), wrap(tagSequence, row)))
	if _, err := s.readV3(device(), slices.Clone(report), 7, 7); !errors.Is(err, errOutOfStep) {
		t.Errorf("a report about the time: %v", err)
	}
	other := device()
	other.auth = bytes.Repeat([]byte{1}, len(other.auth))
	if _, err := s.readV3(other, report, 7, 7); !errors.Is(err, errForged) {
		t.Errorf("the same with another signature: %v", err)
	}
	// Once the relay knows the clock of the device, an older time means an old answer.
	for name, clock := range map[string][2]int64{"before the last start": {6, 5000}, "long ago": {7, 5000 - 160}, "just now": {7, 5000 - 140}} {
		e, old := device(), device()
		if _, err := s.readV3(e, slices.Clone(good), 7, 7); err != nil {
			t.Fatal(err)
		}
		old.boots, old.time = clock[0], clock[1]
		if rows, err := s.readV3(e, old.seal(&cfg, 7, pdu(tagResponse, 7)), 7, 7); (err == nil) != (name == "just now") {
			t.Errorf("%s: %+v, %v", name, rows, err)
		} else if err != nil && !errors.As(err, new(unproven)) {
			t.Errorf("%s: ends the request, although the real answer can still come: %v", name, err)
		}
	}
	for n := range good {
		if rows, err := s.readV3(device(), slices.Clone(good[:n]), 7, 7); err == nil {
			t.Errorf("cut off after %d bytes: accepted as %+v", n, rows)
		}
	}
}

// A device that restarts counts its starts.
// After a reset it can count from the start again and still have the same id. Its answers can also
// arrive twice.
func TestDeviceStartsAgain(t *testing.T) {
	t.Parallel()
	for _, twice := range []bool{false, true} {
		a := agentV3()
		a.Twice = twice
		c := start(t, a, values().Handler(), configV3())
		for n, change := range []func(){func() {}, func() { a.SetClock(8, 3) }, func() { a.SetClock(8, 9000) }, func() { a.SetClock(1, 10) },
			func() { a.SetClock(1, 9000) }, func() { a.SetClock(1, 10) }} {
			change()
			if _, err := open(t, c).Get(MustOID("1.3.6.1.2.1.1.5.0")); err != nil {
				t.Errorf("change %d, twice %v: %v", n, twice, err)
			}
		}
		// Another device with the same user and passwords must not answer in its place, also not after
		// the clock was wrong.
		a.Replace(engineID + "-new")
		for range 2 {
			if _, err := open(t, c).Get(MustOID("1.3.6.1.2.1.1.5.0")); !errors.Is(err, errOtherDevice) {
				t.Errorf("another device, twice %v: %v", twice, err)
			}
		}
	}
}

// Somebody in between can say again and again that the device has started again. The relay must not
// go on asking for ever.
func TestAsksOnlyOnceMore(t *testing.T) {
	t.Parallel()
	for _, reason := range []uint32{reportTime, reportEngine} {
		a := agentV3()
		var asked atomic.Int32
		a.SetChange(func(b []byte) []byte {
			asked.Add(1)
			m, err := readV3(b)
			if err != nil || m.flags&flagAuth == 0 {
				return b // the device's id
			}
			row := wrap(tagSequence, append(slices.Clone(reports), reason, 0).encode(), integer(1))
			pdu := wrap(tagReport, integer(0), integer(0), integer(0), wrap(tagSequence, row))
			return v3Message(m.id, 0, security{engine: m.engine, boots: m.boots, time: m.time}, scoped(m.engine, pdu))
		})
		ctx, stop := context.WithTimeout(t.Context(), 10*time.Second)
		defer stop()
		cfg := configV3()
		s, err := start(t, a, values().Handler(), cfg).Open(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		if _, err := s.Get(MustOID("1.3.6.1.2.1.1.5.0")); err == nil || ctx.Err() != nil || asked.Load() != 4 { // two tries, each with a question for the id
			t.Errorf("reason %d: %d requests, %v", reason, asked.Load(), err)
		}
	}
}

// The first answer has no signature. One to another question doesn't count, nor an id that can't be one.
func TestFirstAnswer(t *testing.T) {
	t.Parallel()
	name := MustOID("1.3.6.1.2.1.1.5.0")
	a := agentV3()
	var old []byte
	a.SetChange(func(b []byte) []byte {
		if old == nil {
			old = bytes.Clone(b)
		}
		return b
	})
	if _, err := open(t, start(t, a, values().Handler(), configV3())).Get(name); err != nil {
		t.Fatal(err)
	}
	a.SetChange(func([]byte) []byte { return bytes.Clone(old) })
	if _, err := open(t, start(t, a, values().Handler(), configV3())).Get(name); !errors.Is(err, ErrNoAnswer) || strings.Contains(err.Error(), "password") {
		t.Errorf("an answer to another question: %v", err)
	}
	for _, id := range []string{"four", strings.Repeat("x", 33)} {
		a := agentV3()
		a.Replace(id)
		if _, err := open(t, start(t, a, values().Handler(), configV3())).Get(name); !errors.Is(err, errMalformed) {
			t.Errorf("a device id of %d bytes: %v", len(id), err)
		}
	}
}

// between passes requests on to the device and the answers back. In front of each answer it sends more.
func between(t *testing.T, device string, more func(answer []byte) [][]byte) string {
	t.Helper()
	return instead(t, device, func(_, answer []byte) [][]byte { return append(more(bytes.Clone(answer)), answer) })
}

// instead passes requests on to the device, and sends back what all returns.
func instead(t *testing.T, device string, all func(request, answer []byte) [][]byte) string {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		in, b := make([]byte, maxMessage), make([]byte, maxMessage)
		for {
			n, from, err := conn.ReadFrom(in)
			if err != nil {
				return
			}
			to, err := net.Dial("udp", device)
			if err != nil {
				return
			}
			request := bytes.Clone(in[:n])
			_, _ = to.Write(request)
			_ = to.SetReadDeadline(time.Now().Add(5 * time.Second))
			if n, err = to.Read(b); err == nil {
				for _, m := range all(request, bytes.Clone(b[:n])) {
					_, _ = conn.WriteTo(m, from)
				}
			}
			_ = to.Close()
		}
	}()
	return conn.LocalAddr().String()
}

// Messages that anybody could have sent don't end a request. The answer of the device still counts.
func TestAnswerAfterOthers(t *testing.T) {
	name := MustOID("1.3.6.1.2.1.1.5.0")
	changed := func(b []byte) []byte { b[len(b)-3] ^= 1; return b }
	report := func(b []byte, reason uint32) []byte {
		m, err := readV3(b)
		if err != nil {
			t.Error(err)
			return nil
		}
		row := wrap(tagSequence, append(slices.Clone(reports), reason, 0).encode(), integer(1))
		pdu := wrap(tagReport, integer(0), integer(0), integer(0), wrap(tagSequence, row))
		return v3Message(m.id, 0, security{engine: m.engine, boots: m.boots, time: m.time}, scoped(m.engine, pdu))
	}
	for what, more := range map[string]func(b []byte) [][]byte{
		"nothing in it": func([]byte) [][]byte { return [][]byte{{}, []byte("no SNMP"), {0x30}} },
		"a wrong sum":   func(b []byte) [][]byte { return [][]byte{changed(bytes.Clone(b))} },
		"without a signature": func(b []byte) (all [][]byte) {
			m, err := readV3(bytes.Clone(b))
			if err != nil || m.flags&flagAuth == 0 { // the first answer has none anyway, but its id must be one
				return [][]byte{v3Message(m.id, 0, security{engine: []byte("four")}, scoped(m.engine, nil))}
			}
			for _, reason := range []uint32{reportLevel, reportUser, reportSum, reportDecryption, reportEngine, reportTime, 99} {
				all = append(all, report(bytes.Clone(b), reason))
			}
			return all
		},
	} {
		cfg := configV3()
		cfg.Timeout = 3 * time.Second
		cfg.Address = between(t, start(t, agentV3(), values().Handler(), cfg).cfg.Address, more)
		c, err := NewClient(cfg)
		if err != nil {
			t.Fatal(err)
		}
		s := open(t, c)
		for range 2 {
			if rows, err := s.Get(name); err != nil || string(rows[0].Value.Bytes) != "switch-7" {
				t.Errorf("%s: %+v, %v", what, rows, err)
			}
		}
	}
	// After a signed answer the id stays, also when the device counts its time anew and is asked for it again.
	a, first := agentV3(), true
	cfg := configV3()
	cfg.Timeout = 3 * time.Second
	cfg.Address = between(t, start(t, a, values().Handler(), cfg).cfg.Address, func(b []byte) [][]byte {
		m, err := readV3(bytes.Clone(b))
		if err != nil || m.flags&flagAuth != 0 || first {
			first = false
			return nil
		}
		return [][]byte{v3Message(m.id, 0, security{engine: []byte("another device"), boots: m.boots, time: m.time}, scoped(m.engine, nil))}
	})
	c, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if rows, err := open(t, c).Get(name); err != nil || string(rows[0].Value.Bytes) != "switch-7" {
			t.Errorf("another id in between: %+v, %v", rows, err)
		}
		a.SetClock(1, 10)
	}
	// Then the device signs what it says about the time.
	m, err := readV3(report(device(t).seal(&cfg, 7, nil), reportTime))
	if err != nil {
		t.Fatal(err)
	}
	if err := refused(m, true); !errors.Is(err, errForged) {
		t.Errorf("the time without a signature: %v", err)
	}
	// The same for SNMPv2c, where only the shape and the community can be wrong.
	cfg = config()
	cfg.Address = between(t, start(t, agent(), values().Handler(), cfg).cfg.Address, func(b []byte) [][]byte {
		return [][]byte{{}, bytes.Replace(b, []byte("readable"), []byte("writable"), 1), b[:len(b)-1], append(bytes.Clone(b), 0),
			bytes.Replace(b, []byte{2, 1, 1, tagOctets}, []byte{2, 1, 0, tagOctets}, 1), bytes.Replace(b, []byte{tagResponse}, []byte{getRequest}, 1)}
	})
	if c, err = NewClient(cfg); err != nil {
		t.Fatal(err)
	}
	if rows, err := open(t, c).Get(name); err != nil || string(rows[0].Value.Bytes) != "switch-7" {
		t.Errorf("SNMPv2c: %+v, %v", rows, err)
	}
}

func TestConfig(t *testing.T) {
	for name, change := range map[string]func(*Config){
		"no protection":       func(c *Config) { c.Auth, c.Priv = "", "" },
		"no encryption":       func(c *Config) { c.Priv = "" },
		"md5":                 func(c *Config) { c.Auth = "md5" },
		"des":                 func(c *Config) { c.Priv = "des" },
		"short password":      func(c *Config) { c.PrivPassword = "1234567" },
		"short first one":     func(c *Config) { c.AuthPassword = "1234567" },
		"long user":           func(c *Config) { c.User = strings.Repeat("x", 33) },
		"user and community":  func(c *Config) { c.Community = "x" },
		"neither":             func(c *Config) { *c = Config{Address: c.Address} },
		"a sum that is short": func(c *Config) { c.Auth, c.Priv = "sha224", "aes256" },
		"an old sum":          func(c *Config) { c.Auth, c.Priv = "sha1", "aes256" },
	} {
		cfg := configV3()
		cfg.Address = "192.0.2.1"
		change(&cfg)
		if _, err := NewClient(cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func FuzzReadV3(f *testing.F) {
	cfg := configV3()
	e, err := newEngine(&cfg, []byte(engineID), 1, 1)
	if err != nil {
		f.Fatal(err)
	}
	pdu, _ := request{kind: getBulk, id: 1, names: []OID{MustOID("1.3.6.1.2.1.1")}, repetitions: 5}.encode()
	f.Add(e.seal(&cfg, 1, pdu))
	f.Fuzz(func(_ *testing.T, b []byte) {
		if m, err := readV3(b); err == nil {
			_, _ = e.open(m)
		}
	})
}

// The request has the signature that the device's answer needs. When it comes back, it proves nothing.
func TestOwnRequestComesBack(t *testing.T) {
	name := MustOID("1.3.6.1.2.1.1.5.0")
	for _, wrongID := range []bool{false, true} {
		cfg, first := configV3(), true
		cfg.Timeout = 3 * time.Second
		cfg.Address = instead(t, start(t, agentV3(), values().Handler(), cfg).cfg.Address, func(request, answer []byte) [][]byte {
			m, err := readV3(bytes.Clone(request))
			if err != nil {
				t.Error(err)
				return nil
			}
			if wrongID && first && m.flags&flagAuth == 0 {
				first = false
				return [][]byte{v3Message(m.id, 0, security{engine: []byte("made up"), boots: 1, time: 1}, scoped(nil, nil)), answer}
			}
			return [][]byte{request, answer}
		})
		c, err := NewClient(cfg)
		if err != nil {
			t.Fatal(err)
		}
		for n := range 3 {
			if rows, err := open(t, c).Get(name); err != nil || string(rows[0].Value.Bytes) != "switch-7" {
				t.Errorf("a wrong id first %v, call %d: %+v, %v", wrongID, n, rows, err)
			}
		}
		if string(c.id) != engineID {
			t.Errorf("a wrong id first %v: %q counts as proven", wrongID, c.id)
		}
	}
}

// Two sessions can ask for the id at the same time, and one of them can get a wrong one.
func TestWrongIDInOneOfTwoSessions(t *testing.T) {
	cfg := configV3()
	cfg.Address = "192.0.2.1"
	answer := func(e *engine) []byte {
		row := wrap(tagSequence, MustOID("1.3.6").encode(), integer(1))
		return e.seal(&cfg, 7, wrap(tagResponse, integer(7), integer(0), integer(0), wrap(tagSequence, row)))
	}
	right, wrong := device(t), device(t)
	wrong.id = []byte("another device")
	for _, first := range []*engine{right, wrong} { // whose id is noted first, without a proof
		c, err := NewClient(cfg)
		if err != nil {
			t.Fatal(err)
		}
		s, r := &Session{c: c}, *right
		if first == right {
			first = &r
		}
		if c.keep(first) != first || c.keep(wrong) != first {
			t.Error("the first one counts until an id is proven")
		}
		if rows, err := s.readV3(&r, answer(&r), 7, 7); err != nil || len(rows) != 1 {
			t.Fatalf("the device's answer: %+v, %v", rows, err)
		}
		if c.engine != &r || !bytes.Equal(c.id, r.id) {
			t.Errorf("after the proof the relay goes on with %q", c.engine.id)
		}
		if rows, err := s.readV3(wrong, answer(wrong), 7, 7); !errors.Is(err, errOutOfStep) || c.engine != &r || wrong.confirmed {
			t.Errorf("the answer of another device: %+v, %v", rows, err)
		}
		if s.known(wrong) || c.engine != &r {
			t.Error("a late failure with the wrong id made the relay forget the right one")
		}
		c.engine = nil // as after a restart of the device
		if c.keep(wrong) != nil || c.engine != nil {
			t.Error("the wrong id is noted again")
		}
	}
}

// What a device says about itself counts only once a signed answer has proven it. When the first request fails, the next
// one asks again, without a new start of the relay.
func TestFailedFirstRequest(t *testing.T) {
	t.Parallel()
	name := MustOID("1.3.6.1.2.1.1.5.0")
	cfg := configV3()
	var asked atomic.Int32
	var away atomic.Bool
	cfg.Address = instead(t, start(t, agentV3(), values().Handler(), cfg).cfg.Address, func(request, answer []byte) [][]byte {
		m, err := readV3(bytes.Clone(request))
		switch {
		case err != nil, away.Load():
			return nil
		case m.flags&flagAuth == 0 && asked.Add(1) == 1:
			return [][]byte{v3Message(m.id, 0, security{engine: []byte("made up"), boots: 1, time: 1}, scoped(nil, nil))}
		case asked.Load() == 1:
			return nil // some devices say nothing about a request that isn't for their id
		}
		return [][]byte{answer}
	})
	c, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := open(t, c).Get(name); !errors.Is(err, ErrNoAnswer) {
		t.Fatalf("the first request: %v", err)
	}
	if rows, err := open(t, c).Get(name); err != nil || string(rows[0].Value.Bytes) != "switch-7" || asked.Load() != 2 {
		t.Errorf("the next request: %+v, %v, asked %d times for the id", rows, err, asked.Load())
	}
	away.Store(true)
	if _, err := open(t, c).Get(name); !errors.Is(err, ErrNoAnswer) {
		t.Errorf("a device that is away: %v", err)
	}
	away.Store(false)
	if _, err := open(t, c).Get(name); err != nil || asked.Load() != 2 {
		t.Errorf("a proven id is asked for again: %v, %d times", err, asked.Load())
	}
}

// The same with real requests, at any moment.
func TestTwoSessionsAtOnce(t *testing.T) {
	name := MustOID("1.3.6.1.2.1.1.5.0")
	for round := range 12 {
		var asked atomic.Int32
		cfg := configV3()
		cfg.Timeout = 3 * time.Second
		device := start(t, agentV3(), values().Handler(), cfg).cfg.Address
		cfg.Address = instead(t, device, func(request, answer []byte) [][]byte {
			m, err := readV3(bytes.Clone(request))
			if err != nil || m.flags&flagAuth != 0 || asked.Add(1) != 2 {
				return [][]byte{answer}
			}
			time.Sleep(time.Duration(round) * time.Millisecond / 2)
			return [][]byte{v3Message(m.id, 0, security{engine: []byte("made up"), boots: 1, time: 1}, scoped(nil, nil))}
		})
		c, err := NewClient(cfg)
		if err != nil {
			t.Fatal(err)
		}
		var all sync.WaitGroup
		for range 2 {
			s := open(t, c)
			all.Go(func() {
				if rows, err := s.Get(name); err != nil || string(rows[0].Value.Bytes) != "switch-7" {
					t.Errorf("round %d: %+v, %v", round, rows, err)
				}
			})
		}
		all.Wait()
		if rows, err := open(t, c).Get(name); err != nil || string(rows[0].Value.Bytes) != "switch-7" {
			t.Errorf("round %d, a later call: %+v, %v", round, rows, err)
		}
	}
}

// A message that says nothing doesn't keep the relay from asking again when the answer is lost.
func TestLostAnswerAndOthers(t *testing.T) {
	name := MustOID("1.3.6.1.2.1.1.5.0")
	for what, a := range map[string]*mock.Agent{"SNMPv2c": agent(), "SNMPv3": agentV3()} {
		cfg := config()
		if what == "SNMPv3" {
			cfg = configV3()
		}
		n := 0
		a.SetChange(func(b []byte) []byte {
			if n++; n%2 == 0 {
				return b
			}
			if m, err := readV3(bytes.Clone(b)); err == nil && m.flags&flagAuth != 0 {
				return v3Message(m.id, 0, security{engine: m.engine}, scoped(m.engine, nil)) // no signature and no reason
			}
			return []byte{}
		})
		cfg.Timeout = 3 * time.Second
		if rows, err := open(t, start(t, a, values().Handler(), cfg)).Get(name); err != nil || string(rows[0].Value.Bytes) != "switch-7" {
			t.Errorf("%s: %+v, %v", what, rows, err)
		}
	}
	// What the device says about the request counts more than a message that can't be read, and is said early.
	cfg := configV3()
	cfg.AuthPassword, cfg.Timeout = "another password", 6*time.Second
	cfg.Address = instead(t, start(t, agentV3(), values().Handler(), cfg).cfg.Address, func(_, answer []byte) [][]byte {
		return [][]byte{{}, answer, {}}
	})
	c, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	begin := time.Now()
	if _, err := open(t, c).Get(name); err == nil || !strings.Contains(err.Error(), "check the first password") || time.Since(begin) > 5*time.Second {
		t.Errorf("a wrong password: %v after %s", err, time.Since(begin))
	}
}

// Messages of others don't count for the most that the relay reads.
func TestSizeOfOthers(t *testing.T) {
	cfg := config()
	cfg.Address = between(t, start(t, agent(), values().Handler(), cfg).cfg.Address, func([]byte) [][]byte { return [][]byte{make([]byte, 4000)} })
	c, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	c.maxBytes = 2000
	if rows, err := open(t, c).Get(MustOID("1.3.6.1.2.1.1.5.0")); err != nil || len(rows) != 1 {
		t.Errorf("%+v, %v", rows, err)
	}
}

func TestMalformedSaysWhatToDo(t *testing.T) {
	for _, part := range []string{"not valid SNMP", "check that the address and the port", "update", "can't read this device over SNMP"} {
		if !strings.Contains(errMalformed.Error(), part) {
			t.Errorf("%q is missing in: %v", part, errMalformed)
		}
	}
}

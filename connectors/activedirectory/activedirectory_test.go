// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package activedirectory_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"

	"github.com/besfort-ai/besfort/connectors/activedirectory"
	"github.com/besfort-ai/besfort/internal/connectortest"
	"github.com/besfort-ai/besfort/internal/devicetls"
	"github.com/besfort-ai/besfort/internal/guard"
	"github.com/besfort-ai/besfort/mock/directory"
)

const password = "right-7Kq2mW9x" // made up for the simulated directory

type lab struct {
	t     *testing.T
	dir   *directory.Server
	conn  *activedirectory.Connector
	pin   string
	cert  []byte
	url   string
	slow  atomic.Bool  // searches take five seconds
	again atomic.Bool  // a long list begins at its start each time
	full  atomic.Bool  // searches end with "too many", and with words of the server
	open  atomic.Int32 // connections

	words   atomic.Value // of the server, with answer
	signIns atomic.Int32 // that reached the server
	answer  atomic.Int32 // to a sign-in, as an HTTP status, if not the usual one
	hold    sync.RWMutex // while it is locked, sign-ins get no answer
	raw     []byte       // the answer to a sign-in, byte for byte, if not the usual one

	stopAt atomic.Value // searches with this in the filter end with stop
	stop   atomic.Pointer[func(http.ResponseWriter)]
}

// counted counts the connections that are open.
type counted struct {
	net.Listener
	open *atomic.Int32
}

type countedConn struct {
	net.Conn
	open *atomic.Int32
}

func (l counted) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.open.Add(1)
	}
	return countedConn{c, l.open}, err
}

func (c countedConn) Close() error { c.open.Add(-1); return c.Conn.Close() }

func newLab(t *testing.T, people int) *lab {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	sum := sha256.Sum256(der)
	b := &lab{t: t, dir: directory.New(password, directory.Now, people), pin: devicetls.FormatPin(sum[:]), cert: der, url: "ldaps://" + l.Addr().String()}
	go directory.Serve(counted{l, &b.open}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if b.slow.Load() && r.URL.Path == "/search" {
			time.Sleep(5 * time.Second)
		}
		if b.again.Load() && strings.Contains(r.URL.RawQuery, "member") {
			q := r.URL.Query()
			for i, a := range q["attribute"] {
				if strings.HasPrefix(a, "member;range=") {
					q["attribute"][i] = "member;range=0-*"
				}
			}
			r.URL.RawQuery = q.Encode()
		}
		if b.full.Load() && r.URL.Path == "/search" {
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte("words of the server"))
			return
		}
		if r.URL.Path == "/bind" {
			b.signIns.Add(1)
			b.hold.RLock()
			defer b.hold.RUnlock()
			if b.raw != nil {
				conn, _, _ := w.(http.Hijacker).Hijack()
				_, _ = conn.Write(b.raw)
				return
			}
			if code := b.answer.Load(); code != 0 {
				w.WriteHeader(int(code))
				if words, ok := b.words.Load().(string); ok {
					_, _ = w.Write([]byte(words))
				}
				return
			}
		}
		if at, _ := b.stopAt.Load().(string); at != "" && strings.Contains(r.URL.Query().Get("filter"), at) && r.URL.Query().Get("base") != "" {
			(*b.stop.Load())(w)
			return
		}
		b.dir.ServeHTTP(w, r)
	}))
	b.conn = b.connect(b.pin, password)
	return b
}

func (l *lab) client(pin, password string) *activedirectory.Client {
	l.t.Helper()
	c, err := activedirectory.NewClient(activedirectory.DeviceConfig{Name: "office", URL: l.url, User: directory.User, Password: password, PinSHA256: pin})
	if err != nil {
		l.t.Fatal(err)
	}
	return c
}

func (l *lab) connect(pin, password string) *activedirectory.Connector {
	l.t.Helper()
	conn, err := activedirectory.New(l.client(pin, password))
	if err != nil {
		l.t.Fatal(err)
	}
	activedirectory.SetNowForTest(conn, directory.Now)
	return conn
}

// call calls a tool and decodes what the AI would get, after the guard.
func call[T any](l *lab, conn *activedirectory.Connector, tool, args string) (T, error) {
	l.t.Helper()
	return callIn[T](context.Background(), l, conn, tool, args)
}

func callIn[T any](ctx context.Context, l *lab, conn *activedirectory.Connector, tool, args string) (T, error) {
	l.t.Helper()
	var out T
	for _, t := range conn.Tools() {
		if t.Name != tool {
			continue
		}
		v, err := t.Call(ctx, json.RawMessage(args))
		if err != nil {
			return out, err
		}
		checked, err := guard.Check(v, 0)
		if err != nil {
			l.t.Fatal(err)
		}
		if checked.Truncated {
			l.t.Fatalf("%s %s: the answer is too large", tool, args)
		}
		return out, json.Unmarshal(checked.JSON, &out)
	}
	l.t.Fatalf("no tool %s", tool)
	return out, nil
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func TestDomain(t *testing.T) {
	l := newLab(t, 3)
	d := must(call[activedirectory.Domain](l, l.conn, "get_directory_domain", `{}`))
	if d.Domain != "birkholm" || d.DN != directory.Base || d.Controller != "dc1.birkholm.example" || d.Level != "Windows Server 2016" ||
		d.MinLength != 12 || d.History != 24 || !d.Complex || d.Reversible || d.MaxAgeDays != 90 || d.MinAgeDays != 1 ||
		d.LockAfter != 10 || d.LockMinutes != 15 || d.LockWindow != 15 {
		t.Errorf("domain = %+v", d)
	}
	l.dir.Set(directory.Base, "maxPwdAge", "-9223372036854775808") // never
	if d := must(call[activedirectory.Domain](l, l.conn, "get_directory_domain", `{}`)); d.MaxAgeDays != 0 {
		t.Errorf("passwords that never expire: %v days", d.MaxAgeDays)
	}
	l.dir.Set(directory.Base, "maxPwdAge", "-432000000000") // 12 hours
	l.dir.Set(directory.Base, "lockoutDuration", "-300000000")
	if d := must(call[activedirectory.Domain](l, l.conn, "get_directory_domain", `{}`)); d.MaxAgeDays != 0.5 || d.LockMinutes != 0.5 {
		t.Errorf("12 hours are %v days, 30 seconds are %v minutes", d.MaxAgeDays, d.LockMinutes)
	}
	l.dir.Set(directory.Base, "minPwdAge", "0")
	l.dir.Set(directory.Base, "lockoutDuration", "0")
	zero := *must(l.conn.Overview(t.Context(), ""))
	zero.Certificate = devicetls.Certificate{} // its date can have a -0 in it, as in 2027-01-01
	if d := fmt.Sprint(zero); strings.Contains(d, "-0") {
		t.Errorf("0 has a minus sign: %s", d)
	}
	l.dir.Set(directory.Base, "maxPwdAge")
	if _, err := call[activedirectory.Domain](l, l.conn, "get_directory_domain", `{}`); !errors.Is(err, activedirectory.ErrIncomplete) {
		t.Errorf("a missing rule is not 0: %v", err)
	}
	for end := time.Now().Add(5 * time.Second); l.open.Load() > 0; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%d connections are left open", l.open.Load())
		}
	}
}

// The gate lets nothing through that could change something or read a password.
func TestGate(t *testing.T) {
	t.Parallel()
	number := ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, 1, "")
	operation := func(tag ber.Tag) *ber.Packet {
		return ber.Encode(ber.ClassApplication, ber.TypeConstructed, tag, nil, "")
	}
	message := func(parts ...*ber.Packet) []byte {
		p := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
		for _, part := range parts {
			p.AppendChild(part)
		}
		return p.Bytes()
	}
	for tag := range ber.Tag(31) {
		want := tag == ldap.ApplicationBindRequest || tag == ldap.ApplicationUnbindRequest || tag == ldap.ApplicationAbandonRequest
		if got := activedirectory.Allowed(message(number, operation(tag))); got != want {
			t.Errorf("operation %d allowed: %v", tag, got)
		}
	}
	ask := func(filter string, controls []ldap.Control, attributes ...string) []byte {
		here, there := net.Pipe()
		defer there.Close()
		client := ldap.NewConn(here, true)
		client.Start()
		go func() {
			_, _ = client.Search(ldap.NewSearchRequest(directory.Base, 2, 0, 0, 0, false, filter, attributes, controls))
		}()
		p, err := ber.ReadPacket(there)
		if err != nil {
			t.Fatal(err)
		}
		return p.Bytes()
	}
	search := func(attributes ...string) []byte { return ask("(cn=x)", nil, attributes...) }
	good := ask("(&(|(cn=a*b)(!(name=*)))(pwdLastSet>=1)(pwdLastSet<=2)(memberOf=x))", []ldap.Control{ldap.NewControlPaging(5)}, "description", "member;range=1500-*")
	if !activedirectory.Allowed(good) {
		t.Error("an ordinary search is refused")
	}
	remove := operation(ldap.ApplicationDelRequest)
	for name, b := range map[string][]byte{
		"all attributes": search(), "all by a star": search("*"), "a second message behind it": slices.Concat(good, message(number, remove)),
		"half a message": good[:len(good)-1], "no number": message(remove, operation(ldap.ApplicationUnbindRequest)),
		"a third part": message(number, operation(ldap.ApplicationUnbindRequest), remove), "nothing": nil, "text": []byte("DELETE / HTTP/1.1"),
	} {
		if activedirectory.Allowed(b) {
			t.Errorf("%s: allowed", name)
		}
	}
	for _, a := range directory.SecretAttributes {
		if activedirectory.Allowed(search("description", a)) || activedirectory.Allowed(search(a+";range=0-*")) {
			t.Errorf("a search for %s is allowed", a)
		}
		// Whether a filter matches tells something about the value.
		for _, form := range []string{"(%s=*)", "(%s=a)", "(%s=a*)", "(%s>=a)", "(%s<=a)", "(%s~=a)", "(%s:=a)", "(&(cn=x)(|(cn=y)(!(%s=a*))))", "(%s;binary=a)"} {
			if f := fmt.Sprintf(form, a); activedirectory.Allowed(ask(f, nil, "name")) {
				t.Errorf("the filter %s is allowed", f)
			}
		}
	}
	paging := ldap.NewControlPaging(5)
	for name, controls := range map[string][]ldap.Control{
		"sorted by another attribute": {ldap.NewControlServerSideSortingWithSortKeys([]*ldap.SortKey{{AttributeType: "name"}})},
		"an unknown control":          {paging, ldap.NewControlString("1.2.3.4", true, "")},
	} {
		if activedirectory.Allowed(ask("(cn=x)", controls, "name")) {
			t.Errorf("%s: allowed", name)
		}
	}
}

// The gate really is on the connection, whatever the code above it tries.
func TestNothingElseLeavesTheRelay(t *testing.T) {
	t.Parallel()
	l := newLab(t, 3)
	c := l.client(l.pin, password)
	for name, do := range map[string]func(*ldap.Conn) error{
		"delete": func(c *ldap.Conn) error { return c.Del(ldap.NewDelRequest(directory.Base, nil)) },
		"change": func(c *ldap.Conn) error { return c.Modify(ldap.NewModifyRequest(directory.Base, nil)) },
		"all attributes": func(c *ldap.Conn) error {
			_, err := c.Search(ldap.NewSearchRequest(directory.Base, 0, 0, 0, 0, false, "(cn=x)", nil, nil))
			return err
		},
	} {
		before := len(l.dir.Requests())
		if err := c.Try(t.Context(), do); !errors.Is(err, activedirectory.ErrNotReadOnly) {
			t.Errorf("%s: %v", name, err)
		}
		if got := l.dir.Requests()[before:]; len(got) != 2 { // the sign-in and the first search of every session
			t.Errorf("%s: the directory got %q", name, got)
		}
	}

}

func TestNoPartOfAnAnswerIsUsed(t *testing.T) {
	t.Parallel()
	l := newLab(t, 3)
	c := l.client(l.pin, password)
	c.Limit(100)
	nothing := func(*ldap.Conn) error { return nil }
	if err := c.Try(t.Context(), nothing); !errors.Is(err, activedirectory.ErrIncomplete) {
		t.Errorf("more than the relay reads: %v", err)
	}
	few := l.client(l.pin, password)
	few.LimitObjects(1) // the domain itself is one
	if _, err := call[accounts](l, must(activedirectory.New(few)), "list_directory_users", `{}`); !errors.Is(err, activedirectory.ErrIncomplete) || !strings.Contains(err.Error(), "objects, the most the relay reads") {
		t.Errorf("more objects than the relay reads: %v", err)
	}
	l.full.Store(true)
	if err := l.client(l.pin, password).Try(t.Context(), nothing); !errors.Is(err, activedirectory.ErrIncomplete) || strings.Contains(err.Error(), "words") {
		t.Errorf("cut by the server: %v", err)
	}
}

func TestConnection(t *testing.T) {
	l := newLab(t, 3)
	if _, err := call[activedirectory.Domain](l, l.connect(strings.Repeat("00:", 31)+"00", password), "get_directory_domain", `{}`); err == nil || !strings.Contains(err.Error(), "pinned") || len(l.dir.Requests()) > 0 {
		t.Errorf("another certificate: %v, requests %v", err, l.dir.Requests())
	}
	if _, err := call[activedirectory.Domain](l, l.connect("", password), "get_directory_domain", `{}`); err == nil || !strings.Contains(err.Error(), "certificate") || len(l.dir.Requests()) > 0 {
		t.Errorf("a certificate nobody vouches for: %v, requests %v", err, l.dir.Requests())
	}
	if _, err := call[activedirectory.Domain](l, l.connect(l.pin, "wrong"), "get_directory_domain", `{}`); err == nil || !strings.Contains(err.Error(), "refuses the account") {
		t.Errorf("a wrong password: %v", err)
	}
	cfg := activedirectory.DeviceConfig{Name: "office", URL: l.url, User: directory.User, Password: password, CAFile: connectortest.CAFile(t, l.cert), Timeout: time.Second}
	c := must(activedirectory.NewClient(cfg))
	if err := c.Try(t.Context(), func(*ldap.Conn) error { return nil }); err != nil {
		t.Errorf("an own certificate authority: %v", err)
	}
	// The server gets a time limit too, also when the relay waits for less than a second.
	cfg.Timeout = 900 * time.Millisecond
	if err := must(activedirectory.NewClient(cfg)).Try(t.Context(), func(*ldap.Conn) error { return nil }); err != nil || !strings.Contains(l.dir.Requests()[len(l.dir.Requests())-1], "seconds=1") {
		t.Errorf("a short time limit: %v, %q", err, l.dir.Requests())
	}
	if ds := l.conn.Devices(); len(ds) != 1 || ds[0].Type != "Active Directory" || ds[0].URL != "ldaps://"+ds[0].Address || ds[0].Address == "" {
		t.Errorf("what a server hears of it: %+v", ds)
	} else if v, err := ds[0].Check(t.Context()); err != nil || !strings.HasPrefix(v, "functional level Windows Server ") {
		t.Errorf("the check says %q, %v", v, err)
	}
	for _, c := range []activedirectory.DeviceConfig{
		{Name: "a", URL: "ldap://dc1.example", User: "u", Password: "p"}, {Name: "a", URL: "ldaps://dc1.example/x", User: "u", Password: "p"},
		{Name: "a", URL: "ldaps://dc1.example", User: "u"}, {Name: "a", URL: "ldaps://dc1.example", Password: "p"},
	} {
		if _, err := activedirectory.NewClient(c); err == nil {
			t.Errorf("accepted: %+v", c)
		}
	}
	// A call that is canceled ends at once, also in the middle of a search.
	l.slow.Store(true)
	if err := c.Try(t.Context(), func(*ldap.Conn) error { return nil }); err == nil || !strings.Contains(err.Error(), "did not answer in time") {
		t.Errorf("a server that is too slow: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	began := time.Now()
	if _, err := l.conn.Overview(ctx, ""); !errors.Is(err, context.DeadlineExceeded) || time.Since(began) > time.Second {
		t.Errorf("a canceled call: %v after %s", err, time.Since(began))
	}
}

// signer signs in to a lab, with a clock of its own.
type signer struct {
	*lab
	c     *activedirectory.Client
	ahead atomic.Int64
}

func newSigner(t *testing.T, timeout time.Duration) *signer {
	t.Helper()
	s := &signer{lab: newLab(t, 3)}
	var err error
	s.c, err = activedirectory.NewClient(activedirectory.DeviceConfig{Name: "office", URL: s.url, User: directory.User, Password: password, PinSHA256: s.pin, Timeout: timeout})
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now() // stands still, however slow this computer is
	s.c.Clock(func() time.Time { return start.Add(time.Duration(s.ahead.Load())) })
	return s
}

func (s *signer) wait(d time.Duration) { s.ahead.Add(int64(d)) }

func (s *signer) try(ctx context.Context) error {
	return s.c.Try(ctx, func(*ldap.Conn) error { return nil })
}

// ask makes some calls at once. want is a part of the error, or empty. signIns is how many
// reached the server so far.
func (s *signer) ask(what string, calls int, want string, signIns int32) {
	s.t.Helper()
	var all sync.WaitGroup
	for range calls {
		all.Go(func() {
			if err := s.try(s.t.Context()); want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
				s.t.Errorf("%s: %v", what, err)
			}
		})
	}
	all.Wait()
	if got := s.signIns.Load(); got != signIns {
		s.t.Errorf("%s: %d sign-ins so far, want %d", what, got, signIns)
	}
}

const refused, silent = "refuses the account", "did not answer in time; the domain may count that"

// A domain controller says why it refuses an account, in a number.
func TestWhyAnAccountIsRefused(t *testing.T) {
	for words, want := range map[string]string{
		"80090308: LdapErr: DSID-0C090569, comment: AcceptSecurityContext error, data 52e, v4563":  "its name or password is wrong",
		"80090308: LdapErr: DSID-0C090569, comment: AcceptSecurityContext error, data 530, v4563":  "this time of day",
		"80090308: LdapErr: DSID-0C090569, comment: AcceptSecurityContext error, data 531, v4563":  "list of computers",
		"80090308: LdapErr: DSID-0C090569, comment: AcceptSecurityContext error, data 532, v4563":  "its password has expired",
		"80090308: LdapErr: DSID-0C090569, comment: AcceptSecurityContext error, data 533, v4563":  "it is disabled",
		"80090308: LdapErr: DSID-0C090569, comment: AcceptSecurityContext error, data 701, v4563":  "it has expired",
		"80090308: LdapErr: DSID-0C090569, comment: AcceptSecurityContext error, data 773, v4563":  "changed first",
		"80090308: LdapErr: DSID-0C090569, comment: AcceptSecurityContext error, data 775, v4563":  "it is locked",
		"80090308: LdapErr: DSID-0C090569, comment: AcceptSecurityContext error, data 999, v4563":  "check its name and password, and whether",
		"80090308: LdapErr: DSID-0C090569, comment: AcceptSecurityContext error, data 775words, x": "check its name and password, and whether",
		"data 775, words": "check its name and password, and whether",
	} {
		s := newSigner(t, 20*time.Second)
		s.words.Store(words)
		s.answer.Store(http.StatusUnauthorized)
		for range 2 { // the second call hears the same without another sign-in
			if err := s.try(t.Context()); err == nil || !strings.Contains(err.Error(), refused+"; ") || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "LdapErr") || strings.Contains(err.Error(), "words") {
				t.Errorf("%s: %v", words, err)
			}
		}
		if n := s.signIns.Load(); n != 1 {
			t.Errorf("%s: %d sign-ins", words, n)
		}
	}
}

// A domain counts the wrong passwords and locks the account, for everybody who uses it.
func TestARefusedAccountIsNotTriedAgain(t *testing.T) {
	s := newSigner(t, 20*time.Second)
	s.answer.Store(http.StatusUnauthorized)
	s.ask("ten calls at once", 10, refused, 1)
	s.answer.Store(0)
	s.wait(activedirectory.SecondTry - time.Second)
	s.ask("unlocked, but too early", 10, refused, 1)
	s.wait(time.Second)
	s.ask("unlocked", 10, "", 11)
	s.answer.Store(http.StatusUnauthorized)
	s.ask("refused later", 10, refused, 12)
	s.wait(activedirectory.SecondTry)
	s.answer.Store(http.StatusServiceUnavailable)
	s.ask("an answer, but not about the account", 1, "error 52", 13)
	s.ask("right after it", 1, refused, 13)
	s.wait(activedirectory.SecondTry)
	s.answer.Store(http.StatusUnauthorized)
	s.ask("the second try", 10, refused, 14)
	s.answer.Store(0)
	s.wait(100 * activedirectory.SecondTry)
	s.ask("no third try", 10, refused, 14)
}

// Other errors are no reason to hold back.
func TestABusyDomain(t *testing.T) {
	s := newSigner(t, 20*time.Second)
	for i, c := range []struct {
		status int32
		want   string
	}{{http.StatusTooManyRequests, "error 51"}, {http.StatusServiceUnavailable, "error 52"}, {http.StatusForbidden, "error 50"}, {0, ""}} {
		s.answer.Store(c.status)
		s.ask(c.want, 1, c.want, int32(i+1))
	}
}

// A sign-in without an answer may have counted.
func TestASilentDomain(t *testing.T) {
	s := newSigner(t, 500*time.Millisecond)
	s.hold.Lock()
	begin := time.Now()
	s.ask("ten calls at once", 10, silent, 1)
	if took := time.Since(begin); took > 4*time.Second { // one after the other they would take five
		t.Errorf("ten calls at once took %s", took)
	}
	s.wait(activedirectory.SecondTry - time.Second)
	s.ask("too early", 1, silent, 1)
	for n := range int32(3) { // it never stops for good
		s.wait(activedirectory.SecondTry)
		s.ask("still silent", 1, silent, n+2)
	}
	s.hold.Unlock()
	s.wait(activedirectory.SecondTry)
	s.ask("back again", 10, "", 14)

	s = newSigner(t, 500*time.Millisecond)
	s.answer.Store(http.StatusUnauthorized)
	s.ask("refused", 1, refused, 1)
	s.hold.Lock()
	defer s.hold.Unlock()
	for range 3 {
		s.wait(activedirectory.SecondTry)
		s.ask("the second try, without an answer", 1, refused, 2)
	}
}

// A call that ends takes nothing with it: the sign-in goes on, and its answer counts.
func TestACanceledSignIn(t *testing.T) {
	for _, c := range []struct {
		answer    int32
		want      string
		signedIns int32
	}{{http.StatusUnauthorized, refused, 1}, {0, "", 2}} {
		s := newSigner(t, 20*time.Second)
		s.answer.Store(c.answer)
		s.hold.Lock()
		first, cancel := context.WithCancel(t.Context())
		ended := make(chan error, 1)
		go func() { ended <- s.try(first) }()
		for s.signIns.Load() == 0 {
			time.Sleep(time.Millisecond)
		}
		cancel()
		begin := time.Now()
		if err := <-ended; !errors.Is(err, context.Canceled) {
			t.Errorf("canceled while it signs in: %v", err)
		}
		for range 3 {
			waiting, stop := context.WithTimeout(t.Context(), 100*time.Millisecond)
			// On a busy computer, its time can be over before the connection is encrypted. That has an error of its own.
			var over net.Error
			if err := s.try(waiting); !errors.As(err, &over) || !over.Timeout() {
				t.Errorf("canceled while it waits: %v", err)
			}
			stop()
		}
		if took := time.Since(begin); took > 10*time.Second {
			t.Errorf("the calls ended after %s", took)
		}
		s.hold.Unlock()
		s.ask("the next call", 1, c.want, c.signedIns)
		for end := time.Now().Add(10 * time.Second); s.open.Load() > 0; time.Sleep(time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("%d connections stay open", s.open.Load())
			}
		}
	}
}

// Answers that no domain controller gives are refused, before anything decodes them.
func TestStrangeAnswers(t *testing.T) {
	t.Parallel()
	part := func(kind byte, inside ...[]byte) []byte {
		b := slices.Concat(inside...)
		return slices.Concat([]byte{kind, 0x84, byte(len(b) >> 24), byte(len(b) >> 16), byte(len(b) >> 8), byte(len(b))}, b)
	}
	nested := func(levels int) []byte {
		b := []byte{4, 1, 'x'}
		for range levels {
			b = part(0x30, b)
		}
		return b
	}
	text := func(size int) []byte { return part(4, bytes.Repeat([]byte("x"), size)) }
	many := func(n int) []byte { return part(0x30, bytes.Repeat([]byte{4, 0}, n)) }
	number := []byte{2, 1, 1}
	signedIn := func(more ...[]byte) []byte { // right but for what comes behind
		return part(0x30, number, part(0x61, append([][]byte{{10, 1, 0}, {4, 0}, {4, 0}}, more...)...))
	}
	const notLDAP, long = "not LDAP", "too long for a domain controller"
	for _, c := range []struct {
		what, want string
		answer     []byte
	}{
		{"nothing more", "", signedIn()},
		{"as many levels as it reads", "", signedIn(nested(13))},
		{"one level more", "too many levels", signedIn(nested(14))},
		{"a long part", "", signedIn(text(64<<10 - 100))},
		{"a part that is too long", long, signedIn(text(64 << 10))},
		{"only the promise of a large part", long, []byte{0x30, 0x84, 0, 0x3f, 0, 0}},
		{"many other answers first", long, append(bytes.Repeat(part(0x30, []byte{2, 1, 9}, part(0x61)), 6000), signedIn()...)},
		{"many parts", "", signedIn(many(19_000))},
		{"too many parts", "more than 20000 values", signedIn(many(20_000))},
		{"more than an answer and its controls", notLDAP, part(0x30, number, part(0x61, []byte{10, 1, 0}, []byte{4, 0}, []byte{4, 0}), part(0xa0), part(0xa0))},
		{"another kind of message", notLDAP, []byte("HTTP/1.1 400 Bad Request\r\n\r\n")},
		{"a length that is not given", notLDAP, []byte{0x30, 0x80, 2, 1, 1, 0, 0}},
		{"a length that nobody can send", notLDAP, []byte{0x30, 0x84, 0xff, 0xff, 0xff, 0xff}},
		{"a part longer than its message", notLDAP, part(0x30, number, []byte{0x61, 50, 10, 1, 0})},
		{"a kind in several bytes", notLDAP, signedIn([]byte{0x3f, 0x22, 0})},
	} {
		l := newLab(t, 3)
		l.raw = c.answer
		if err := l.client(l.pin, password).Try(t.Context(), func(*ldap.Conn) error { return nil }); c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s: %v", c.what, err)
		}
	}
	// Controls are short, so they have a limit of their own.
	for size, ok := range map[int]bool{64<<10 - 10: true, 64 << 10: false} {
		if _, err := activedirectory.WellFormed(slices.Concat(number, part(0x65), part(0xa0, text(size)))); (err == nil) != ok {
			t.Errorf("controls of %d bytes: %v", size, err)
		}
	}
	for what, b := range map[string][]byte{"a kind in several bytes": {0x1f, 1, 0}, "a length that is not given": {0x30, 0x80, 0, 0}, "a part longer than the one around it": part(0x61, []byte{4, 9, 'x'})} {
		if n, err := activedirectory.WellFormed(b); err == nil {
			t.Errorf("%s: %d parts", what, n)
		}
	}
	if n, err := activedirectory.WellFormed(signedIn(many(5))[6:]); n != 11 || err != nil {
		t.Errorf("counted %d parts, %v", n, err)
	}
}

// After the sign-in an object can be large, but not without an end.
func TestLargeObjects(t *testing.T) {
	for size, want := range map[int]string{4<<20 - 1000: "", 4 << 20: "larger than 4 MB"} {
		l := newLab(t, 3)
		l.dir.Set(directory.Base, "description", strings.Repeat("x", size))
		err := l.client(l.pin, password).Try(t.Context(), func(c *ldap.Conn) error {
			_, err := c.Search(ldap.NewSearchRequest(directory.Base, ldap.ScopeBaseObject, 0, 0, 0, false, "(objectClass=*)", []string{"description"}, nil))
			return err
		})
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("%d bytes: %v", size, err)
		}
	}
	// A message that is announced as too large is refused before the rest of it comes.
	near, far := net.Pipe()
	defer far.Close()
	go func() { _, _ = far.Write([]byte{0x30, 0x84, 0, 0x50, 0, 0}) }()
	if _, err := activedirectory.SignedIn(near, 1<<30).Read(make([]byte, 10)); err == nil || !strings.Contains(err.Error(), "larger than 4 MB") {
		t.Errorf("the promise of a large object: %v", err)
	}
	// The relay takes memory for what arrives, not for what is announced.
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for range 50 {
		here, there := net.Pipe()
		go func() {
			_, _ = there.Write([]byte{0x30, 0x83, 0x3f, 0, 0, 2, 1, 1})
			_ = there.Close()
		}()
		if _, err := activedirectory.SignedIn(here, 1<<30).Read(make([]byte, 10)); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Errorf("a message that ends early: %v", err)
		}
	}
	if runtime.ReadMemStats(&after); after.TotalAlloc-before.TotalAlloc > 20<<20 {
		t.Errorf("50 announced messages took %d MB", (after.TotalAlloc-before.TotalAlloc)>>20)
	}
	// Many objects of a good size are too much for one page, and the count starts again with the next one.
	object := slices.Concat([]byte{0x30, 0x82, 38000 >> 8, 38000 & 0xff}, bytes.Repeat([]byte{4, 0}, 19_000))
	object = slices.Concat([]byte{0x30, 0x83, 0, byte(len(object) >> 8), byte(len(object) & 0xff)}, object)
	here, there := net.Pipe()
	defer there.Close()
	g := activedirectory.SignedIn(here, 1<<30)
	go func() {
		for {
			if _, err := there.Write(object); err != nil {
				return
			}
		}
	}()
	b := make([]byte, len(object))
	page := func() (n int, err error) {
		for ; err == nil && n < 200; n++ {
			_, err = io.ReadFull(g, b)
		}
		return n, err
	}
	for range 4 {
		if _, err := io.ReadFull(g, b); err != nil || !bytes.Equal(b, object) {
			t.Fatalf("a changed object, or %v", err)
		}
	}
	go func() { _, _ = io.Copy(io.Discard, there) }()
	if _, err := g.Write([]byte{0x30, 5, 2, 1, 1, 0x42, 0}); err != nil { // a new request
		t.Fatal(err)
	}
	if n, err := page(); n != 6 || !errors.Is(err, activedirectory.ErrIncomplete) || !strings.Contains(err.Error(), "one page of it has more than 100000 values") {
		t.Errorf("%d objects in one page: %v", n, err)
	}
	// So are a few very large ones.
	large := append([]byte{0x30, 0x83, 0x30, 0, 4, 4, 0x83, 0x2f, 0xff, 0xff}, make([]byte, 0x2fffff)...)
	from, to := net.Pipe()
	defer to.Close()
	go func() {
		for {
			if _, err := to.Write(large); err != nil {
				return
			}
		}
	}()
	g, b = activedirectory.SignedIn(from, 1<<30), make([]byte, len(large))
	for range 2 {
		if _, err := io.ReadFull(g, b); err != nil {
			t.Fatal(err)
		}
	}
	go func() { _, _ = io.Copy(io.Discard, to) }()
	if _, err := g.Write([]byte{0x30, 5, 2, 1, 1, 0x42, 0}); err != nil { // a new request
		t.Fatal(err)
	}
	if n, err := page(); n != 3 || !errors.Is(err, activedirectory.ErrIncomplete) || !strings.Contains(err.Error(), "one page of it is larger than 8 MB") {
		t.Errorf("%d large objects in one page: %v", n, err)
	}
	l := newLab(t, 3)
	if bytes, objects := l.client(l.pin, password).Limits(); bytes != 160<<20 || objects != 150_000 {
		t.Errorf("a new client reads up to %d bytes and %d objects for one call", bytes, objects)
	}
}

func TestWhichDomain(t *testing.T) {
	t.Parallel()
	l := newLab(t, 3)
	two, err := activedirectory.New(l.client(l.pin, password), must(activedirectory.NewClient(activedirectory.DeviceConfig{Name: "lab", URL: l.url, User: directory.User, Password: password, PinSHA256: l.pin})))
	if err != nil {
		t.Fatal(err)
	}
	for args, want := range map[string]string{`{}`: "pass device, one of the configured domains: office, lab", `{"device":"nowhere"}`: `unknown device "nowhere"; configured: office, lab`, `{"device":"lab"}`: ""} {
		_, err := call[activedirectory.Domain](l, two, "get_directory_domain", args)
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("%s: %v", args, err)
		}
	}
	if _, err := call[activedirectory.Domain](l, l.conn, "get_directory_domain", `{"device":"nowhere"}`); err == nil || !strings.Contains(err.Error(), "office") {
		t.Errorf("one domain, asked for another: %v", err)
	}
	if n := l.signIns.Load(); n != 1 {
		t.Errorf("%d sign-ins for one good question", n)
	}
}

// The list of devices shows an address only when it is a right one.
func TestAddressInTheList(t *testing.T) {
	t.Parallel()
	for url, want := range map[string]string{
		"ldaps://dc1.example": "dc1.example:636", "ldaps://dc1.example:3269/": "dc1.example:3269", "ldaps://[2001:db8::1]": "[2001:db8::1]:636",
		"ldaps://besfort:hunter22@dc1.example": "", "ldaps://besfort:4815/x@dc1.example": "", "ldaps://besfort:4815?x@dc1.example": "", "ldaps://besfort:4815#x@dc1.example": "",
		"ldaps://Hunter2?x@dc1.example": "", "ldaps://Hunter2#x@dc1.example": "", "ldaps://Hunter2#": "", "ldaps://Hunter2?": "",
		"ldaps://Hunter2/x@dc1.example": "", "ldap://dc1.example": "", "dc1.example": "", "ldaps://besfort:hunter%zz@dc1.example": "", "": "",
	} {
		cfg := activedirectory.DeviceConfig{Name: "a", URL: url, User: "u", Password: "p", PinSHA256: strings.Repeat("ab", 32)}
		if _, err := activedirectory.NewClient(cfg); (err == nil) != (want != "") || err != nil && strings.Contains(err.Error(), "hunter") {
			t.Errorf("%q: %v", url, err)
		}
		c, err := activedirectory.New(activedirectory.Unusable(cfg, errors.New("it is not set up")))
		if err != nil {
			t.Fatal(err)
		}
		link := ""
		if want != "" {
			link = "ldaps://" + want
		}
		if d := c.Devices(); len(d) != 1 || d[0].Name != "a" || d[0].Address != want || d[0].URL != link {
			t.Errorf("%q: the list shows %+v", url, d)
		}
	}
}

// Before a domain controller has its certificate, it ends each connection at once.
func TestNoCertificateYet(t *testing.T) {
	t.Parallel()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	c, err := activedirectory.NewClient(activedirectory.DeviceConfig{Name: "office", URL: "ldaps://" + l.Addr().String(), User: directory.User, Password: password})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Try(t.Context(), func(*ldap.Conn) error { return nil }); err == nil || !strings.Contains(err.Error(), "has no certificate for LDAPS yet") {
		t.Errorf("a domain controller without a certificate: %v", err)
	}
}

// A functional level that the relay doesn't know, or none, keeps nobody from reading.
func TestUnknownLevel(t *testing.T) {
	t.Parallel()
	for _, level := range []string{"99", "zebra", ""} {
		l := newLab(t, 0)
		l.dir.Set("", "domainFunctionality", level)
		if d, err := call[activedirectory.Domain](l, l.conn, "get_directory_domain", `{}`); err != nil || d.Level != "unknown" {
			t.Errorf("%q: %+v %v", level, d, err)
		}
		if v, err := l.conn.Devices()[0].Check(t.Context()); err != nil || v != "functional level unknown" {
			t.Errorf("%q: %q %v", level, v, err)
		}
	}
}

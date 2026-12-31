// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package snmp reads values from network devices over SNMP. It knows the three requests that
// read (Get, GetNext and GetBulk) and has no code for the one that changes something.
//
// The normal way is SNMPv3 with sign-in and encryption. SNMPv2c works too, but it sends the
// community and all answers readable over the network. SNMPv1 does not work: it is only tried to
// say why a device is silent to SNMPv2c.
package snmp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/besfort-ai/besfort/internal/devicetls"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

var (
	// ErrIncomplete says that a part of the answer is missing, so none of it is used.
	ErrIncomplete = errors.New("the answer is not complete")
	// ErrNoAnswer says that the device sent nothing in time.
	ErrNoAnswer = errors.New("the device did not answer in time; check its address, the network in between, and whether it lets this computer in")
)

// errOnlyV1 is a device that answered version 1, and not version 2c.
var errOnlyV1 = errors.New("this device answered SNMP version 1, but not version 2c, and the relay doesn't read version 1: switch on SNMP version 2c or 3 on the device if it has one of them, or look at the device on its own web page")

// sysUpTime is what the relay asks for to see whether a device speaks version 1. Every device has it.
var sysUpTime = MustOID("1.3.6.1.2.1.1.3.0")

// Config says how to reach one device.
type Config struct {
	Address string // host[:port]. The usual port is 161

	// For SNMPv3. Auth is sha224, sha256, sha384 or sha512, or sha1 for a device that has no other. Priv is aes128 or aes256.
	User, AuthPassword, PrivPassword string
	Auth, Priv                       string

	// Community switches to SNMPv2c, which protects nothing.
	Community string

	Timeout time.Duration // for one request, with everything that is sent again
}

const (
	attempts       = 3
	minPassword    = 8 // RFC 3414, section 11.2
	defaultTimeout = 10 * time.Second
	maxRows        = 250_000  // in one session. A row with a long name counts as several
	maxBytes       = 32 << 20 // in one session
	longName       = 32       // numbers in the name of a row. Those the relay reads mostly have fewer
	manyRows       = 10_000   // from here on, only a few sessions go on at the same time
	repetitions    = 25       // rows in one answer
	maxMessage     = 65507    // the most a UDP datagram holds
)

// Client reads one device.
type Client struct {
	cfg      Config
	maxRows  int
	maxBytes int
	manyRows int
	most     int // rows in one answer

	mu     sync.Mutex
	engine *engine // nil until the device was asked for it
	id     []byte  // of the device, once a signed answer has proven it
}

// NewClient checks the config. It does not contact the device.
func NewClient(cfg Config) (*Client, error) {
	if cfg.Address == "" {
		return nil, errors.New("the address is missing")
	}
	if _, _, err := net.SplitHostPort(cfg.Address); err != nil {
		cfg.Address = net.JoinHostPort(strings.Trim(cfg.Address, "[]"), "161")
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = defaultTimeout
	}
	if cfg.Community != "" {
		if cfg.User != "" || cfg.AuthPassword != "" || cfg.PrivPassword != "" {
			return nil, errors.New("set a user with passwords for SNMPv3, or a community for SNMPv2c, not both")
		}
		return newClient(cfg), nil
	}
	d, known := digests[cfg.Auth]
	size := keySizes[cfg.Priv]
	switch {
	case cfg.User == "" || len(cfg.User) > 32:
		return nil, errors.New("SNMPv3 needs a user, with at most 32 characters")
	case !known:
		return nil, errors.New("the sign-in must be sha224, sha256, sha384 or sha512, or sha1 when the device has nothing better (setting auth)")
	case size == 0:
		return nil, errors.New("the encryption must be aes128 or aes256 (setting priv)")
	case d.new().Size() < size:
		return nil, errors.New("aes256 needs sha256, sha384 or sha512 for the sign-in (setting auth)")
	case len(cfg.AuthPassword) < minPassword || len(cfg.PrivPassword) < minPassword:
		return nil, fmt.Errorf("SNMPv3 needs two passwords with at least %d characters", minPassword)
	}
	return newClient(cfg), nil
}

func newClient(cfg Config) *Client {
	return &Client{cfg: cfg, maxRows: maxRows, maxBytes: maxBytes, manyRows: manyRows, most: repetitions}
}

// RowByRow makes the relay ask for one row at a time. It is for a device that can have a list of its programs (RFC 2790),
// because that can hold passwords: so no answer reaches far behind the end of a table. Call it before the first question.
func (c *Client) RowByRow() { c.most = 1 }

// silentError is an [ErrNoAnswer] that knows more about the reason.
type silentError struct{ text string }

func (e silentError) Error() string        { return e.text }
func (e silentError) Is(target error) bool { return target == ErrNoAnswer }

// Session is one run of questions to a device. It must not be used by several goroutines at once.
type Session struct {
	c     *Client
	ctx   context.Context
	conn  net.Conn
	stop  func() bool
	in    []byte
	rows  int
	bytes int
}

// Open starts a session. The device hears nothing of it until the first question.
func (c *Client) Open(ctx context.Context) (*Session, error) {
	conn, err := (&net.Dialer{Timeout: c.cfg.Timeout}).DialContext(ctx, "udp", c.cfg.Address)
	if err != nil {
		return nil, devicetls.Error(err)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	return &Session{c: c, ctx: ctx, conn: conn, stop: stop, in: make([]byte, maxMessage+1)}, nil
}

// Close ends the session.
func (s *Session) Close() {
	s.stop()
	_ = s.conn.Close()
}

// Get reads single values. The answer has one row for each name, in the same order.
func (s *Session) Get(names ...OID) ([]Row, error) {
	rows, err := s.ask(request{kind: getRequest, names: names})
	if errors.Is(err, statusError(noSuchName)) { // the error is for all of them, so ask for each by itself
		if len(names) == 1 {
			return []Row{{OID: names[0], Value: Value{Kind: noSuchInstance}}}, nil
		}
		rows = nil
		for _, name := range names {
			one, err := s.Get(name)
			if err != nil {
				return nil, err
			}
			rows = append(rows, one...)
		}
		return rows, nil
	}
	if err != nil {
		return nil, err
	}
	if !slices.EqualFunc(rows, names, func(r Row, o OID) bool { return slices.Equal(r.OID, o) }) {
		return nil, fmt.Errorf("%w: the device answered something else than it was asked", ErrIncomplete)
	}
	return rows, nil
}

// Stop ends the walk through one table early, when each returns it.
var Stop = errors.New("enough of this table") //nolint:staticcheck,revive // it is no failure, like fs.SkipDir

// Walk reads everything below table and calls each with the rest of the name. A table that the
// device doesn't have, or that the user may not read, has no rows. A row can be without a value,
// see [Value.Exists]. After an error, the rows that each got so far are not the whole table.
func (s *Session) Walk(table OID, each func(index OID, v Value) error) error {
	_, err := s.walk(table, -1, each)
	return err
}

// WalkAll is Walk for several tables, one after the other. It never asks for two of them in one request: RouterOS 7.25.3
// says nothing at all when one of them isn't there, and other devices answer with an error.
func (s *Session) WalkAll(tables []OID, each func(table int, index OID, v Value) error) error {
	expected := -1
	for i, table := range tables {
		rows, err := s.walk(table, expected, func(index OID, v Value) error { return each(i, index, v) })
		if err != nil {
			return err
		}
		expected = max(expected, rows) // mostly the tables have the same rows
	}
	return nil
}

// walk also says how many rows there were. With expected, it asks for so many and the one behind them, and then for more if there are.
func (s *Session) walk(table OID, expected int, each func(index OID, v Value) error) (count int, err error) {
	from, most := table, s.c.most
	for {
		n := most
		if expected >= count {
			n = min(most, expected-count+1)
		}
		rows, err := s.ask(request{kind: getBulk, names: []OID{from}, repetitions: int64(n)})
		if n > 1 && (errors.Is(err, statusError(tooBig)) || errors.Is(err, statusError(general)) || errors.Is(err, statusError(noSuchName))) { // Net-SNMP says the second when so many rows don't fit
			most = n / 2
			continue
		}
		if errors.Is(err, statusError(noSuchName)) { // nothing comes behind this name
			return count, nil
		}
		if err != nil {
			return count, err
		}
		if len(rows) == 0 {
			return count, fmt.Errorf("%w: the device stopped in the middle of a table", ErrIncomplete)
		}
		for _, r := range rows {
			if r.Value.Kind == endOfView || !r.OID.In(table) && slices.Compare(r.OID, table) > 0 {
				return count, nil
			}
			if slices.Compare(r.OID, from) <= 0 {
				return count, fmt.Errorf("%w: the device repeats itself", ErrIncomplete)
			}
			if s.rows += 1 + len(r.OID)/longName; s.rows > s.c.maxRows {
				return count, fmt.Errorf("%w: it has more than %d rows, the most the relay reads at once", ErrIncomplete, s.c.maxRows)
			}
			if s.rows > s.c.manyRows { // the rows count, not the bytes of the answer
				if err := sdk.Room(s.ctx); err != nil {
					return count, err
				}
			}
			count++
			switch err := each(r.OID[len(table):], r.Value); {
			case errors.Is(err, Stop):
				return count, nil
			case err != nil:
				return count, err
			}
			from = r.OID
		}
	}
}

// ask sends a request, again if needed, and returns the rows of the answer.
func (s *Session) ask(r request) ([]Row, error) {
	r.id = int64(rand.Int32()) //nolint:gosec // it only tells answers apart
	pdu, err := r.encode()
	if err != nil {
		return nil, err
	}
	if s.c.cfg.Community != "" {
		message := wrap(tagSequence, integer(1), octets([]byte(s.c.cfg.Community)), pdu)
		// A device that says nothing may know only version 1. So as long as nothing came back in a
		// session, each repeat goes out together with a Get of version 1, with the community that went
		// out already. That is so for a first Get and for the first step through a table.
		var probe []byte
		if s.bytes == 0 {
			old, err := request{kind: getRequest, id: r.id, names: []OID{sysUpTime}}.encode()
			if err != nil {
				return nil, err
			}
			probe = wrap(tagSequence, integer(0), octets([]byte(s.c.cfg.Community)), old)
		}
		return exchange(s, message, probe, func(in []byte) ([]Row, error) { return s.readV2(in, r.id) })
	}
	return s.askV3(r.id, pdu)
}

// errNotMine is a reason to go on, which never leaves this package.
var errNotMine = errors.New("an answer to another request")

// unproven is what is wrong with a message that anybody on the network could have sent. The answer
// of the device can still come, so this is the reason only when nothing better does. With refusal the
// message says why the device doesn't accept the request. That counts more than other reasons.
type unproven struct {
	error
	refusal bool
}

func (u unproven) Unwrap() error { return u.error }

// exchange sends the message until read accepts an answer or the time is over. When it sends the
// message again, it sends probe too, if there is one.
func exchange[T any](s *Session, message, probe []byte, read func([]byte) (T, error)) (none T, err error) {
	var reason unproven
	for attempt := range attempts {
		if _, err := s.conn.Write(message); err != nil && s.ctx.Err() == nil {
			return none, errClosed
		}
		if attempt > 0 && probe != nil {
			_, _ = s.conn.Write(probe) // the message itself tells when nothing can be sent
		}
		_ = s.conn.SetReadDeadline(time.Now().Add(s.c.cfg.Timeout / attempts))
		for {
			n, err := s.conn.Read(s.in)
			var timeout net.Error
			switch {
			case s.ctx.Err() != nil:
				if errors.Is(reason.error, errOnlyV1) { // the time is over, and the reason is known
					return none, errOnlyV1
				}
				return none, s.ctx.Err()
			case errors.As(err, &timeout) && timeout.Timeout():
			case err != nil:
				return none, errClosed
			}
			if err != nil {
				break
			}
			if bytes.Equal(s.in[:n], message) {
				continue // with SNMPv3 it has the right signature: the relay's own
			}
			got, err := read(s.in[:n])
			var now unproven
			switch {
			case errors.As(err, &now):
				if now.refusal || !reason.refusal {
					reason = now
				}
			case !errors.Is(err, errNotMine):
				if s.bytes += n; s.bytes > s.c.maxBytes {
					return none, fmt.Errorf("%w: it is larger than %d MB, the most the relay reads at once", ErrIncomplete, s.c.maxBytes>>20)
				}
				return got, err
			}
		}
		if reason.refusal { // asking again would get the same
			return none, reason.error
		}
	}
	if reason.error != nil {
		return none, reason.error
	}
	if s.c.cfg.Community != "" {
		return none, silentError{ErrNoAnswer.Error() + ". With a wrong community, a device says nothing either"}
	}
	return none, ErrNoAnswer
}

var errClosed = errors.New("nothing answers at this address and port: is SNMP switched on there?")

func (s *Session) readV2(in []byte, id int64) ([]Row, error) {
	outer := &reader{in}
	all, err := outer.within(tagSequence)
	if err != nil || len(outer.rest) > 0 {
		return nil, unproven{error: errMalformed}
	}
	version, err := all.number(0, 1)
	if err != nil {
		return nil, unproven{error: err}
	}
	if community, err := all.expect(tagOctets); err != nil || string(community) != s.c.cfg.Community {
		return nil, unproven{error: errMalformed}
	}
	a, err := readPDU(all)
	rows, err := finish(a, err, id)
	if version == 0 { // the answer to the probe. The one to the request itself can still come
		if errors.Is(err, errNotMine) { // to the probe of an earlier request
			return nil, errNotMine
		}
		if errors.Is(err, errMalformed) {
			return nil, unproven{error: errMalformed}
		}
		return nil, unproven{error: errOnlyV1}
	}
	if errors.Is(err, errMalformed) {
		err = unproven{error: err}
	}
	return rows, err
}

func finish(a answer, err error, id int64) ([]Row, error) {
	if (err == nil || errors.As(err, new(statusError))) && a.id != id {
		return nil, errNotMine
	}
	if err == nil && a.kind != tagResponse {
		err = errMalformed
	}
	return a.rows, err
}

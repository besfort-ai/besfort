// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package link

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/coder/websocket"
)

// Directory is where a server keeps its relays and codes.
type Directory interface {
	// Enroll uses up a one-time code and keeps the public key of the new relay. It
	// returns the relay's id, or [ErrBadCode]. Two calls with the same code at the
	// same moment must not both succeed.
	Enroll(ctx context.Context, code string, key ed25519.PublicKey, name string) (relay string, err error)
	// Key returns the public key of a relay, or [ErrUnknownRelay].
	Key(ctx context.Context, relay string) (ed25519.PublicKey, error)
}

// Server is the server's end. It answers at [EnrollPath] and [LinkPath].
type Server struct {
	// Address is the server's own address, such as https://besfort.example.com. Relays
	// sign it, so it comes from the settings and never from a request.
	Address   string
	Directory Directory
	// Connected gets every new connection. A relay has one at a time: a new one ends the
	// one before. When the relay is gone, ctx ends. When
	// Connected returns, the connection ends.
	Connected func(ctx context.Context, c *Conn)
	Log       *slog.Logger

	times times
	open  *seats
}

// Handler returns the handler for both addresses.
func (s *Server) Handler() (http.Handler, error) {
	address, err := Address(s.Address)
	if err != nil {
		return nil, err
	}
	if s.Directory == nil || s.Connected == nil {
		return nil, errors.New("link: a server needs a directory and something that takes the connections")
	}
	c := *s
	c.Address = address
	if c.times == (times{}) {
		c.times = normal
	}
	if c.Log == nil {
		c.Log = slog.New(slog.DiscardHandler)
	}
	c.open = &seats{taken: map[string]*Conn{}}
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+EnrollPath, c.enroll)
	mux.HandleFunc("GET "+LinkPath, c.link)
	return mux, nil
}

func (s *Server) enroll(w http.ResponseWriter, r *http.Request) {
	answer := func(status int, e enrollment) {
		e.Protocol = Protocol
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(e)
	}
	// Size and time are limited, because everybody can send this request.
	if err := http.NewResponseController(w).SetReadDeadline(time.Now().Add(s.times.first)); err != nil {
		s.Log.ErrorContext(r.Context(), "the time of a request cannot be limited", "err", err)
		answer(http.StatusInternalServerError, enrollment{Reason: reasonOf(ErrFailed)})
		return
	}
	var e enrollment
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, firstBytes))
	if err != nil || json.Unmarshal(data, &e) != nil {
		answer(http.StatusBadRequest, enrollment{Reason: reasonOf(ErrFailed)})
		return
	}
	if e.Protocol != Protocol {
		answer(http.StatusUpgradeRequired, enrollment{Reason: reasonOf(ErrVersion)})
		return
	}
	if !named(e.Code) || !named(e.Name) || len(e.PublicKey) != ed25519.PublicKeySize {
		answer(http.StatusForbidden, enrollment{Reason: reasonOf(ErrBadCode)})
		return
	}
	id, err := s.Directory.Enroll(r.Context(), e.Code, e.PublicKey, e.Name)
	switch {
	case errors.Is(err, ErrBadCode):
		answer(http.StatusForbidden, enrollment{Reason: reasonOf(ErrBadCode)})
	case err != nil:
		s.Log.ErrorContext(r.Context(), "a relay could not be connected", "err", err)
		answer(http.StatusServiceUnavailable, enrollment{Reason: reasonOf(ErrFailed)})
	default:
		answer(http.StatusOK, enrollment{Relay: id})
	}
}

func (s *Server) link(w http.ResponseWriter, r *http.Request) {
	ws, err := websocket.Accept(w, r, nil)
	if err != nil {
		return // Accept has answered
	}
	defer ws.CloseNow() //nolint:errcheck // the connection is over
	// The request's context can have a time limit for ordinary pages.
	ctx, end := context.WithCancelCause(context.WithoutCancel(r.Context()))
	defer end(ErrDisconnected)
	c, err := s.meet(ctx, newWire(ws, s.times))
	if err == nil {
		c.end = end
		s.open.enter(c)
		defer s.open.leave(c)
		if err = c.hello(ctx, s.times.first); errors.Is(err, ErrMessage) {
			c.refuse(ErrNotTaken)
		}
	}
	if err != nil {
		log := s.Log
		if c != nil {
			log = log.With("relay", c.Relay)
			err = cmp.Or(c.replacedBy(), err)
		}
		log.WarnContext(ctx, "a relay was refused", "err", err)
		return
	}
	go c.wire.keepAlive(ctx)
	go s.listen(ctx, c)
	s.Connected(ctx, c)
}

// listen takes the relay's messages until the connection ends, and writes into the log why it
// did. The texts are the relay's own: what the other end sent does not belong there unchecked.
func (s *Server) listen(ctx context.Context, c *Conn) {
	defer c.Close()
	closed, err := c.receive(ctx, s.times.silence)
	if errors.Is(err, ErrMessage) {
		s.Log.WarnContext(ctx, "the connection to a relay ended", "relay", c.Relay, "err", err)
		c.refuse(ErrNotTaken)
		return
	}
	c.Close()
	why := c.replacedBy()
	switch {
	case why != nil:
		err = why
	case c.wire.notRead():
		err = errNotRead
	case closed:
		return // this end closed it
	case !errors.Is(err, ErrTooLarge) && !errors.Is(err, ErrSilent):
		err = errGone
	}
	s.Log.WarnContext(ctx, "the connection to a relay ended", "relay", c.Relay, "err", err)
}

var (
	errGone = errors.New("the relay stopped, or the network between them broke off")
	// A relay that comes back before this end noticed that it was gone takes its own place.
	errTaken = errors.New("a newer connection with the same key took its place: the relay came back, or a second one uses its key")
)

// meet finds out who is there. Everything up to then is small and quick.
func (s *Server) meet(ctx context.Context, w wire) (*Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, s.times.first)
	defer cancel()
	w.ws.SetReadLimit(firstBytes)
	challenge := make([]byte, challengeSize)
	_, _ = rand.Read(challenge) // never fails
	if err := w.send(ctx, message{Kind: kindChallenge, Protocol: Protocol, Challenge: challenge}); err != nil {
		return nil, err
	}
	m, err := w.receive(ctx, s.times.first)
	if err != nil {
		return nil, err
	}
	// link ends the connection. A close with a farewell would wait for the other end without a limit.
	refuse := func(err error) (*Conn, error) {
		_ = w.send(ctx, message{Kind: kindRefused, Reason: reasonOf(err)})
		return nil, err
	}
	if m.Kind != kindAuth {
		return nil, fmt.Errorf("%w: expected auth", ErrMessage)
	}
	if m.Protocol != Protocol {
		return refuse(ErrVersion)
	}
	if !named(m.Relay) {
		return refuse(ErrUnknownRelay)
	}
	key, err := s.Directory.Key(ctx, m.Relay)
	if errors.Is(err, ErrUnknownRelay) {
		return refuse(ErrUnknownRelay)
	}
	if err != nil {
		return nil, fmt.Errorf("looking up the relay: %w", err) // the relay tries again later
	}
	if !verify(key, s.Address, m.Relay, challenge, m.Signature) {
		return refuse(ErrSignature)
	}
	return &Conn{Relay: m.Relay, wire: w, waiting: map[uint64]chan message{}}, nil
}

// seats holds the one connection of each relay.
type seats struct {
	mu    sync.Mutex
	taken map[string]*Conn
}

func (s *seats) enter(c *Conn) {
	s.mu.Lock()
	before := s.taken[c.Relay]
	s.taken[c.Relay] = c
	s.mu.Unlock()
	if before != nil {
		before.mu.Lock()
		before.replaced = true
		before.mu.Unlock()
		before.refuse(ErrReplaced) // the new one waits meanwhile
	}
}

func (s *seats) leave(c *Conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.taken[c.Relay] == c {
		delete(s.taken, c.Relay)
	}
}

// Conn is a connected relay.
type Conn struct {
	Relay   string // the relay's id
	Version string // what the relay says about itself
	Tools   []Tool // all of them are marked as tools that read
	Limits  bool   // whether it can keep a call to some of its devices, see [Call.Only]

	wire wire
	end  context.CancelCauseFunc

	mu      sync.Mutex
	last    uint64
	waiting map[uint64]chan message // for the answer, by call
	calls   int                     // that run, or whose messages are not out yet
	over    bool
	devices []Device
	told    time.Time // when the relay last sent them

	replaced bool // a newer connection of the same relay ends this one
}

// hello welcomes the relay and takes what it says about itself.
func (c *Conn) hello(ctx context.Context, wait time.Duration) error {
	if err := c.wire.send(ctx, message{Kind: kindWelcome}); err != nil {
		return err
	}
	c.wire.ws.SetReadLimit(toServer)
	m, err := c.wire.receive(ctx, wait)
	if err != nil {
		return err
	}
	if m.Kind != kindHello {
		return fmt.Errorf("%w: expected hello", ErrMessage)
	}
	c.Version, c.Tools, c.Limits = m.Version, m.Tools, m.Limits
	return nil
}

// replacedBy says that a newer connection took this one's place, if one did.
func (c *Conn) replacedBy() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.replaced {
		return errTaken
	}
	return nil
}

// Close ends the connection.
func (c *Conn) Close() {
	c.end(ErrDisconnected)
	_ = c.wire.ws.CloseNow()
}

// refuse tells the relay why and ends the connection, after a moment also when nobody reads it.
func (c *Conn) refuse(why error) {
	late := time.AfterFunc(200*time.Millisecond, c.Close)
	defer late.Stop()
	_ = c.wire.send(context.Background(), message{Kind: kindRefused, Reason: reasonOf(why)})
	c.Close()
}

// receive gives every answer to the call that waits for it, and says why it stopped, and whether
// this end had closed the connection. A call that hears of the end can be what closes it, so
// receive looks before it tells them.
func (c *Conn) receive(ctx context.Context, silence time.Duration) (closed bool, err error) {
	defer func() {
		c.mu.Lock()
		c.over = true
		for id, ch := range c.waiting {
			close(ch)
			delete(c.waiting, id)
		}
		c.mu.Unlock()
	}()
	for {
		m, err := c.wire.receive(ctx, silence)
		if err != nil {
			return ctx.Err() != nil, err
		}
		if m.Kind == kindDevices {
			c.keepDevices(m.Devices)
			continue
		}
		if m.Kind != kindResult && m.Kind != kindError {
			continue
		}
		c.mu.Lock()
		ch := c.waiting[m.ID] // nil for a call nobody waits for any more
		delete(c.waiting, m.ID)
		c.mu.Unlock()
		if ch != nil {
			ch <- m // has room for one
		}
	}
}

// Call runs a tool on the relay and waits for its result. The deadline of ctx is
// the time limit of the call, one minute without a deadline and two at most. When
// ctx ends early, the relay stops the call, or never hears of it.
func (c *Conn) Call(ctx context.Context, call Call) (Result, error) {
	known := false
	for _, t := range c.Tools {
		known = known || t.Name == call.Tool && t.Access == ReadOnly
	}
	if !known {
		return Result{}, ErrUnknownTool
	}
	if call.Only != nil && !c.Limits {
		return Result{}, ErrOldRelay
	}
	args := bytes.TrimSpace(call.Args)
	if len(args) == 0 {
		args = []byte("{}")
	}
	if len(args) > MaxArgs {
		return Result{}, ErrTooLarge
	}
	limit := defaultLimit
	if end, ok := ctx.Deadline(); ok {
		limit = min(time.Until(end), MaxLimit)
	}
	if limit < time.Millisecond {
		return Result{}, ErrTimeLimit
	}
	ctx, stop := context.WithTimeout(ctx, limit)
	defer stop()
	if ctx.Err() != nil {
		return Result{}, whyEnded(ctx)
	}

	c.mu.Lock()
	c.last++
	id := c.last
	c.mu.Unlock()
	m := message{Kind: kindCall, ID: id, Tool: call.Tool, Args: args, LimitMS: limit.Milliseconds(), Person: &call.Person, Connection: &call.Connection, Only: call.Only, Objects: call.Objects}
	data, err := encode(m)
	if err == nil {
		_, err = parse(data) // what the relay could not read would end the connection for everybody
	}
	if err != nil {
		return Result{}, fmt.Errorf("%w: a call needs valid arguments, a person and a connection, and a list of devices no longer than the relay may have", ErrMessage)
	}
	if len(data) > toRelayBytes {
		return Result{}, ErrTooLarge
	}

	answer := make(chan message, 1)
	c.mu.Lock()
	switch {
	case c.over:
		c.mu.Unlock()
		return Result{}, ErrDisconnected
	case c.calls >= MaxCalls:
		c.mu.Unlock()
		return Result{}, ErrBusy
	}
	c.calls++
	c.waiting[id] = answer
	c.mu.Unlock()
	free := func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		delete(c.waiting, id)
		c.calls--
	}

	sent := make(chan bool, 1)
	go func() {
		err := c.wire.sendRaw(ctx, data)
		if err != nil && !errors.Is(err, errNotSent) {
			_ = c.wire.ws.CloseNow() // not Close: this end didn't want it, so listen says why
		}
		sent <- err == nil
	}()
	select {
	case m, ok := <-answer:
		select {
		case <-sent: // it is, or the connection is over
			free()
		case <-ctx.Done(): // an answer to a call that is not out yet: no honest relay does that
			go func() { <-sent; free() }()
			return Result{}, whyEnded(ctx)
		}
		switch {
		case !ok:
			return Result{}, ErrDisconnected
		case m.Kind == kindError:
			return Result{}, errorOf(m.Reason)
		case call.Only != nil && m.Result.Device != "" && !slices.Contains(call.Only, m.Result.Device):
			return Result{}, ErrOtherDevice
		}
		return *m.Result, nil
	case <-ctx.Done():
		go func() {
			if <-sent {
				_ = c.wire.send(context.WithoutCancel(ctx), message{Kind: kindCancel, ID: id})
			}
			free() // only now, so that callers who leave cannot pile up messages
		}()
		return Result{}, whyEnded(ctx)
	}
}

func whyEnded(ctx context.Context) error {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return ErrTimeLimit
	}
	return ErrCanceled
}

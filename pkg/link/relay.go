// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package link

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	mathrand "math/rand/v2"
	"net/http"
	"net/http/httptrace"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"github.com/besfort-ai/besfort/internal/crash"
)

type enrollment struct {
	Protocol  int    `json:"protocol"`
	Code      string `json:"code,omitempty"`
	PublicKey []byte `json:"public_key,omitempty"`
	Name      string `json:"name,omitempty"`
	Relay     string `json:"relay,omitempty"`
	Reason    string `json:"reason,omitempty"`
}

// Enroll makes a new key and trades a one-time code for the id of this relay at
// the server. name is what people see on the server. Keep both results: the key is
// what the relay proves itself with from now on.
func Enroll(ctx context.Context, server string, network Network, code, name string) (relay string, key ed25519.PrivateKey, err error) {
	address, err := Address(server)
	if err != nil {
		return "", nil, err
	}
	if !named(name) {
		return "", nil, fmt.Errorf("a relay needs a name with at most %d characters", maxName)
	}
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", nil, fmt.Errorf("link: %w", err)
	}
	body, err := json.Marshal(enrollment{Protocol: Protocol, Code: code, PublicKey: public, Name: name})
	if err != nil {
		return "", nil, fmt.Errorf("link: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, address+EnrollPath, bytes.NewReader(body))
	if err != nil {
		return "", nil, fmt.Errorf("link: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := network.client().Do(req)
	if err != nil {
		return "", nil, network.notReached(address, err)
	}
	defer res.Body.Close()
	var answer enrollment
	if err := json.NewDecoder(io.LimitReader(res.Body, firstBytes)).Decode(&answer); err != nil {
		return "", nil, fmt.Errorf("the server answered with status %d and not as a Besfort server does", res.StatusCode)
	}
	if answer.Reason != "" {
		return "", nil, errorOf(answer.Reason)
	}
	if res.StatusCode != http.StatusOK || !named(answer.Relay) {
		return "", nil, fmt.Errorf("the server answered with status %d and without an id for this relay", res.StatusCode)
	}
	return answer.Relay, key, nil
}

// Relay is the relay's end of the connection.
type Relay struct {
	Server  string
	Network Network
	ID      string
	Key     ed25519.PrivateKey
	Version string
	// Tools are the tools the server may call. All must be [ReadOnly].
	Tools []Tool
	// Run does a call. This package passes the result on as it is and keeps no record,
	// so removing secrets and writing the audit line are up to Run. When ctx ends, it
	// must stop soon; its result is then dropped. context.Cause(ctx) says why:
	// [ErrCanceled], [ErrTimeLimit], or [ErrDisconnected] also when the relay itself stops.
	// A call takes one of the MaxCalls places until Run has returned.
	Run func(ctx context.Context, c Call) Result
	// Limits says that Run keeps to the devices in [Call.Only]. Without it, a call that is
	// limited to some devices never reaches Run.
	Limits bool
	// Refused hears of every valid call that never reaches Run: with [ErrUnknownTool],
	// [ErrBusy], [ErrOldRelay], or [ErrCanceled] and [ErrDisconnected] for one that waited for a place.
	Refused func(c Call, why error)
	// Devices checks the devices and says what the server may know about them. It is asked
	// about once a minute while the relay is connected. Leave it out to tell the server nothing.
	Devices func(ctx context.Context) []Device
	Log     *slog.Logger
	// Changed, if set, hears nil when the relay is connected and otherwise why it is not.
	Changed func(error)

	times times
}

// Connect keeps the relay connected until ctx ends. It returns earlier only when
// connecting again cannot help: the server does not know the relay (any more), it
// does not accept the relay's signature, or one of the two ends is too old.
func (r *Relay) Connect(ctx context.Context) error {
	address, err := Address(r.Server)
	if err != nil {
		return err
	}
	if err := checkTools(r.Tools); err != nil {
		return err
	}
	if len(r.Key) != ed25519.PrivateKeySize || !named(r.ID) || !named(r.Version) || r.Run == nil {
		return errors.New("link: a relay needs its id, key, version and a way to run calls")
	}
	if hello, err := encode(r.hello()); err != nil || len(hello) > toServer {
		return errors.New("link: the list of tools is not valid or too large")
	}
	c := *r
	if c.times == (times{}) {
		c.times = normal
	}
	if c.Refused == nil {
		c.Refused = func(Call, error) {}
	}
	if c.Log == nil {
		c.Log = slog.New(slog.DiscardHandler)
	}
	pause := c.times.pause
	for {
		start := time.Now()
		var reached atomic.Bool
		err := c.once(ctx, address, &reached)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		for _, final := range []error{ErrUnknownRelay, ErrVersion, ErrSignature} {
			if errors.Is(err, final) {
				return final
			}
		}
		if time.Since(start) > c.times.stable {
			pause = c.times.pause
		}
		if c.Changed != nil {
			c.Changed(err)
		}
		// The long pause spares a server that has too much to do. When no connection comes about, it is
		// mostly the network of this computer, and people would only wait longer when it is back.
		longest := c.times.maxPause
		if !reached.Load() {
			longest = c.times.noAnswer
		}
		pause = min(pause, longest)
		// A random part, so that many relays do not all come back in the same second.
		wait := pause/2 + mathrand.N(pause/2) //nolint:gosec // no secret
		c.Log.Warn("not connected to the server", "err", err, "next_try_in", wait.Round(time.Millisecond).String())
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
		pause *= 2
	}
}

func (r *Relay) hello() message {
	return message{Kind: kindHello, Version: r.Version, Tools: r.Tools, Limits: r.Limits}
}

// once connects and answers calls until the connection ends. It sets reached when the server, or the
// proxy before it, took a connection.
func (r *Relay) once(ctx context.Context, address string, reached *atomic.Bool) error {
	first, cancel := context.WithTimeout(ctx, r.times.first)
	defer cancel()
	first = httptrace.WithClientTrace(first, &httptrace.ClientTrace{ConnectDone: func(_, _ string, err error) {
		if err == nil {
			reached.Store(true)
		}
	}})
	client := r.Network.client()
	ws, res, err := websocket.Dial(first, address+LinkPath, &websocket.DialOptions{HTTPClient: client})
	if res != nil && res.Body != nil {
		defer res.Body.Close()
	}
	switch {
	case err == nil:
	case res != nil && res.StatusCode == http.StatusUpgradeRequired: // a Besfort server says that when the wish for a WebSocket got lost
		return errors.New("something on the way to the server, for example a company proxy, does not pass WebSocket connections: they have to be allowed there for the server's address")
	case res != nil && res.StatusCode != http.StatusSwitchingProtocols:
		return fmt.Errorf("the server, or something on the way such as a company proxy, answered with status %d and did not connect", res.StatusCode)
	default:
		return r.Network.notReached(address, err)
	}
	defer ws.CloseNow() //nolint:errcheck // the connection is over
	ws.SetReadLimit(toRelayBytes)
	w := newWire(ws, r.times)

	m, err := w.receive(first, r.times.first)
	if err != nil {
		return err
	}
	if m.Kind != kindChallenge {
		return fmt.Errorf("%w: expected a challenge", ErrMessage)
	}
	// The version goes along even if the server speaks another one: the server's
	// answer then says so.
	if err := w.send(first, message{Kind: kindAuth, Protocol: Protocol, Relay: r.ID, Signature: sign(r.Key, address, r.ID, m.Challenge)}); err != nil {
		return err
	}
	if m, err = w.receive(first, r.times.first); err != nil {
		return err
	}
	if m.Kind == kindRefused {
		return errorOf(m.Reason)
	}
	if m.Kind != kindWelcome {
		return fmt.Errorf("%w: expected a welcome", ErrMessage)
	}
	if err := w.send(first, r.hello()); err != nil {
		return err
	}
	r.Log.Info("connected to the server", "server", address)
	if r.Changed != nil {
		r.Changed(nil)
	}
	return r.answer(ctx, w)
}

// running are the calls a relay works on, by id.
type running struct {
	mu     sync.Mutex
	calls  map[uint64]context.CancelCauseFunc
	places chan struct{} // one for each call that runs or whose result is not out yet
}

func (r *Relay) answer(relay context.Context, w wire) error {
	ctx, end := context.WithCancelCause(context.WithoutCancel(relay))
	defer context.AfterFunc(relay, func() { end(ErrDisconnected) })()
	run := &running{calls: map[uint64]context.CancelCauseFunc{}, places: make(chan struct{}, MaxCalls)}
	var wg sync.WaitGroup
	defer func() {
		// Nobody waits for the running calls any more. They get a moment to stop, so
		// that none of them runs next to the next connection.
		end(ErrDisconnected)
		_ = w.ws.CloseNow()
		stopped := make(chan struct{})
		go func() { wg.Wait(); close(stopped) }()
		select {
		case <-stopped:
		case <-time.After(5 * time.Second):
			r.Log.Error("a call or a check of the devices did not stop after the connection ended")
		}
	}()
	go w.keepAlive(ctx)
	if r.Devices != nil {
		wg.Go(func() { r.tellDevices(ctx, w) })
	}
	for {
		m, err := w.receive(ctx, r.times.silence)
		if err != nil {
			return err
		}
		switch m.Kind {
		case kindRefused:
			return errorOf(m.Reason)
		case kindCancel:
			run.mu.Lock()
			if cancel := run.calls[m.ID]; cancel != nil {
				cancel(ErrCanceled)
			}
			run.mu.Unlock()
		case kindCall:
			run.mu.Lock()
			_, twice := run.calls[m.ID]
			busy := len(run.calls) >= 2*MaxCalls // half of them wait for a place
			var callCtx context.Context
			if !twice && !busy {
				var cancel context.CancelCauseFunc
				callCtx, cancel = context.WithCancelCause(ctx)
				run.calls[m.ID] = cancel
			}
			run.mu.Unlock()
			if twice {
				return fmt.Errorf("%w: the same call twice", ErrMessage)
			}
			if busy {
				r.Refused(m.call(), ErrBusy)
				if err := w.send(ctx, message{Kind: kindError, ID: m.ID, Reason: reasonOf(ErrBusy)}); err != nil {
					return err
				}
				continue
			}
			place := false
			select { // here, so that a free place goes to the call that came first
			case run.places <- struct{}{}:
				place = true
			default:
			}
			wg.Go(func() { r.do(callCtx, w, run, m, place) })
		}
	}
}

// do runs one call and sends its result, unless the call was canceled. The server counts a
// call as over a little earlier than the relay does, so one without a place waits a moment.
func (r *Relay) do(ctx context.Context, w wire, run *running, m message, place bool) {
	defer func() {
		run.mu.Lock()
		defer run.mu.Unlock()
		run.calls[m.ID](nil)
		delete(run.calls, m.ID)
	}()
	answer := message{Kind: kindError, ID: m.ID, Reason: reasonOf(ErrBusy)}
	if !place {
		select {
		case run.places <- struct{}{}:
			place = true
		case <-time.After(r.times.place):
		case <-ctx.Done():
		}
	}
	if place {
		defer func() { <-run.places }()
		answer = r.run(ctx, m)
	}
	if !place {
		why := context.Cause(ctx)
		if why == nil {
			why = ErrBusy
		}
		r.Refused(m.call(), why)
	}
	if ctx.Err() != nil {
		return
	}
	data, err := encode(answer)
	if err != nil || len(data) > toServer {
		data, _ = encode(message{Kind: kindError, ID: m.ID, Reason: reasonOf(ErrTooLarge)})
	}
	if err := w.sendRaw(ctx, data); err != nil && !errors.Is(err, errNotSent) {
		_ = w.ws.CloseNow() // the other end is gone or cannot keep up
	}
}

func (m message) call() Call {
	c := Call{Tool: m.Tool, Args: m.Args, Person: *m.Person, Connection: *m.Connection, Objects: m.Objects}
	if m.Only != nil {
		c.Only = append([]string{}, m.Only...) // never nil, which would mean every device
	}
	return c
}

func (r *Relay) run(ctx context.Context, m message) (answer message) {
	failed := func(err error) message { return message{Kind: kindError, ID: m.ID, Reason: reasonOf(err)} }
	known := false
	for _, t := range r.Tools {
		known = known || t.Name == m.Tool && t.Access == ReadOnly
	}
	if !known {
		r.Refused(m.call(), ErrUnknownTool)
		return failed(ErrUnknownTool)
	}
	if m.Only != nil && !r.Limits {
		r.Refused(m.call(), ErrOldRelay)
		return failed(ErrOldRelay)
	}
	limit := MaxLimit
	if m.LimitMS < MaxLimit.Milliseconds() {
		limit = time.Duration(m.LimitMS) * time.Millisecond
	}
	limited, cancel := context.WithTimeoutCause(ctx, limit, ErrTimeLimit)
	defer cancel()
	defer func() {
		if v := recover(); v != nil {
			r.Log.Error("a call crashed", "tool", m.Tool, "panic", crash.Where(v))
			answer = failed(ErrCallFailed)
		}
	}()
	res := r.Run(limited, m.call())
	if limited.Err() != nil {
		return failed(ErrTimeLimit)
	}
	// JSON holds only valid UTF-8, and what replaces the rest counts as well.
	texts := make([]string, len(res.Texts))
	for i, t := range res.Texts {
		texts[i] = strings.ToValidUTF8(t, "\uFFFD")
	}
	if res.Texts = texts; !res.fits() {
		return failed(ErrTooLarge)
	}
	return message{Kind: kindResult, ID: m.ID, Result: &res}
}

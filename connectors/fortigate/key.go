// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/besfort-ai/besfort/internal/crash"
	"github.com/besfort-ai/besfort/internal/devicetls"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

// A FortiGate that refused a few keys, 3 by default, blocks the address they came from. Each further
// block takes twice as long. So the relay tries a refused key only once more by itself, because a
// FortiGate that is just starting can refuse a right one. A question without an answer can have been
// a try with a wrong key too, so it counts as one.
const (
	secondTry   = 5 * time.Minute // after a refused key, and when questions stay without an answer
	whenBlocked = time.Minute     // after an answer 429
	unsureWait  = time.Minute     // after a question without an answer
)

// keyState is what the answers of a FortiGate say about the key. The client's mu protects it.
type keyState struct {
	last    error     // why the relay holds back, nil when it doesn't
	next    time.Time // no question before
	trying  bool      // after the wait one question tries the key, the others wait for its end
	refused bool      // last is a 401
	stopped bool      // no more tries
	taken   bool      // the FortiGate took the key before
	unsure  int       // tries without an answer since then
	counted time.Time // when the last of them ended
	newest  time.Time // when the newest question without an answer began
}

// try is one question to the FortiGate.
type try struct {
	began   time.Time
	alone   bool        // it tries the key after a wait
	sent    atomic.Bool // there is a connection, so the key is on its way
	settled bool        // its end is in the state of the key
	late    chan reply  // what comes after somebody stopped it, nil when nobody waits for that
}

// patience is how many tries may stay without an answer before the relay waits. A key that worked
// before is most likely still right.
func (k *keyState) patience() int {
	if k.taken {
		return 2
	}
	return 1
}

// holdBack starts a question, or returns the answer to give without one.
func (c *Client) holdBack() (*try, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	k := &c.key
	t := &try{began: c.now(), alone: k.last != nil}
	if t.alone {
		if k.stopped || k.trying || t.began.Before(k.next) {
			return nil, k.last
		}
		k.trying = true
	}
	return t, nil
}

// failed keeps what an error of the FortiGate says about the key. Of many questions at once, all
// can come back with a 401. Together they are the first try.
func (c *Client) failed(t *try, e *APIError) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	k := &c.key
	switch {
	case e.Status == http.StatusUnauthorized:
		before := k.unsure
		if before > 0 && t.began.Before(k.counted) { // at the same time as the last one of them
			before--
		}
		k.stopped = k.stopped || t.alone && k.refused || before >= k.patience()
		k.refused = true
		k.last, k.next = e, c.now().Add(secondTry)
	case e.Status == http.StatusTooManyRequests && k.refused:
		k.stopped = true // blocked because of the key, so the key stays the reason
	case e.Status == http.StatusTooManyRequests:
		k.last, k.next = e, c.now().Add(whenBlocked)
	case e.Status >= 400 && e.Status < 500:
		k.accepted() // it knows the key, and refuses something else
	default:
		return e // it says nothing about the key
	}
	t.settled = true
	return e
}

// accepted forgets what was wrong with the key.
func (k *keyState) accepted() { *k = keyState{taken: true} }

// ended keeps how a question ended that didn't bring an answer about the key. A stopped one counts like
// all others without an answer, until its late answer shows that the key is right.
func (c *Client) ended(t *try, err error, answered bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	k := &c.key
	if t.alone {
		k.trying = false
	}
	if !t.settled && err != nil && t.sent.Load() && t.began.After(k.newest) {
		k.newest = t.began
	}
	switch {
	case t.settled || err == nil || !t.sent.Load():
	case answered:
		// Something came back, such as an error of the FortiGate itself. The key may still be wrong.
		if t.alone && k.refused {
			k.next = c.now().Add(secondTry)
		} else if t.alone {
			c.wait(unsureWait, err)
		}
	case k.refused:
		k.stopped = k.stopped || t.alone // that was the second try
	case k.unsure > 0 && t.began.Before(k.counted): // Questions at the same time are one try.
	default:
		k.unsure++
		k.counted = c.now()
		switch {
		case k.last != nil || k.unsure > k.patience():
			c.wait(secondTry, err)
		case k.unsure == k.patience():
			c.wait(unsureWait, err)
		}
	}
	if t.late != nil {
		go c.stoppedAnswer(t.late, t.began)
	}
}

// stoppedAnswer waits for the answer to a question that somebody stopped. A good one takes the doubt away
// that the stop left. All others change nothing, and neither does a good one after a newer answer that refused
// the key or blocked the relay, or after a newer question without an answer: the key can have changed in between.
func (c *Client) stoppedAnswer(late <-chan reply, began time.Time) {
	good := false
	defer func() {
		_ = recover() // a crash here would end the relay, and nobody waits for this answer
		c.mu.Lock()
		defer c.mu.Unlock()
		c.goesOn = false
		if said := (*APIError)(nil); good && !errors.As(c.key.last, &said) && !began.Before(c.key.newest) {
			c.key.accepted()
		}
	}()
	if a := <-late; a.err == nil && a.crash == nil && a.status == http.StatusOK {
		var said struct { // only this, because the answer can be large
			Status string `json:"status"`
		}
		good = json.Unmarshal(a.body, &said) == nil && (said.Status == "" || said.Status == "success")
	}
}

// wait holds the next questions back. Only the text of err stays: it is the end of another question,
// and a later one isn't canceled or too late because that one was. The caller holds mu.
func (c *Client) wait(d time.Duration, err error) {
	long, why := "a minute", strings.TrimPrefix(err.Error(), "FortiGate "+c.name+": ")
	if d == secondTry {
		long = "5 minutes"
	}
	if errors.Is(err, context.Canceled) {
		why = "somebody stopped the last question before its answer came"
	}
	c.key.last = fmt.Errorf("FortiGate %s: the relay waits %s before it asks again: it doesn't know yet whether the key is right, and the FortiGate blocks the relay's address after a few tries with a wrong key. What happened last: %s", c.name, long, why)
	c.key.next = c.now().Add(d)
}

// check asks for the version, for the list of devices.
func (c *Client) check(ctx context.Context) (string, error) {
	st, err := c.checked(ctx)
	if err != nil {
		return "", err
	}
	return st.Firmware, nil
}

// end asks when the certificate ends, in the same way.
func (c *Client) end(ctx context.Context) (sdk.End, error) {
	st, err := c.checked(ctx)
	if err != nil {
		return sdk.End{}, err
	}
	return st.End(), nil
}

// checked asks for the status. When ctx ends first, the question goes on,
// because a late answer still shows that the key is right. A stopped question would leave a slow
// FortiGate in doubt after each check. While one is under way, no second one starts.
func (c *Client) checked(ctx context.Context) (*SystemStatus, error) {
	if c.unusable != nil {
		return nil, c.unusable
	}
	if ctx.Err() != nil {
		return nil, fmt.Errorf("FortiGate %s: %w", c.name, devicetls.Error(ctx.Err()))
	}
	c.mu.Lock()
	run := c.checking
	if run == nil {
		run = &statusCheck{done: make(chan struct{})}
		c.checking = run
		go run.do(context.WithoutCancel(ctx), c)
	}
	c.mu.Unlock()
	select {
	case <-run.done:
		return run.status, run.err
	case <-ctx.Done():
		return nil, fmt.Errorf("FortiGate %s: GET %s: %w", c.name, PathSystemStatus, devicetls.Error(ctx.Err()))
	}
}

type statusCheck struct {
	done   chan struct{}
	status *SystemStatus
	err    error
}

func (r *statusCheck) do(ctx context.Context, c *Client) {
	defer func() {
		if v := recover(); v != nil { // nobody else would catch it here
			r.err = fmt.Errorf("FortiGate %s: %w", c.name, &crash.Error{Place: crash.Where(v)})
		}
		c.mu.Lock()
		c.checking = nil
		c.mu.Unlock()
		close(r.done)
	}()
	r.status, r.err = c.SystemStatus(ctx)
}

// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: Apache-2.0

package mcpserver

import (
	"sync"
	"time"

	"github.com/besfort-ai/besfort/internal/audit"
)

// maxDenied is how many calls that never reach a tool get a line of their own in one minute.
// The rate limit does not count them, so without this the file could grow fast.
const maxDenied = 20

const (
	lastDenied    = "; more calls denied in this minute are only counted"
	countedDenied = "denied calls without a line of their own"
)

// denied writes the audit lines of calls that never reach a tool.
type denied struct {
	mu    sync.Mutex
	from  time.Time // start of the minute
	lines int       // in this minute
	left  int       // calls without a line since the last count
	timer *time.Timer
}

// deny writes the line of a denied call, or counts the call.
func (ts *Tools) deny(ev audit.Event) error {
	d := &ts.denied
	d.mu.Lock()
	defer d.mu.Unlock()
	if time.Since(d.from) >= time.Minute {
		if err := ts.writeLeft(); err != nil {
			d.left++ // this one has no line either
			return err
		}
		d.from, d.lines = time.Now(), 0
	}
	if d.lines == maxDenied {
		if d.left++; d.left == 1 {
			d.timer = time.AfterFunc(time.Until(d.from.Add(time.Minute)), ts.Flush)
		}
		return nil
	}
	if d.lines++; d.lines == maxDenied {
		ev.Reason += lastDenied // so the file says it even if the relay crashes before the count
	}
	_, err := ts.opts.Audit.Append(ev)
	return err
}

// Flush writes down how many denied calls have no line yet. It happens by itself every minute.
// Call it before the audit log is closed.
func (ts *Tools) Flush() {
	ts.denied.mu.Lock()
	defer ts.denied.mu.Unlock()
	if err := ts.writeLeft(); err != nil {
		ts.opts.Logger.Error("audit write failed", "denied_calls", ts.denied.left, "err", err)
	}
}

func (ts *Tools) writeLeft() error {
	d := &ts.denied
	if d.left == 0 {
		return nil
	}
	d.timer.Stop()
	if _, err := ts.opts.Audit.Append(audit.Event{
		RelayVersion: ts.opts.Version, Decision: audit.Denied, Reason: countedDenied, Outcome: audit.Failed, LeftOut: d.left,
	}); err != nil {
		return err // the number stays for the next try
	}
	d.left = 0
	return nil
}

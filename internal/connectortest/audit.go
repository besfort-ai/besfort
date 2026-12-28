// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package connectortest

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/besfort-ai/relay/internal/audit"
)

// checkAudit: every call writes exactly one line, also when it fails or is
// refused. Without a line there is no result, and the device is asked only
// during a call. The line names the device, also when the caller left it out. The relay itself stops wrong and refused calls before they reach
// a connector, so no bad connector in the tests can break that part.
func (s *suite) checkAudit() {
	path := filepath.Join(s.dir, "audit.jsonl")
	_ = os.Remove(path)
	file, err := audit.Open(path)
	if err != nil {
		s.failf("", "%v", err)
		return
	}
	defer file.Close()
	l := s.lab(labOptions{audit: file})
	if l == nil {
		return
	}
	defer l.close()
	lines := 0
	// one calls a tool and returns its line and the number of requests it caused.
	one := func(c *call, what string) (result, audit.Event, int) {
		before := l.device.count()
		res := l.call(c)
		events, err := readEvents(path)
		if err != nil {
			s.failf(c.tool, "%v", err)
		}
		added := len(events) - lines
		lines = len(events)
		if added != 1 {
			s.failf(c.tool, "%s wrote %d audit lines, want 1", what, added)
			return res, audit.Event{}, 0
		}
		e := events[lines-1]
		if e.Tool != c.tool || (e.Outcome == audit.OK) == res.failed {
			s.failf(c.tool, "%s: the audit line says tool %q, outcome %q", what, e.Tool, e.Outcome)
		}
		return res, e, l.device.count() - before
	}
	if n := l.device.count(); n > 0 {
		s.failf("", "asks the device %d times before any call, so there is no record of it", n)
	}
	for _, c := range s.calls {
		l.device.setAnswer(nil)
		named := func(e audit.Event, what string) {
			if !c.local && e.Tool != "" && e.Device != deviceName {
				s.failf(c.tool, "%s: the audit line says device %q, want %q, which sdk.Asks sets", what, e.Device, deviceName)
			}
		}
		_, e, _ := one(c, "a call")
		named(e, "a call")
		if _, _, asked := one(&call{tool: c.tool, args: unknownArg}, "a call with a wrong argument"); asked > 0 {
			s.failf(c.tool, "asks the device although the arguments are wrong")
		}
		for _, address := range c.addresses {
			l.device.spoil(address, drop)
			_, e, _ := one(c, "a call that fails")
			named(e, "a call that fails")
		}
	}
	n := l.device.count()
	for range 30 { // three seconds, because on a busy computer such a request can take a while
		if time.Sleep(100 * time.Millisecond); l.device.count() != n {
			break
		}
	}
	if l.device.count() != n {
		s.failf("", "asks the device after the last call has ended, so there is no record of it")
	}
	if n, _, err := audit.VerifyFile(path); err != nil || n != int64(lines) {
		s.failf("", "the audit file does not check out: %d of %d lines, %v", n, lines, err)
	}

	// One call is allowed, all others are refused.
	var busy *lab
	for i, c := range s.calls {
		if i%10 == 0 { // after many refused calls in a minute, the relay only counts them
			if busy != nil {
				busy.close()
			}
			if busy = s.lab(labOptions{callsPerMinute: 1}); busy == nil {
				return
			}
			busy.call(s.calls[0])
		}
		before := busy.device.count()
		busy.log.take()
		res := busy.call(c)
		line := busy.log.take()
		var e audit.Event
		_ = json.Unmarshal([]byte(line), &e)
		if n := strings.Count(line, "\n"); !res.failed || n != 1 || e.Decision != audit.Denied {
			s.failf(c.tool, "a refused call must fail and write one line that says denied, wrote %d that says %q", n, e.Decision)
		}
		if busy.device.count() != before {
			s.failf(c.tool, "asks the device although the call was refused")
		}
	}
	if busy != nil {
		busy.close()
	}

	mute := s.lab(labOptions{audit: brokenLog{}})
	if mute == nil {
		return
	}
	defer mute.close()
	for _, c := range s.calls {
		res := mute.call(c)
		if data, _, _ := strings.Cut(c.answer, "\n"); !res.failed || strings.Contains(res.text, data) {
			s.failf(c.tool, "returns a result although the audit line could not be written")
		}
	}
}

func readEvents(path string) ([]audit.Event, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []audit.Event
	for line := range bytes.Lines(b) {
		var e audit.Event
		if err := json.Unmarshal(line, &e); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, nil
}

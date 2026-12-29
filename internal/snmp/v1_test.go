// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package snmp

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// A device with only SNMP version 1 says nothing to version 2c. The error says why, also when the
// caller has no more time than one request has, and whether the session starts with a value or a table.
func TestOnlyVersion1(t *testing.T) {
	first := map[string]func(*Session) error{
		"get": func(s *Session) error {
			_, err := s.Get(MustOID("1.3.6.1.2.1.1.5.0"))
			return err
		},
		"walk": func(s *Session) error {
			_, err := walk(s, "1.3.6.1.2.1.2")
			return err
		},
	}
	for kind, ask := range first {
		for _, limit := range []time.Duration{time.Minute, 900 * time.Millisecond} {
			a := agent()
			a.OnlyV1 = true
			cfg := config()
			cfg.Timeout = 900 * time.Millisecond
			c := start(t, a, values().Handler(), cfg)
			ctx, stop := context.WithTimeout(t.Context(), limit)
			defer stop()
			s, err := c.Open(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			if err := ask(s); !errors.Is(err, errOnlyV1) || errors.Is(err, ErrNoAnswer) || !strings.Contains(err.Error(), "answered SNMP version 1, but not version 2c") || !strings.Contains(err.Error(), "web page") {
				t.Errorf("%s, limit %s: %v", kind, limit, err)
			}
		}
	}
}

// A device that knows both versions can answer version 1 first. That doesn't make it one with only version 1.
func TestBothVersionsVersion1First(t *testing.T) {
	a := agent()
	a.V1 = true
	cfg := config()
	cfg.Timeout = 900 * time.Millisecond
	c := start(t, a, values().Handler(), cfg)
	var v1, v2 atomic.Int32
	a.SetChange(func(answer []byte) []byte {
		if answer[4] == 0 { // the version, in a short message
			v1.Add(1)
		} else if v2.Add(1) <= 2 { // lost, so the answer to version 1 is there before one to version 2c
			return nil
		}
		return answer
	})
	rows, err := open(t, c).Get(MustOID("1.3.6.1.2.1.1.5.0"))
	if err != nil || len(rows) != 1 || string(rows[0].Value.Bytes) != "switch-7" || v1.Load() == 0 {
		t.Errorf("%v %v, %d answers with version 1", rows, err, v1.Load())
	}
}

// With version 3 there is no community, so the relay sends none to find out.
func TestNoVersion1WithVersion3(t *testing.T) {
	a := agentV3()
	a.OnlyV1, a.Community = true, "readable"
	cfg := configV3()
	cfg.Timeout = 900 * time.Millisecond
	s := open(t, start(t, a, values().Handler(), cfg))
	if _, err := s.Get(MustOID("1.3.6.1.2.1.1.5.0")); !errors.Is(err, ErrNoAnswer) || len(a.Seen()) > 0 {
		t.Errorf("%v, the device saw %v", err, a.Seen())
	}
}

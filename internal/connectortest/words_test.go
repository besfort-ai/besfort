// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package connectortest_test

import (
	"testing"

	"github.com/besfort-ai/besfort/internal/connectortest"
)

type counts struct {
	testing.TB
	failed bool
}

func (c *counts) Helper()               {}
func (c *counts) Errorf(string, ...any) { c.failed = true }

func TestPlain(t *testing.T) {
	for text, raw := range map[string]bool{
		`Get "https://192.0.2.1/api": EOF`: true, "dial tcp 192.0.2.1:443: refused": true, "it answered with HTTP 403": true,
		"HTTP 500": true, "HTTP 500. New paths left to try: 2": true, "returned HTTP 405: ": true,
		"HTTP 403: the key may not read this": false, "returned HTTP 500: the FortiGate has a problem": false,
	} {
		c := &counts{TB: t}
		if connectortest.Plain(c, text); c.failed != raw {
			t.Errorf("%q: %v", text, c.failed)
		}
	}
}

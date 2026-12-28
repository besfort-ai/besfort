// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package apidevices

import (
	"net/http"
	"time"
)

// SetClock is for tests of the pauses.
func (c *Client) SetClock(now func() time.Time) { c.now = now }

// Parse and OwnNetwork are for tests.
var (
	Parse      = parse
	OwnNetwork = ownNetwork
)

// Do sends any request through what stands in front of the network.
func (c *Client) Do(r *http.Request) (*http.Response, error) { return c.http.Transport.RoundTrip(r) }

// ErrGate is what it says when it refuses one.
var ErrGate = errGate

// HasProxy says whether requests can go through a proxy.
func HasProxy(c *Client) bool {
	return c.http.Transport.(gate).next.(*http.Transport).Proxy != nil
}

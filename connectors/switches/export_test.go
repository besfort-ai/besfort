// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package switches

import (
	"context"
	"time"

	"github.com/besfort-ai/besfort/internal/snmp"
)

// SetLimit is for a test that can't wait for the real limit.
func (c *Client) SetLimit(d time.Duration) { c.limit = d }

// SetWait takes the place of the time between two looks at the counters.
func (c *Client) SetWait(wait func(context.Context, time.Duration) error) { c.wait = wait }

// Crashing is a switch whose reading crashes. It does so with panic and not with a nil pointer: on some computers, Windows
// ends the whole program for that on a new goroutine, see the test of internal/crash.
func Crashing(name string) *Client { return &Client{name: name, limit: time.Minute, snmp: crashing{}} }

type crashing struct{}

func (crashing) Open(context.Context) (*snmp.Session, error) { panic("hunter2") }
func (crashing) RowByRow()                                   {}

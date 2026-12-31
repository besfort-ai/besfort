// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"errors"
	"io"
	"sync"

	"github.com/besfort-ai/besfort/internal/guard"
)

// shown is a device's text for the terminal: checked like every result, and on
// one line, so that it can't look like a line of the relay.
func shown(s string) string {
	s, _ = guard.Line(s)
	return s
}

// shownError is shown for an error, because an error can quote the device.
func shownError(err error) error {
	msg, _ := guard.Error(err)
	return errors.New(msg)
}

// plainWriter leaves out characters that a terminal obeys or does not show. A
// device's text is already without them, so nothing changes it after its check.
// This is for everything else, such as a file name in an error. One writes at a time: a command, and Go's network
// code, which writes to its log whenever it wants.
type plainWriter struct {
	out  io.Writer
	turn *sync.Mutex
}

func newPlainWriter(out io.Writer) plainWriter { return plainWriter{out, new(sync.Mutex)} }

func (p plainWriter) Write(b []byte) (int, error) {
	p.turn.Lock()
	defer p.turn.Unlock()
	if _, err := io.WriteString(p.out, guard.Visible(string(b))); err != nil {
		return 0, err
	}
	return len(b), nil
}

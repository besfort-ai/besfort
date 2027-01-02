// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package change

import (
	"errors"
	"fmt"
	"io"
	"net"
	"strings"

	"github.com/besfort-ai/besfort/internal/devicetls"
)

// Unknown is what the relay says when nobody knows whether a device made a change.
const Unknown = "nobody knows whether the change was made. Look at the device before you try again"

// Told is an answer of a device without success, with what a person can do about it, in the words of the relay.
type Told struct {
	Status int
	Advice string
}

func (e *Told) Error() string { return fmt.Sprintf("HTTP %d: %s", e.Status, e.Advice) }

// advise is the advice in an error of a device as a sentence of its own, or nothing.
func advise(err error) string {
	if back := (*WithdrawnError)(nil); errors.As(err, &back) {
		return text(back) + "."
	}
	if kept := (*KeptError)(nil); errors.As(err, &kept) {
		return "Something that was to be deleted stays: " + text(kept) + "."
	}
	var told *Told
	if !errors.As(err, &told) {
		return ""
	}
	return strings.ToUpper(told.Advice[:1]) + told.Advice[1:] + "."
}

// Broken says what happened when a request to a device got no whole answer. write means that the
// request can change something. Then nobody knows whether it did, and the text doesn't ask to try again.
func Broken(err error, write bool) error {
	said := devicetls.Error(err)
	if !write {
		return said
	}
	var network *net.OpError
	var slow net.Error
	dialing := errors.As(err, &network) && network.Op == "dial"
	// The usual texts for these ask to try again.
	// An alert of the device, "remote error", has a text of its own that doesn't ask that.
	if !dialing && (network != nil && network.Op != "remote error" ||
		errors.As(err, &slow) && slow.Timeout() || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)) {
		return fmt.Errorf("%s. The connection broke off, or the answer didn't come in time (%w)", Unknown, detail{err})
	}
	return fmt.Errorf("%s. What happened: %w", Unknown, said)
}

// detail names an error of the connection by the words of the system, without addresses and without what
// the device sent.
type detail struct{ error }

func (d detail) Error() string {
	var network *net.OpError
	var slow net.Error
	switch {
	case errors.As(d.error, &slow) && slow.Timeout():
		return "timeout"
	case errors.As(d.error, &network):
		return network.Err.Error()
	}
	return "the connection ended early"
}

func (d detail) Unwrap() error { return d.error }

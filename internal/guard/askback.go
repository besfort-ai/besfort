// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package guard

import (
	"bytes"
	"context"
	"regexp"
	"strings"

	"github.com/besfort-ai/besfort/pkg/sdk"
)

type standInsKey struct{}

// In reports whether a text holds a stand-in.
func (s *StandIns) In(text []byte) bool { return bytes.Contains(text, []byte("-"+s.run+"-")) }

// WithStandIns gives a call the stand-ins of its answers, so that a question can name one.
func WithStandIns(ctx context.Context, s *StandIns) context.Context {
	return context.WithValue(ctx, standInsKey{}, s)
}

// HideIn returns how the answer to this call shows the texts of a device with d. It is nil when they are shown as they are.
func HideIn(ctx context.Context, d *sdk.Hide) *Hide {
	s, _ := ctx.Value(standInsKey{}).(*StandIns)
	if s == nil || d == nil {
		return nil
	}
	return &Hide{StandIns: s, Users: d.Users, Comments: d.Comments}
}

// User returns what an answer shows for a user or a group of users.
func (h *Hide) User(name string) string {
	if h == nil || name == "" {
		return name
	}
	if mail.FindString(name) == name {
		return h.StandIns.get("mail", strings.ToLower(name)) // the same text as in the name of an object
	}
	return h.StandIns.get("user", name)
}

// Address returns the IP address that text stands for. Any other text comes back as it is.
func (h *Hide) Address(text string) string {
	if h == nil {
		return text
	}
	h.StandIns.mu.Lock()
	defer h.StandIns.mu.Unlock()
	if a, ok := h.StandIns.address[text]; ok {
		return a
	}
	return text
}

var standIn = regexp.MustCompile(`(?:user|mail|public|hidden)-[a-z2-7]{3}-[0-9]+`)

// Unknown reports whether text has something in the form of a stand-in that no answer of this relay gave
// since it started. A name that somebody typed can look like that too.
func (h *Hide) Unknown(text string) bool {
	if h == nil {
		return false
	}
	h.StandIns.mu.Lock()
	defer h.StandIns.mu.Unlock()
	for _, s := range standIn.FindAllString(text, -1) {
		if !h.StandIns.given[s] {
			return true
		}
	}
	return false
}

// again hides what is in a text that passed the check, and checks the result once more: a shorter
// text can look like an instruction where the longer one didn't.
func (h *Hide) again(ctx context.Context, clean string, user bool) (text, reason string) {
	shown := clean
	switch {
	case h == nil || clean == "":
	case user:
		return h.User(clean), ""
	default:
		shown = h.Text(clean)
	}
	if shown == clean {
		return clean, ""
	}
	return check(ctx, shown, shown)
}

// Error is [Error] for an error of the device.
func (h *Hide) Error(err error) (msg string, removed int) {
	return errorText(h.shorten(err.Error(), maxErrorBytes, CutSign))
}

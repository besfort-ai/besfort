// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package link

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/internal/devicetls/silent"
)

// It runs first, because of the name of this file: a connection that another test has left behind can still read the name server
// while this one replaces it.
//
// The server is not too slow when the name server says nothing. A question has the time of normal.first.
func TestSilentNameServer(t *testing.T) {
	silent.NameServer(t)
	ctx, stop := context.WithTimeout(t.Context(), normal.first)
	defer stop()
	start := time.Now()
	if _, _, err := Enroll(ctx, "https://besfort.example.lan", Network{}, "code", "office"); err == nil || !strings.Contains(err.Error(), "this computer could not look up its name (DNS)") {
		t.Errorf("after %s: %v", time.Since(start), err)
	}
}

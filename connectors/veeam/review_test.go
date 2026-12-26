// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package veeam_test

import (
	"testing"
	"time"

	"github.com/besfort-ai/relay/connectors/veeam"
)

// theirTime is the clock of the simulated server.
var theirTime = time.Date(2026, 12, 25, 7, 30, 15, 0, time.UTC)

// A review can take half an hour. A copy that Veeam makes in that time is not from the future.
func TestCopyMadeDuringTheReview(t *testing.T) {
	made := theirTime.Add(20 * time.Minute).Format(time.RFC3339)
	for ago, want := range map[time.Duration]string{0: "not known", 14 * time.Minute: "not known", 16 * time.Minute: made, 25 * time.Minute: made} {
		if got := veeam.WhenForTest(theirTime, ago, made); got != want {
			t.Errorf("%s after the relay read the clock: %q, want %q", ago, got, want)
		}
	}
}

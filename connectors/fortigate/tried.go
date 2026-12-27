// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"strings"

	"github.com/besfort-ai/relay/internal/tried"
)

// Tried is for docs/devices.md. A new test on a device belongs here.
var Tried = tried.Kind{
	Name:    "FortiGate",
	Guide:   "fortigate-setup.md",
	MadeFor: "FortiOS " + madeFor,
	Tried:   "FortiOS " + strings.Join(testedOn, ", "),
	Others:  "the relay reads it, and says with the answer that it was not tested with this version. Values can be missing or wrong. The same goes for the review of a [backup file](backup-review.md).",
}

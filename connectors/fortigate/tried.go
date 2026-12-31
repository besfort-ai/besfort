// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"strings"

	"github.com/besfort-ai/besfort/internal/tried"
)

// Tried is for docs/devices.md. A new test on a device belongs here.
var Tried = tried.Kind{
	Name:    "FortiGate",
	Guide:   "fortigate-setup.md",
	MadeFor: "FortiOS " + madeFor,
	Tried:   "FortiOS " + strings.Join(testedOn, ", "),
	Others:  "the relay reads it, and says with the answer for which version it is made. A value can be missing or wrong. The same goes for the review of a [backup file](backup-review.md).",
}

// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"strings"

	"github.com/besfort-ai/relay/internal/tried"
)

// Tried is for docs/devices.md. A new test on a real device belongs here and in
// docs/real-device-tests.md. If it was a FortiGate as a device of its own, Tried has to be written anew.
var Tried = tried.Kind{
	Name:     "FortiGate",
	Guide:    "fortigate-setup.md",
	MadeFor:  "FortiOS " + madeFor,
	Tried:    "FortiOS " + strings.Join(testedOn, ", ") + " on a virtual FortiGate with a trial license, so with at most three policies: [all runs](real-device-tests.md). Large rule sets only simulated",
	NotTried: "a FortiGate as a device of its own, more than one VDOM, a VPN tunnel that is up, why one is down (only simulated), address translation (the tried one had no such rules), names from its DHCP server (only simulated)",
	Others:   "the relay reads it, and says with the answer that it was not tested with this version. Values can be missing or wrong. The same goes for the review of a [backup file](backup-review.md).",
}

// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package switches

import "github.com/besfort-ai/besfort/internal/tried"

// Tried is for docs/devices.md.
var Tried = tried.Kind{
	Name:    "Network switch",
	Guide:   "switch-setup.md",
	MadeFor: "any brand, with SNMPv3 or with SNMPv2c and the standard tables",
	Tried:   "MikroTik RouterOS 7.25.3",
	Others:  "the relay doesn't look at brand or version. The answer names what a switch gives no data for.",
}

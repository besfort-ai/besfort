// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package switches

import "github.com/besfort-ai/relay/internal/tried"

// Tried is for docs/devices.md.
var Tried = tried.Kind{
	Name:     "Network switch",
	Guide:    "switch-setup.md",
	MadeFor:  "any brand, with SNMPv3 or with SNMPv2c and the standard tables",
	Tried:    "a virtual MikroTik with RouterOS 7.25.3: status, interfaces, hardware addresses and the review. Status, interfaces and neighbors also with the SNMP and LLDP services of a Linux computer. All else only simulated",
	NotTried: "a switch as a device of its own, any other brand",
	Others:   "the relay doesn't look at brand or version. The answer names what a switch gives no data for.",
}

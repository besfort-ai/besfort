// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense

import "github.com/besfort-ai/besfort/internal/tried"

// Tried is for docs/devices.md.
var Tried = tried.Kind{
	Name:    "OPNsense",
	Guide:   "opnsense-setup.md",
	MadeFor: "OPNsense 26.7",
	Tried:   "OPNsense 26.7.11",
	Others:  "the relay refuses a version before 26.7. From the next line on, such as 27.1, it says with the answer for which version it is made. When it doesn't know a version at all, it reads on, and the answer says that. For every 26.7 it gives no note, so compare important answers there, too.",
}

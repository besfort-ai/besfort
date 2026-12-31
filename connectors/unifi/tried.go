// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package unifi

import "github.com/besfort-ai/besfort/internal/tried"

// Tried is for docs/devices.md.
var Tried = tried.Kind{
	Name:    "UniFi console",
	Guide:   "unifi-setup.md",
	MadeFor: "UniFi Network 10.1, in your own network",
	Tried:   "UniFi Network 11.1.65",
	Others:  "the relay refuses a version before 10.1. With a newer one it says nothing. When it doesn't know a version at all, it reads on, and the answer says that. A kind of device or of protection that it doesn't know is `not known`. Other new words go out as UniFi sends them.",
}

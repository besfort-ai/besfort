// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package unifi

import "github.com/besfort-ai/relay/internal/tried"

// Tried says on which UniFi consoles the relay was tried. It is a line of docs/devices.md.
var Tried = tried.Kind{
	Name:     "UniFi console",
	Guide:    "unifi-setup.md",
	MadeFor:  "UniFi Network 10.1, in your own network",
	Tried:    "UniFi Network 11.1.65 on a Cloud Key Gen2 Plus with two access points: the lists, and the review, which had nothing to find there. Its findings only on a simulated console, made from Ubiquiti's description of 10.1.84",
	NotTried: "switches, gateways, clients on a cable and guests, open WiFis, WiFis with an account for each person, devices that are off, several sites",
	Others:   "the relay refuses a version before 10.1. With a newer one it says nothing, and a kind of device or of protection that it doesn't know is `not known`. Other new words go out as UniFi sends them.",
}

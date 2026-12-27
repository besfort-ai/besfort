// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package unifi

import "github.com/besfort-ai/relay/internal/checks"

// The checks of the UniFi review. An ID never gets another meaning.
var (
	checkOpen = &checks.Check{ID: "UNI-001", Title: "A WiFi without a password", Severity: checks.Medium, Unless: "low when a page comes first where a guest signs in",
		Reason:  "Everybody near enough can join, also from the street. And what goes through the air isn't encrypted, so others can read along whatever a website or program doesn't encrypt itself.",
		Fix:     "Give the WiFi a password with WPA2 or WPA3, also the one for guests. A poster on the wall can show it.",
		Example: "The WiFi \"Shop\" has the protection Open, and no page comes first.",
		Repair:  "In UniFi Network, in the settings of the WiFi, at its security.",
		Leave:   "For a WiFi for guests that should be without a password, when it leads into a network of its own from which nobody gets to the others."}
	checkGuests = &checks.Check{ID: "UNI-002", Title: "Guests get into a network that others use too", Severity: checks.Medium, Unless: "high when the WiFi has no password and no page comes first",
		Reason:  "Somebody in the same network can talk to the computers, printers and cameras there, and no firewall rule stands between them.",
		Fix:     "Make a network of its own for guests, with its own VLAN, and choose it in the settings of the WiFi. Then look whether the rules of the gateway keep it away from the other networks.",
		Example: "The WiFi \"Guests\" leads into the network \"Default\", where the computers of the office are.",
		Repair:  "In UniFi Network, first in the settings of the networks, then in those of the WiFi.",
		Leave:   "When UniFi keeps the guests apart in another way. The relay doesn't see such settings."}
	checkAway = &checks.Check{ID: "UNI-003", Title: "A device is not online", Severity: checks.Medium,
		Reason:  "UniFi has no connection to it. An access point or a switch can be broken or without power, and whatever hangs on it can be cut off. If it still works, nobody can change its settings, and it gets no updates.",
		Fix:     "Look whether the device has power and its cable is in. If it does, look at the port of the switch it hangs on, and then start the device again.",
		Example: "The access point \"AP meeting room\" has the state \"connection interrupted\".",
		Repair:  "At the device itself. UniFi Network shows in its list of devices when it was last there.",
		Leave:   "For a device that is switched off on purpose. One that is gone for good is better removed from UniFi."}
	checkFirmware = &checks.Check{ID: "UNI-004", Title: "Devices without the newest firmware", Severity: checks.Low,
		Reason:  "A newer firmware often closes security holes. The relay doesn't know what is in this one.",
		Fix:     "Read what Ubiquiti writes about the new firmware, and update at a quiet time: the device starts again and is away for some minutes. Begin with one device of each model.",
		Example: "For the switch \"Switch cellar\" with 7.2.120, UniFi offers a newer firmware.",
		Repair:  "In UniFi Network, in the list of devices. Its settings can also have a time for updates by themselves.",
		Leave:   "For some days, when you wait to hear whether others have trouble with the new one."}
	checkUnsupported = &checks.Check{ID: "UNI-005", Title: "A device that UniFi doesn't support", Severity: checks.Medium,
		Reason:  "UniFi says so itself. Mostly the device is too old. Then it gets no updates any more, and a hole that somebody finds stays open.",
		Fix:     "Look on Ubiquiti's pages what this model still gets, and plan a new device.",
		Example: "An old access point is still in the list, and UniFi marks it as not supported.",
		Repair:  "UniFi Network marks it in the list of devices.",
		Leave:   "For a short time, until the new device is there."}
)

// Checks are all checks of the UniFi review.
var Checks = checks.System{Name: "UniFi", Note: "The review ran on one real console that had nothing to find. Its findings were only tried with a simulated one so far.", Checks: []*checks.Check{checkOpen, checkGuests, checkAway, checkFirmware, checkUnsupported}, NotLookedAt: []string{
	"The rules of the gateway, port forwards and VPNs. So the review doesn't know whether a network for guests is really kept apart.",
	"How long or how good the password of a WiFi is. The relay never asks for it.",
	"What hangs on a cable in a network for guests. The review only sees where the WiFis lead, and which network is the default one.",
	"A WiFi that is switched off. For a network that is switched off, the review doesn't say so.",
	"Which network the access points are in. UniFi only says that a WiFi leads into the same one.",
	"Whether the UniFi Network application and the system of the console are current.",
	"Who may sign in to the console.",
	"Which firmware is the newest one, and what it repairs. UniFi only says that there is one.",
	"Since when a device is away.",
}}

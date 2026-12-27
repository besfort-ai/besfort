// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package switches

import "github.com/besfort-ai/relay/internal/checks"

// The checks of the switch review. An ID never gets another meaning.
var (
	checkErrors = &checks.Check{ID: "SW-001", Title: "Many broken packets on a port", Severity: checks.Medium, Unless: "low below 1 in 100",
		Reason:  "What is broken is thrown away and has to be sent again. The device behind the port is slow, or its connection stops now and then. Often it is a bad cable, a dirty fiber, a failing port or something that disturbs the cable.",
		Fix:     "Look whether the counter still grows. In an AI client, list_ports_with_errors does that (not in v0.4.0). Or look at the port on the switch twice, with some minutes in between. If it grows, look whether both ends have the same speed and duplex. Then change the cable, then try another port of the switch, then the network card of the device.",
		Example: "Of 200,000 packets that arrived on port 1/1/12 since the switch started, 5,000 were broken. A cable was crushed by a desk.",
		Repair:  "At the cable and the two ports. After the repair, reset the counters of the port on the switch, so that new errors can be seen.",
		Leave:   "When the counter no longer grows: it counts since the switch started or somebody reset it, so an old fault that is repaired still stands there."}
	checkHalf = &checks.Check{ID: "SW-002", Title: "A port runs with half duplex", Severity: checks.Medium,
		Reason:  "Then only one side can send at a time. With today's devices this mostly means that the two ends don't agree: one has a fixed speed, and the other looks for the best one. The connection works, but it is slow and loses packets under load.",
		Fix:     "Set both ends to find speed and duplex by themselves. If one end can't do that, set the same speed and full duplex on both.",
		Example: "A printer is set to 100 Mbit/s and full duplex, and its port on the switch is set to automatic. The port finds out the speed but not the duplex, and takes half.",
		Repair:  "The settings of the port on the switch, and those of the network card of the device.",
		Leave:   "For an old device that can only do half duplex, such as an old machine control or door system."}
	checkReadable = &checks.Check{ID: "SW-003", Title: "The relay reads this switch without encryption", Severity: checks.Medium,
		Reason:  "SNMPv2c sends the community, which works like a password, and every answer readable over the network. Whoever reads along can ask the switch the same questions, and change its settings if this community may write.",
		Fix:     "Make an SNMPv3 user with sign-in and encryption for the relay, change the config of the relay, and remove the community from the switch if no other program needs it.",
		Example: "The entry of the switch in the config of the relay has `allow_unencrypted_snmp_v2c`.",
		Repair:  "The [switch guide](switch-setup.md) shows the user and the entry in the config.",
		Leave:   "When the switch can't do SNMPv3. Then let the community only read, and only from the address of the relay, over a network for management."}
	checkOldSignIn = &checks.Check{ID: "SW-004", Title: "The relay signs in to this switch with SHA-1", Severity: checks.Low,
		Reason:  "SHA-1 is an old method. We know of no attack on the way SNMPv3 uses it, but NIST, the office for standards of the USA, wants it gone by the end of 2030.",
		Fix:     "Look whether a newer software of the switch has SHA-256 for SNMPv3. Then make the user again with it, and take `auth` out of the entry in the config of the relay.",
		Example: "The entry of the switch in the config of the relay has `\"auth\": \"sha1\"`.",
		Repair:  "The [switch guide](switch-setup.md#a-switch-that-has-only-sha-1) shows the entry in the config.",
		Leave:   "When the switch has nothing better. It is still much safer than SNMPv2c, which protects nothing."}
	checkSlow = &checks.Check{ID: "SW-005", Title: "A port runs slower than both ends can", Severity: checks.Low,
		Reason:  "The two ends find the best speed that both can do. When they end up with less, it is often a cable with a broken or a missing pair of wires: 100 Mbit/s needs two pairs, 1000 needs all four. The connection works, only slowly, so nobody looks.",
		Fix:     "Unplug the cable, plug it in again and look at the speed. If it stays, change the cable, then try another port of the switch. Look also whether somebody limited the speed at one of the ends.",
		Example: "A PC and port 1/1/12 can both do 1000 Mbit/s and run with 100. One wire in the plug was loose.",
		Repair:  "At the cable, the socket in the wall and the two ports.",
		Leave:   "When somebody limited the speed on purpose, or the cable in the wall has only two pairs and 100 Mbit/s is enough there."}
)

// Checks are all checks of the switch review.
var Checks = checks.System{Name: "Network switch", Checks: []*checks.Check{checkErrors, checkHalf, checkReadable, checkOldSignIn, checkSlow}, NotLookedAt: []string{
	"Ports with fewer than 100 broken packets, or fewer than 1 in 1,000.",
	"Whether a port could be faster when somebody set its speed, when the other end doesn't say what it can do, or when the switch doesn't tell it. The report names only ports of the last kind that run with less than 1000 Mbit/s, and ports whose speed the switch doesn't tell. When it tells nothing at all about the ends of its cables, one note says so.",
	"Counters that are missing on a port that is down. The report names only those of the other ports.",
	"Whether a counter still grows. The review reads each one once.",
	"The settings of the switch: users, passwords, communities, time server, and what is protected against loops or strange devices. The standard tables don't have them.",
	"Whether the software of the switch is current.",
	"VLANs that are missing or too many on a port. `list_vlans` and `list_interfaces` show them.",
	"Packets that were thrown away because a port was too busy. `list_interfaces` shows their number.",
	"Error counters that started again at 0. They do that after about 4 billion errors, and the share is too low then.",
	"Many devices behind a group of ports.",
}}

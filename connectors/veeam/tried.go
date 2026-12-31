// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package veeam

import "github.com/besfort-ai/besfort/internal/tried"

// Tried is for docs/devices.md.
var Tried = tried.Kind{
	Name:    "Veeam",
	Guide:   "veeam-setup.md",
	MadeFor: "Veeam Backup & Replication 13.2",
	Tried:   "Veeam Backup & Replication 13.2.0.193",
	Others:  "the relay signs in with an application that you create in Veeam. If your Veeam doesn't offer that, the relay can't connect. Every request names the edition of the API that came with 13.2. The relay can't see the version, because Veeam tells it only to its administrators.",
}

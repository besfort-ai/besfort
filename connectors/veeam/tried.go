// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package veeam

import "github.com/besfort-ai/relay/internal/tried"

// Tried is for docs/devices.md.
var Tried = tried.Kind{
	Name:     "Veeam",
	Guide:    "veeam-setup.md",
	MadeFor:  "Veeam Backup & Replication 13.2",
	Tried:    "a test server of our own with Veeam Backup & Replication 13.2.0.193, only reading",
	NotTried: "a server in real use, virtual machines on VMware or Hyper-V, a malware mark, an old copy, a backup that fails again and again, and Veeam Essentials",
	Others:   "it needs a paid license of Veeam, because the free Community Edition doesn't let you make the application that the relay signs in with. Every request names the edition of the API that came with 13.2. What an older server answers to it, nobody has tried. The relay can't see the version, because Veeam tells it only to its administrators.",
}

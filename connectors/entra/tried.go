// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package entra

import "github.com/besfort-ai/besfort/internal/tried"

// Tried is for docs/devices.md.
var Tried = tried.Kind{
	Name:    "Microsoft Entra ID",
	Guide:   "entra-setup.md",
	MadeFor: "Microsoft's global cloud, version 1.0 of Microsoft Graph",
	Others:  "when the relay can't read what its app may do, it goes on, and every answer says so.",
}

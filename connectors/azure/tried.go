// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package azure

import "github.com/besfort-ai/besfort/internal/tried"

// Tried is for docs/devices.md.
var Tried = tried.Kind{
	Name:    "Microsoft Azure",
	Guide:   "azure-setup.md",
	MadeFor: "Microsoft's global cloud, Azure Resource Manager",
	Others:  "an answer that the relay can't read is an error, or the part that it can't read is named.",
}

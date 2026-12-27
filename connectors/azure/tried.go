// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package azure

import "github.com/besfort-ai/relay/internal/tried"

// Tried says on which subscriptions the relay was tried. It is a line of docs/devices.md.
var Tried = tried.Kind{
	Name:     "Microsoft Azure",
	Guide:    "azure-setup.md",
	MadeFor:  "Microsoft's global cloud, Azure Resource Manager",
	Tried:    "one small real subscription, only reading",
	NotTried: "a subscription in real use, and more than one at a time",
	Others:   "there is only one version, and the relay asks for the form of the answers that it was made for. An answer in another form is an error, or the part that the relay can't read is named.",
}

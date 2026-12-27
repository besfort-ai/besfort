// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package entra

import "github.com/besfort-ai/relay/internal/tried"

// Tried says on which directories the relay was tried. It is a line of docs/devices.md.
var Tried = tried.Kind{
	Name:     "Microsoft Entra ID",
	Guide:    "entra-setup.md",
	MadeFor:  "Microsoft's global cloud, version 1.0 of Microsoft Graph",
	Tried:    "a simulated directory only, made from Microsoft's public guide",
	NotTried: "any real directory",
	Others:   "there is only one version, and Microsoft can change it on any day. When the relay can no longer read what its app may do, it goes on, and every answer says so.",
}

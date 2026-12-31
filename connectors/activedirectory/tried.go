// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package activedirectory

import "github.com/besfort-ai/besfort/internal/tried"

// Tried is for docs/devices.md.
var Tried = tried.Kind{
	Name:    "Active Directory",
	Guide:   "active-directory-setup.md",
	MadeFor: "a domain controller with LDAPS",
	Tried:   "Windows Server 2025",
	Others:  "the relay reads each version in the same way, so compare important answers with the domain controller.",
}

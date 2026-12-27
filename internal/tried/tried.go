// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package tried has the page about which kinds of devices and versions the relay reads. Each
// connector says it for its own kind, next to the code that looks at the version.
package tried

import (
	"fmt"
	"slices"
	"strings"

	"github.com/besfort-ai/relay/pkg/sdk"
)

// Kind is one kind of device. The texts are Markdown for docs/devices.md.
type Kind struct {
	Name     string // for example "FortiGate"
	MadeFor  string
	Tried    string // on what, and with which version
	NotTried string
	Others   string // what the relay does with a version that wasn't tried
	Guide    string // the file in docs that sets it up
	Tools    []*sdk.Tool
}

// Page writes docs/devices.md.
func Page(kinds []Kind) string {
	var b strings.Builder
	b.WriteString("# Devices and versions\n\nWhat the relay reads, and on what it was really tried. \"Simulated\" means a program of ours that answers\n" +
		"like the device. It can have the same mistake as the relay, so it proves less than a real device.\n\n" +
		"**Not in v0.4.0:** the hardware address of one computer from a FortiGate, why one of its VPN tunnels is down, Microsoft Entra ID, why an IPsec connection of an OPNsense is down, which rule of an OPNsense decides, where one of its aliases is used, the ports of a switch without a link, those with errors now, those slower than both ends can, a switch that has only SHA-1, the review of a UniFi console, and the review of a Veeam backup server.\n\n" +
		"<!-- Made from the code by: make docs -->\n\n| Device | Made for | Tried on | Not tried |\n|---|---|---|---|\n")
	for _, k := range kinds {
		fmt.Fprintf(&b, "| [%s](%s) | %s | %s | %s |\n", k.Name, k.Guide, k.MadeFor, k.Tried, k.NotTried)
	}
	b.WriteString("\n## Another version than the tried ones\n\n")
	for _, k := range kinds {
		fmt.Fprintf(&b, "- **%s:** %s\n", k.Name, k.Others)
	}
	b.WriteString("\n## Which question goes to which device\n\nThe names of the tools, with what they read, are on the page of [all tools](tools.md).\n\n| Question |")
	for _, k := range kinds {
		b.WriteString(" " + k.Name + " |")
	}
	b.WriteString("\n|---|" + strings.Repeat("---|", len(kinds)) + "\n")
	var seen []string
	for _, k := range kinds {
		for _, tool := range k.Tools {
			if slices.Contains(seen, tool.Name) {
				continue
			}
			seen = append(seen, tool.Name)
			b.WriteString("| " + tool.Title + " |")
			for _, other := range kinds {
				if slices.ContainsFunc(other.Tools, func(o *sdk.Tool) bool { return o.Name == tool.Name }) {
					b.WriteString(" yes |")
				} else {
					b.WriteString(" |")
				}
			}
			b.WriteString("\n")
		}
	}
	return b.String()
}

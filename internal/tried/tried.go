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
	Name    string // for example "FortiGate"
	MadeFor string
	Tried   string // the system and the version that the relay was tested with. Without it, the kind is not in the first table
	Others  string // what the relay does with another version
	Guide   string // the file in docs that sets it up
	Tools   []*sdk.Tool
}

// Page writes docs/devices.md.
func Page(kinds []Kind) string {
	var b strings.Builder
	b.WriteString("# Devices and versions\n\nWhat the relay reads, and for which versions it is made. Compare important answers with what the device itself shows.\n\n" +
		"<!-- Made from the code by: make docs -->\n\n| Device | Made for | Tested with |\n|---|---|---|\n")
	also := ""
	for _, k := range kinds {
		if k.Tried == "" {
			also += fmt.Sprintf("- [%s](%s): %s\n", k.Name, k.Guide, k.MadeFor)
			continue
		}
		fmt.Fprintf(&b, "| [%s](%s) | %s | %s |\n", k.Name, k.Guide, k.MadeFor, k.Tried)
	}
	if also != "" {
		b.WriteString("\nThe relay also reads:\n\n" + also)
	}
	b.WriteString("\n## Another version\n\n")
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

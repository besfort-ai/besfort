// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/connectors/activedirectory"
	"github.com/besfort-ai/besfort/connectors/azure"
	"github.com/besfort-ai/besfort/connectors/entra"
	"github.com/besfort-ai/besfort/connectors/fortigate"
	"github.com/besfort-ai/besfort/connectors/opnsense"
	"github.com/besfort-ai/besfort/connectors/switches"
	"github.com/besfort-ai/besfort/connectors/unifi"
	"github.com/besfort-ai/besfort/connectors/veeam"
	"github.com/besfort-ai/besfort/internal/checks"
)

// docs/checks.md is made from the checks in the code. "make docs" writes it. testdata/released-checks.txt has the newest
// release and its checks, so a new check says on the page that it isn't in there. When the README names another release,
// "make docs" writes that list, too.
func TestChecksPage(t *testing.T) {
	const path, list = "../../docs/checks.md", "testdata/released-checks.txt"
	write := os.Getenv("BESFORT_WRITE_DOCS") == "1"
	systems := []checks.System{fortigate.Checks, opnsense.Checks, azure.Checks, switches.Checks, activedirectory.Checks, unifi.Checks, veeam.Checks, entra.Checks}
	newest := newestRelease(t)
	b, err := os.ReadFile(list)
	released := strings.Fields(string(b))
	if err != nil || len(released) < 2 || released[0] != newest {
		if released = []string{newest}; !write {
			t.Fatalf("%s is not about %s. Run: make docs, and take out every check that %s doesn't have (%v)", list, newest, newest, err)
		}
		for _, system := range systems {
			for _, c := range system.Checks {
				released = append(released, c.ID)
			}
		}
		if err := os.WriteFile(list, []byte(strings.Join(released, "\n")+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want := checks.Page(systems, newest, func(id string) bool { return slices.Contains(released[1:], id) })
	if write {
		if err := os.WriteFile(path, []byte(want), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != want {
		t.Errorf("docs/checks.md is out of date, run: make docs (%v)", err)
	}
	for _, system := range systems {
		for _, c := range system.Checks {
			if c.Example == "" || c.Repair == "" || c.Leave == "" {
				t.Errorf("%s has no example, no place to change it, or doesn't say when it is fine to leave it", c.ID)
			}
		}
	}
}

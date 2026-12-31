// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"encoding/json"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/connectors/activedirectory"
	"github.com/besfort-ai/besfort/connectors/apidevices"
	"github.com/besfort-ai/besfort/connectors/azure"
	"github.com/besfort-ai/besfort/connectors/entra"
	"github.com/besfort-ai/besfort/connectors/fortigate"
	"github.com/besfort-ai/besfort/connectors/opnsense"
	"github.com/besfort-ai/besfort/connectors/snmpdevices"
	"github.com/besfort-ai/besfort/connectors/switches"
	"github.com/besfort-ai/besfort/connectors/unifi"
	"github.com/besfort-ai/besfort/connectors/veeam"
	"github.com/besfort-ai/besfort/internal/tried"
)

var toolRE = regexp.MustCompile(`\b(list|get|find|review|test|trace|explain|check|search|compare|show)_[a-z_]+\b`)

// An AI client goes by the texts of the tools. So each tool that one of them names must be there.
func TestTextsNameToolsThatExist(t *testing.T) {
	d := devices{fortigate: new(fortigate.Connector), switches: new(switches.Connector), snmp: new(snmpdevices.Connector), directory: new(activedirectory.Connector), opnsense: new(opnsense.Connector), veeam: new(veeam.Connector), unifi: new(unifi.Connector), api: new(apidevices.Connector), entra: new(entra.Connector), azure: new(azure.Connector)}
	names, texts := map[string]bool{"list_devices": true, "list_end_dates": true}, map[string]string{} // these are made by the server
	for _, c := range d.all() {
		for _, tool := range c.Tools() {
			schema, err := json.Marshal(tool.InputSchema)
			if err != nil {
				t.Fatal(err)
			}
			names[tool.Name], texts[tool.Name] = true, texts[tool.Name]+tool.Description+string(schema)
		}
	}
	found := 0
	for tool, text := range texts {
		for _, name := range toolRE.FindAllString(text, -1) {
			if found++; !names[name] {
				t.Errorf("the text of %s names %s, and there is no such tool", tool, name)
			}
		}
	}
	if found < 10 {
		t.Errorf("only %d names found", found)
	}
}

// The page about devices and versions is made from the connectors that the relay really has.
func TestDevicesPage(t *testing.T) {
	const path = "../../docs/devices.md"
	d := devices{fortigate: new(fortigate.Connector), switches: new(switches.Connector), snmp: new(snmpdevices.Connector), directory: new(activedirectory.Connector), opnsense: new(opnsense.Connector), veeam: new(veeam.Connector), unifi: new(unifi.Connector), api: new(apidevices.Connector), entra: new(entra.Connector), azure: new(azure.Connector)}
	about := map[string]tried.Kind{"fortigate": fortigate.Tried, "switches": switches.Tried, "snmpdevices": snmpdevices.Tried, "activedirectory": activedirectory.Tried, "opnsense": opnsense.Tried, "veeam": veeam.Tried, "unifi": unifi.Tried, "apidevices": apidevices.Tried, "entra": entra.Tried, "azure": azure.Tried}
	var kinds []tried.Kind
	for _, c := range d.all() {
		k, ok := about[c.Name()]
		if !ok {
			t.Fatalf("%s says nothing about its versions", c.Name())
		}
		k.Tools = c.Tools()
		for _, text := range []string{k.Name, k.MadeFor, k.Tried, k.Others} {
			if strings.ContainsAny(text, "|\n") {
				t.Errorf("%s: %q doesn't fit into the table", c.Name(), text)
			}
		}
		if k.Name == "" || k.MadeFor == "" || k.Others == "" {
			t.Errorf("%s: a text is missing", c.Name())
		}
		if below := []string{"snmpdevices", "apidevices", "entra", "azure"}; (k.Tried == "") != slices.Contains(below, c.Name()) {
			t.Errorf("%s: Tried is %q. Only %v stand below the table", c.Name(), k.Tried, below)
		}
		kinds = append(kinds, k)
	}
	want := tried.Page(kinds)
	if strings.Contains(want, "all but Microsoft Entra ID") {
		t.Error("the page says that Microsoft Entra ID has no review, and it has one")
	}
	if os.Getenv("BESFORT_WRITE_DOCS") == "1" {
		if err := os.WriteFile(path, []byte(want), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != want {
		t.Errorf("docs/devices.md is out of date, run: make docs. Is a tool newer than the release? Then name it in internal/tried/tried.go, too (%v)", err)
	}
}

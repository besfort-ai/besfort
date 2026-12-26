package views

import (
	"fmt"
	"testing"
)

// Of many devices, the search finds a kind by the word that people use, also when its name doesn't hold it.
func TestTheSearchKnowsTheKind(t *testing.T) {
	all := []Device{{Name: "a", Type: "FortiGate"}, {Name: "b", Type: "OPNsense"}, {Name: "c", Type: "Switch"}, {Name: "d", Type: "Active Directory"}, {Name: "main-office", Type: "Switch"}, {Name: "v", Type: "Veeam"}}
	for i := range fewDevices {
		all = append(all, Device{Name: fmt.Sprintf("x%d", i), Type: "Other"})
	}
	for search, want := range map[string]string{
		"firewall": "ab", "Firewalls": "ab", "fire": "ab", "FortiGate firewall": "a", "opnsense": "b", "backup": "v",
		"switch": "cmain-office", "switches": "cmain-office", "network switch": "cmain-office", "domain": "d", "active directory": "d", "main": "main-office", "firewalls at": "",
	} {
		var v Devices
		v.Show(all, search)
		got := ""
		for _, g := range v.Groups {
			for _, d := range g.List {
				got += d.Name
			}
		}
		if got != want {
			t.Errorf("%q finds %q, want %q", search, got, want)
		}
	}
}

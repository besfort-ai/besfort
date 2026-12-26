package views

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// Of many devices, the search finds a kind by the word that people use, also when its name doesn't hold it.
func TestTheSearchKnowsTheKind(t *testing.T) {
	all := []Device{{Name: "a", Type: "FortiGate"}, {Name: "b", Type: "OPNsense"}, {Name: "c", Type: "Switch"}, {Name: "d", Type: "Active Directory"}, {Name: "main-office", Type: "Switch"}, {Name: "v", Type: "Veeam"}, {Name: "u", Type: "UniFi"}}
	for i := range fewDevices {
		all = append(all, Device{Name: fmt.Sprintf("x%d", i), Type: "Other"})
	}
	for search, want := range map[string]string{
		"firewall": "ab", "Firewalls": "ab", "fire": "ab", "FortiGate firewall": "a", "opnsense": "b", "backup": "v", "wifi": "u", "unifi console": "u",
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

// Every page calls a kind of device the same.
func TestTheWordsForAKind(t *testing.T) {
	for typ, want := range map[string][3]string{ // in lists, on its own page, the title of many
		"FortiGate":        {"FortiGate firewall", "FortiGate firewall", "FortiGate firewalls"},
		"OPNsense":         {"OPNsense firewall", "OPNsense firewall", "OPNsense firewalls"},
		"Switch":           {"Network switch", "Network switch", "Network switches"},
		"Active Directory": {"Active Directory domain", "Active Directory domain", "Active Directory domains"},
		"Veeam":            {"Veeam backup server", "Veeam backup server", "Veeam backup servers"},
		"UniFi":            {"UniFi console", "UniFi console (WiFi and network)", "UniFi consoles"},
		"<b>Tap":           {"&lt;b&gt;Tap", "&lt;b&gt;Tap", "&lt;b&gt;Tap"}, // a newer relay knows more than this server
	} {
		d := Device{Name: "one", Type: typ, Address: "10.0.0.1", Reachable: true}
		few, many := Devices{Connected: true, Told: true}, Devices{Connected: true, Told: true}
		few.Show([]Device{d}, "")
		many.Show(slices.Repeat([]Device{d}, fewDevices+1), "")
		if page := shown(t, DevicesPage(Page{}, User{}, few)); !strings.Contains(page, ">"+want[0]+" at 10.0.0.1<") {
			t.Errorf("%s in the list: %s", typ, page)
		}
		if page := shown(t, DevicePage(Page{}, User{}, DeviceDetails{Device: d, Known: true})); !strings.Contains(page, ">"+want[1]+"<") {
			t.Errorf("%s on its own page: %s", typ, page)
		}
		if page := shown(t, DevicesPage(Page{}, User{}, many)); !strings.Contains(page, ">"+want[2]+" <span") {
			t.Errorf("many of %s: %s", typ, page)
		}
		if page := shown(t, ClientDevices(Page{}, User{}, "1", "c", DeviceChoice{List: []ChoiceDevice{{Name: "one", Type: typ}}})); !strings.Contains(page, ">"+want[0]+"<") {
			t.Errorf("%s in the choice for an AI client: %s", typ, page)
		}
	}
}

// Where others have the button, a kind without a review says so. Without a version, only a kind that has one says that.
func TestAListSaysWhatAKindLacks(t *testing.T) {
	const none, unknown = "No review for this kind", "Software version not known"
	for name, c := range map[string]struct {
		d                     Device
		none, button, unknown bool
	}{
		"UniFi":                       {Device{Type: "UniFi", Reachable: true, Version: "10.1.84"}, true, false, false},
		"UniFi without an answer":     {Device{Type: "UniFi"}, false, false, true},
		"Veeam":                       {Device{Type: "Veeam", Reachable: true}, true, false, false},
		"Veeam without an answer":     {Device{Type: "Veeam"}, false, false, false},
		"a kind that nobody knows":    {Device{Type: "Tap", Reachable: true}, true, false, true},
		"FortiGate":                   {Device{Type: "FortiGate", Reachable: true, Review: true}, false, true, true},
		"a relay without the review":  {Device{Type: "FortiGate", Reachable: true}, false, false, true},
		"FortiGate without an answer": {Device{Type: "FortiGate"}, false, false, true},
	} {
		c.d.Name = "one"
		page := shown(t, DevicesPage(Page{}, User{}, Devices{Connected: true, Told: true, Total: 1, Groups: []DeviceGroup{{List: []Device{c.d}}}}))
		if strings.Contains(page, none) != c.none || strings.Contains(page, "Review this") != c.button || strings.Contains(page, unknown) != c.unknown {
			t.Errorf("%s: %s", name, page)
		}
	}
	if page := shown(t, DevicesPage(Page{}, User{}, Devices{Connected: true, Told: true, Total: 1, Groups: []DeviceGroup{{List: []Device{{Name: "one", Type: "Veeam", Version: "13.2"}}}}})); !strings.Contains(page, "Software version 13.2") {
		t.Errorf("a Veeam whose relay says the version: %s", page)
	}
}

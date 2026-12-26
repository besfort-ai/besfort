package views

import (
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"
)

// fewDevices is how many devices the page shows as the relay lists them.
const fewDevices = 10

// Show puts the devices into v that fit search, a part of the name, note, kind, address or version. Of many
// devices those that can't be read come first, and then each kind.
func (v *Devices) Show(all []Device, search string) {
	// The search stays with the page also while there is nothing to search, such as when the relay is away.
	v.Total, v.Many, v.Search = len(all), len(all) > fewDevices, strings.TrimSpace(search)
	if !v.Many {
		v.Found, v.Groups = v.Total, []DeviceGroup{{List: all}}
		return
	}
	kinds := map[string][]Device{}
	var silent []Device
	for _, d := range all {
		if !d.has(strings.ToLower(v.Search)) {
			continue
		}
		v.Found++
		if d.Reachable {
			kinds[d.Type] = append(kinds[d.Type], d)
		} else {
			silent = append(silent, d)
		}
	}
	if v.Silent = len(silent); v.Silent > 0 {
		v.Groups = append(v.Groups, DeviceGroup{"Can't be read", silent})
	}
	for _, kind := range slices.Sorted(maps.Keys(kinds)) {
		v.Groups = append(v.Groups, DeviceGroup{kind, kinds[kind]})
	}
	for _, g := range v.Groups {
		slices.SortStableFunc(g.List, func(a, b Device) int { return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)) })
	}
}

// versionParts is what the version is called and the version for a person. A domain has a functional level instead.
func (d Device) versionParts() (what, version string) {
	what, version = "Software version", d.Version
	if d.Type == "Active Directory" {
		what, version = "Functional level", strings.TrimPrefix(version, "functional level ")
	}
	if version == "" {
		version = "not known"
	}
	return what, version
}

func (d Device) versionText() string {
	what, version := d.versionParts()
	return what + " " + version
}

// reviewLabel is on the button that reviews a device.
func (d Device) reviewLabel() string {
	switch d.Type {
	case "Active Directory":
		return "Review this domain"
	case "Switch":
		return "Review this switch"
	}
	return "Review this firewall"
}

// acceptable says whether a finding on this type of device can be accepted. The relay sends what that needs
// only for a FortiGate.
func acceptable(kind string) bool { return kind == "FortiGate" }

// kindWords are how people call a kind of device, in the words that the pages use too.
var kindWords = map[string][]string{
	"FortiGate":        {"fortigate firewalls", "firewalls"},
	"OPNsense":         {"opnsense firewalls", "firewalls"},
	"Switch":           {"network switches", "switches"},
	"Active Directory": {"active directory domains", "domains"},
}

// has says whether a device fits text, which is in small letters. A word for its kind counts from its beginning only, or
// "main" would find every domain.
func (d Device) has(text string) bool {
	return slices.ContainsFunc(kindWords[d.Type], func(w string) bool { return strings.HasPrefix(w, text) }) || slices.ContainsFunc([]string{d.Name, d.Called, d.About, d.Type, d.Address, d.Version}, func(s string) bool { return strings.Contains(strings.ToLower(s), text) })
}

func (v Devices) summary() string {
	switch {
	case v.Found == 0:
		return fmt.Sprintf("None of the %d devices has \"%s\" in its name, note, kind, address or version.", v.Total, v.Search)
	case v.Search != "" && v.Silent > 0:
		return fmt.Sprintf("%d of %d devices, %d of these can't be read", v.Found, v.Total, v.Silent)
	case v.Search != "":
		return fmt.Sprintf("%d of %d devices, all of these can be read", v.Found, v.Total)
	case v.Silent > 0:
		return fmt.Sprintf("%d devices, %d of them can't be read", v.Total, v.Silent)
	}
	return fmt.Sprintf("%d devices, all of them can be read", v.Total)
}

// again is what the open list asks for.
func (v Devices) again() string {
	q := url.Values{"state": {v.State}}
	if v.Search != "" {
		q.Set("q", v.Search)
	}
	return "/devices?" + q.Encode()
}

// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package azure_test

import (
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/connectors/azure"
	mock "github.com/besfort-ai/besfort/mock/azure"
	"github.com/besfort-ai/besfort/mock/entra"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

// objects asks as a server does that wants fingerprints, and gives them by the check and the name.
func (l *lab) objects() map[string]string {
	l.t.Helper()
	all := map[string]string{}
	for _, tool := range must(azure.New(l.cl)).Tools() {
		if tool.Name != "review_firewall" {
			continue
		}
		v, err := tool.Call(sdk.WithFingerprint(l.t.Context(), []byte("secret of the relay")), json.RawMessage(`{}`))
		if err != nil {
			l.t.Fatal(err)
		}
		if without, _ := json.Marshal(v.(sdk.Marked).WithoutObjects()); strings.Contains(string(without), `"objects"`) {
			l.t.Errorf("without objects: %s", without)
		}
		for _, f := range v.(*azure.Report).Findings {
			for name, print := range f.Objects {
				all[f.ID+" "+name] = print
			}
		}
	}
	return all
}

// An accepted finding opens again when the rule or the place of its group changes, and only then.
func TestWhatOpensAnAcceptedFindingAgain(t *testing.T) {
	type props = entra.Object
	const id = "1a2b3c4d-0000-4000-8000-000000000001"
	rule := func(name string, priority int, port string) entra.Object {
		return mock.SecurityRule(name, priority, "Inbound", "protocol", "Tcp", "destinationPortRange", port, "destinationAddressPrefix", "10.0.0.0/24")
	}
	prints := func(change func(l *lab, group props, rules []props)) map[string]string {
		t.Helper()
		l := start(t)
		all := []entra.Object{mock.SecurityRule("all", 400, "Inbound"), rule("remote", 200, "3389"), rule("Remote twice", 300, "3389")}
		group := mock.SecurityGroup(1, "web", entra.List{all[0], all[1], all[2]}, "resourceGuid", id)
		l.Networks[mock.ID(1)] = []entra.Object{group}
		change(l, group["properties"].(props), []props{all[0]["properties"].(props), all[1]["properties"].(props), all[2]["properties"].(props)})
		return l.objects()
	}
	before := prints(func(*lab, props, []props) {})
	want := []string{"AZU-001 inbound rule (all) of group (web) 1a2b3c4d", "AZU-002 inbound rule (Remote twice) of group (web) 1a2b3c4d", "AZU-002 inbound rule (all) of group (web) 1a2b3c4d", "AZU-002 inbound rule (remote) of group (web) 1a2b3c4d", "AZU-003 inbound rule (Remote twice) of group (web) 1a2b3c4d"}
	if got := slices.Sorted(maps.Keys(before)); !slices.Equal(got, want) {
		t.Fatalf("%q", got)
	}
	everything, twice, whole, opens, hidden := want[0], want[1], want[2], want[3], want[4]
	none := []string{"no " + everything, "no " + twice, "no " + whole, "no " + opens, "no " + hidden}
	subnet := func(name string) entra.Object {
		return entra.Object{"id": mock.NetworkID(1, "virtualNetworks/office/subnets/"+name)}
	}
	for what, c := range map[string]struct {
		change func(l *lab, group props, rules []props)
		opens  []string
	}{
		"nothing":             {func(*lab, props, []props) {}, nil},
		"other priorities":    {func(_ *lab, _ props, r []props) { r[0]["priority"], r[1]["priority"], r[2]["priority"] = 900, 210, 310 }, nil},
		"another description": {func(_ *lab, _ props, r []props) { r[1]["description"] = "another" }, nil},
		"a change that is not done": {func(_ *lab, g props, r []props) {
			g["provisioningState"], r[1]["provisioningState"] = "Updating", "Updating"
		}, nil},
		"the ID in capitals": {func(_ *lab, g props, _ []props) { g["resourceGuid"] = strings.ToUpper(id) }, nil},
		"the same subnet in capitals, twice": {func(_ *lab, g props, _ []props) {
			g["subnets"] = entra.List{subnet("web"), subnet("WEB")}
		}, nil},
		"the same network in a list": {func(_ *lab, _ props, r []props) {
			delete(r[1], "destinationAddressPrefix")
			r[1]["destinationAddressPrefixes"] = entra.List{"10.0.0.0/24", "10.0.0.0/24"}
		}, nil},
		"one subnet more": {func(_ *lab, g props, _ []props) { g["subnets"] = entra.List{subnet("web"), subnet("production")} }, []string{everything, twice, whole, opens, hidden}},
		"one network card": {func(_ *lab, g props, _ []props) {
			g["networkInterfaces"] = entra.List{entra.Object{"id": mock.NetworkID(1, "networkInterfaces/card")}}
		}, []string{everything, twice, whole, opens, hidden}},
		"a subnet without its ID": {func(_ *lab, g props, _ []props) { g["subnets"] = entra.List{subnet("web"), entra.Object{}} }, none},
		"a card without its ID": {func(_ *lab, g props, _ []props) {
			g["networkInterfaces"] = entra.List{entra.Object{"id": " "}}
		}, none},
		"a place in a form of its own": {func(_ *lab, g props, _ []props) { g["subnets"] = entra.List{subnet("web"), entra.Object{"id": "new"}} }, []string{everything, twice, whole, opens, hidden}},
		"a destination without its ID": {func(_ *lab, _ props, r []props) {
			delete(r[1], "destinationAddressPrefix")
			r[1]["destinationApplicationSecurityGroups"] = entra.List{entra.Object{"id": " "}}
		}, []string{"no " + opens, "no " + hidden}},
		"a source without its ID": {func(_ *lab, _ props, r []props) {
			delete(r[2], "sourceAddressPrefix")
			r[2]["sourceAddressPrefixes"], r[2]["sourceApplicationSecurityGroups"] = entra.List{"*"}, entra.List{entra.Object{"id": " "}}
		}, []string{"no " + twice, "no " + hidden}},
		"more networks": {func(_ *lab, _ props, r []props) {
			r[2]["destinationAddressPrefix"], r[1]["destinationAddressPrefix"] = "10.0.0.0/25", "10.0.0.0/16"
		}, []string{twice, opens, hidden}},
		"more ports for the first": {func(_ *lab, _ props, r []props) { r[1]["destinationPortRange"] = "3380-3390" }, []string{opens, hidden}},
		"another access":           {func(_ *lab, _ props, r []props) { r[1]["access"] = "Deny" }, []string{hidden, "no " + opens, "no " + twice}},
		"another protocol":         {func(_ *lab, _ props, r []props) { r[1]["protocol"] = "*" }, []string{opens, hidden}},
		"source ports":             {func(_ *lab, _ props, r []props) { r[1]["sourcePortRange"] = "0-65535" }, nil},
		"certain source ports, too": {func(_ *lab, _ props, r []props) {
			delete(r[1], "sourcePortRange")
			r[1]["sourcePortRanges"] = entra.List{"0-65535", "80"}
		}, []string{opens, hidden}},
		"one source more": {func(_ *lab, _ props, r []props) {
			delete(r[1], "sourceAddressPrefix")
			r[1]["sourceAddressPrefixes"] = entra.List{"*", "10.0.0.9"}
		}, []string{opens, hidden}},
		"a port of the first that nobody can read": {func(_ *lab, _ props, r []props) {
			delete(r[1], "destinationPortRange")
			r[1]["destinationPortRanges"] = entra.List{"3389", "new"}
		}, []string{"no " + opens, "no " + hidden}},
		"ports of the first in two ways": {func(_ *lab, _ props, r []props) { r[1]["destinationPortRanges"] = entra.List{"22"} }, []string{"no " + opens, "no " + hidden}},
	} {
		after := prints(c.change)
		var again []string
		for _, name := range want {
			if print := after[name]; print == "" {
				again = append(again, "no "+name)
			} else if print != before[name] {
				again = append(again, name)
			}
		}
		slices.Sort(again)
		if slices.Sort(c.opens); !slices.Equal(again, c.opens) {
			t.Errorf("%s: %q, want %q\n%q", what, again, c.opens, slices.Sorted(maps.Keys(after)))
		}
	}

	// Another group with the same name has another fingerprint. Without its ID, nobody knows which one it is.
	if after := prints(func(_ *lab, g props, _ []props) { g["resourceGuid"] = "1a2b3c4d-0000-4000-8000-000000000002" }); after[opens] == before[opens] || after[opens] == "" {
		t.Errorf("another group: %q", after)
	}
	for _, odd := range []any{nil, "", "1a2b3c4d", id + "0"} {
		if after := prints(func(_ *lab, g props, _ []props) { g["resourceGuid"] = odd }); len(after) != 0 {
			t.Errorf("%v: %q", odd, after)
		}
	}
	// Two that somebody could not tell apart.
	if after := prints(func(l *lab, g props, _ []props) {
		l.Networks[mock.ID(1)] = append(l.Networks[mock.ID(1)], entra.Object{"id": strings.Replace(mock.NetworkID(1, "networkSecurityGroups/web"), "made-up", "other", 1), "name": "web", "properties": g})
	}); len(after) != 0 {
		t.Errorf("two with one name: %q", after)
	}
	for _, name := range []string{"", strings.Repeat("a", 81)} {
		l := start(t)
		l.Networks[mock.ID(1)] = []entra.Object{mock.SecurityGroup(1, "web", entra.List{rule(name, 100, "3389")}, "resourceGuid", id)}
		if got, r := l.objects(), l.review(); len(got) != 0 || len(r.Findings) != 1 {
			t.Errorf("a rule without a name: %q %+v", got, r.Findings)
		}
	}
	// The longest names of Microsoft's guide still go out.
	l, long := start(t), strings.Repeat("a", 80)
	l.Networks[mock.ID(1)] = []entra.Object{mock.SecurityGroup(1, long, entra.List{rule(long, 100, "3389")}, "resourceGuid", id)}
	if got := l.objects(); len(got) != 1 {
		t.Errorf("long names: %q", got)
	}
}

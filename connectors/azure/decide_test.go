// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package azure_test

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/connectors/azure"
	"github.com/besfort-ai/besfort/internal/guard"
	mock "github.com/besfort-ai/besfort/mock/azure"
	"github.com/besfort-ai/besfort/mock/entra"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

// decides asks which rule decides, and gives what comes out behind the guard.
func (l *lab) decides(from, to string, port int, more string) (d azure.Decision, text string, err error) {
	l.t.Helper()
	i := slices.IndexFunc(must(azure.New(l.cl)).Tools(), func(t *sdk.Tool) bool { return t.Name == "find_deciding_rule" })
	v, err := must(azure.New(l.cl)).Tools()[i].Call(l.t.Context(), json.RawMessage(fmt.Sprintf(`{"source_ip":%q,"destination_ip":%q,"port":%d%s}`, from, to, port, more)))
	if err != nil {
		return d, err.Error(), err
	}
	checked := must(guard.Check(v, 0))
	if text = string(checked.JSON); checked.Truncated || strings.Contains(text, "ade up") || strings.Contains(text, "00-0D-3A") {
		l.t.Errorf("too much: %.500s", text)
	}
	return d, text, json.Unmarshal(checked.JSON, &d)
}

// office has two machines in one virtual network: web with a public address and a group on its subnet and its card, and db with a
// group on its subnet.
func (l *lab) office(web, card, db entra.List) {
	for _, list := range []*entra.List{&web, &card, &db} {
		if *list == nil {
			*list = entra.List{}
		}
	}
	one := mock.ID(1)
	address := func(ip, name, subnet string, apps ...string) []any {
		groups := entra.List{}
		for _, a := range apps {
			groups = append(groups, link(mock.NetworkID(1, "applicationSecurityGroups/"+a)))
		}
		return []any{"ipConfigurations", entra.List{entra.Object{"id": mock.CardID(1, name), "properties": entra.Object{"privateIPAddress": ip, "subnet": link(mock.NetworkID(1, "virtualNetworks/office/subnets/"+subnet)), "applicationSecurityGroups": groups}}}}
	}
	atCard := []any{"networkSecurityGroup", link(mock.NetworkID(1, "networkSecurityGroups/card"))}
	l.Cards[one] = []entra.Object{mock.Card(1, "web", "web", append(atCard, address("10.0.1.4", "web", "web", "servers")...)...), mock.Card(1, "db", "db", address("10.0.2.4", "db", "db")...)}
	l.Apps[one] = []entra.Object{mock.AppGroup(1, "servers")}
	l.Addresses[one] = []entra.Object{mock.PublicAddress(1, "web", "198.51.100.7", mock.CardID(1, "web"))}
	l.Networks[one] = []entra.Object{mock.SecurityGroup(1, "web", web), mock.SecurityGroup(1, "db", db),
		mock.SecurityGroup(1, "card", card, "subnets", entra.List{}, "networkInterfaces", entra.List{link(mock.NetworkID(1, "networkInterfaces/web"))})}
	l.Nets[one] = []entra.Object{mock.Net(1, "office", "10.0.0.0/16", []string{"web", "db"})}
}

// said is the result, and for each group its name, its result and the rule.
func said(d azure.Decision) string {
	out := []string{d.Result}
	for _, s := range d.Groups {
		name := ""
		if s.Rule != nil {
			name = s.Rule.Name
		}
		out = append(out, fmt.Sprintf("%s %s %s %s", s.Group, strings.ToLower(s.Direction[:2]), s.Result, name))
		for _, b := range s.Before {
			out = append(out, "maybe "+b.Name+": "+strings.Join(b.Unsure, " "))
		}
		for _, n := range s.Near {
			out = append(out, "nearly "+n.Name+": "+n.Why)
		}
	}
	return strings.Join(out, "; ")
}

// Where the groups alone would mislead.
func TestDecideWithoutFalseCertainty(t *testing.T) {
	const web, db, webPublic, dbPublic, outside = "10.0.1.4", "10.0.2.4", "198.51.100.7", "198.51.100.8", "203.0.113.9"
	const standard, noPublic = "of the kind Standard", "The relay sees no public address for destination_ip."
	one := mock.ID(1)
	// No group at all, and both machines have a public address of the kind Standard.
	l := start(t)
	l.office(nil, nil, nil)
	l.Networks[one] = nil
	delete(l.Cards[one][0]["properties"].(entra.Object), "networkSecurityGroup")
	l.Addresses[one] = append(l.Addresses[one], mock.PublicAddress(1, "db", dbPublic, mock.CardID(1, "db")))
	for _, x := range []struct {
		from, to, result string
		closed           bool
	}{{outside, db, "Deny", true}, {outside, dbPublic, "Deny", true}, {webPublic, db, "not known", false}, {web, dbPublic, "not known", false}} {
		d, text, err := l.decides(x.from, x.to, 443, "")
		if err != nil || d.Result != x.result || strings.Contains(d.Note, standard) != x.closed || strings.Contains(d.Note, noPublic) {
			t.Errorf("%s to %s: %v %s", x.from, x.to, err, text)
		}
	}
	// One machine and itself, also by its public address and by another one of the same card.
	config := l.Cards[one][1]["properties"].(entra.Object)
	config["ipConfigurations"] = append(config["ipConfigurations"].(entra.List), entra.Object{"id": mock.CardID(1, "db") + "2",
		"properties": entra.Object{"privateIPAddress": "10.0.2.5", "subnet": link(mock.NetworkID(1, "virtualNetworks/office/subnets/db"))}})
	for _, to := range []string{db, dbPublic, "10.0.2.5"} {
		if _, text, err := l.decides(db, to, 443, ""); err == nil || !strings.Contains(text, "one machine that connects to itself") {
			t.Errorf("itself, %s: %s", to, text)
		}
	}
	// The groups let everybody in, and nobody on the internet can name the address.
	l = start(t)
	l.office(entra.List{mock.SecurityRule("all", 100, "Inbound")}, entra.List{mock.SecurityRule("all", 100, "Inbound")}, entra.List{mock.SecurityRule("all", 100, "Inbound")})
	for _, x := range []struct {
		from, to string
		says     bool
	}{{outside, db, true}, {outside, web, false}, {outside, webPublic, false}, {web, db, false}} {
		if d, text, err := l.decides(x.from, x.to, 443, ""); err != nil || d.Result != "Allow" || strings.Contains(d.Note, noPublic) != x.says {
			t.Errorf("%s to %s: %v %s", x.from, x.to, err, text)
		}
	}
}

func TestDecide(t *testing.T) {
	const web, db, webPublic, outside = "10.0.1.4", "10.0.2.4", "198.51.100.7", "203.0.113.9"
	in := func(name string, priority int, changes ...any) entra.Object {
		return mock.SecurityRule(name, priority, "Inbound", changes...)
	}
	https := func(changes ...any) entra.Object {
		return in("https", 100, append([]any{"protocol", "Tcp", "destinationPortRange", "443"}, changes...)...)
	}
	rules := func(all ...any) entra.List { return all }
	only := func(changes ...any) func(*lab) {
		return func(l *lab) { l.office(rules(https(changes...)), rules(https()), nil) }
	}
	net := func(change func(o entra.Object)) func(*lab) {
		return func(l *lab) {
			l.office(rules(https()), rules(https()), nil)
			change(l.Nets[mock.ID(1)][0]["properties"].(entra.Object))
		}
	}
	closedOut := func(l *lab) {
		l.office(nil, nil, rules(mock.SecurityRule("noout", 100, "Outbound", "access", "Deny")))
	}
	private := func(kind string) func(*lab) {
		return func(l *lab) {
			l.office(nil, nil, rules(in("no", 100, "access", "Deny")))
			card := l.Cards[mock.ID(1)][1]["properties"].(entra.Object)
			card[kind] = link(mock.NetworkID(1, "made-up/sql"))
			delete(card, "virtualMachine")
		}
	}
	// The card of db is in a network of its own, that is not connected. Without another address, its own is there twice.
	foreign := func(address string) func(*lab) {
		return func(l *lab) {
			closed := mock.SecurityRule("noout", 100, "Outbound", "access", "Deny")
			l.office(rules(in("all", 100)), rules(in("all", 100)), rules(closed))
			config := l.Cards[mock.ID(1)][1]["properties"].(entra.Object)["ipConfigurations"].(entra.List)[0].(entra.Object)["properties"].(entra.Object)
			space := "10.0.0.0/16"
			if address != "" {
				config["privateIPAddress"], space = address, "10.7.0.0/16"
			}
			config["subnet"] = link(mock.NetworkID(1, "virtualNetworks/lab/subnets/db"))
			l.Nets[mock.ID(1)] = append(l.Nets[mock.ID(1)], mock.Net(1, "lab", space, []string{"db"}))
			l.Networks[mock.ID(1)][1]["properties"].(entra.Object)["subnets"] = entra.List{link(mock.NetworkID(1, "virtualNetworks/lab/subnets/db"))}
		}
	}
	// What the other network has now, and what is connected.
	grew := func(o entra.Object) {
		o["virtualNetworkPeerings"] = entra.List{mock.Peering("172.16.0.0/16",
			"remoteVirtualNetworkAddressSpace", entra.Object{"addressPrefixes": entra.List{"172.16.0.0/16", "172.30.0.0/16"}},
			"remoteAddressSpace", entra.Object{"addressPrefixes": entra.List{"172.20.0.0/16", "172.30.0.0/15"}})}
	}
	const open = "Allow; web in Allow https; card in Allow https"
	const inside = "Allow; web ou Allow AllowVnetOutBound; db in Allow AllowVnetInBound"
	for name, c := range map[string]struct {
		change   func(*lab)
		from, to string
		port     int
		more     string
		want     string // of said, or the beginning of an error
		note     string
	}{
		"both groups allow it":      {only(), outside, webPublic, 443, "", open, "only about the way in"},
		"the private address too":   {only(), outside, web, 443, "", open, ""},
		"another port":              {only(), outside, webPublic, 3389, "", "Deny; web in Deny DenyAllInBound; nearly https: everything fits but destination_ports; card in Deny DenyAllInBound; nearly https: everything fits but destination_ports", ""},
		"another protocol":          {only(), outside, webPublic, 443, `,"protocol":"udp"`, "Deny; web in Deny DenyAllInBound; nearly https: everything fits but protocol; card in Deny DenyAllInBound; nearly https: everything fits but protocol", ""},
		"only the card allows it":   {func(l *lab) { l.office(nil, rules(https()), nil) }, outside, webPublic, 443, "", "Deny; web in Deny DenyAllInBound; card in Allow https", ""},
		"only the subnet allows it": {func(l *lab) { l.office(rules(https()), nil, nil) }, outside, webPublic, 443, "", "Deny; web in Allow https; card in Deny DenyAllInBound", ""},
		"an earlier one denies it":  {func(l *lab) { l.office(rules(https(), in("no", 90, "access", "Deny")), rules(https()), nil) }, outside, webPublic, 443, "", "Deny; web in Deny no; nearly https: it fits, but the rule that decides comes before it; card in Allow https", ""},
		"a network":                 {only("sourceAddressPrefix", "203.0.113.0/24"), outside, webPublic, 443, "", open, ""},
		"another network":           {only("sourceAddressPrefix", "192.0.2.0/24"), outside, webPublic, 443, "", "Deny; web in Deny DenyAllInBound; nearly https: everything fits but sources; card in Allow https", ""},
		"the internet":              {only("sourceAddressPrefix", "Internet"), outside, webPublic, 443, "", open, ""},
		"not from inside":           {only("sourceAddressPrefix", "Internet", "access", "Deny"), db, web, 443, "", "Allow; db ou Allow AllowVnetOutBound; web in Allow AllowVnetInBound; nearly https: everything fits but sources; card in Allow https", ""},
		"a tag of Microsoft":        {only("sourceAddressPrefix", "AzureCloud"), outside, webPublic, 443, "", "not known; web in not known DenyAllInBound; maybe https: sources; card in Allow https", "unsure says"},
		"the health probes":         {only("sourceAddressPrefix", "AzureLoadBalancer"), outside, webPublic, 443, "", "Deny; web in Deny DenyAllInBound; nearly https: everything fits but sources; card in Allow https", ""},
		"its own group":             {only("destinationAddressPrefix", "", "destinationApplicationSecurityGroups", entra.List{link(mock.NetworkID(1, "applicationSecurityGroups/servers"))}), outside, webPublic, 443, "", open, ""},
		"the sender is in no group": {only("sourceAddressPrefix", "", "sourceApplicationSecurityGroups", entra.List{link(mock.NetworkID(1, "applicationSecurityGroups/servers"))}), outside, webPublic, 443, "", "Deny; web in Deny DenyAllInBound; nearly https: everything fits but sources; card in Allow https", ""},
		"some ports of the sender":  {only("sourcePortRange", "1024-65535"), outside, webPublic, 443, "", "not known; web in not known DenyAllInBound; maybe https: source_ports; card in Allow https", ""},
		"a word nobody knows":       {only("access", "Maybe"), outside, webPublic, 443, "", "not known; web in not known https; card in Allow https", ""},
		"a rule that changes":       {only("provisioningState", "Updating"), outside, webPublic, 443, "", "not known; web in not known DenyAllInBound; maybe https: state; card in Allow https", ""},
		"a rule before one that may": {func(l *lab) {
			l.office(rules(https("sourceAddressPrefix", "AzureCloud"), in("all", 200)), rules(https()), nil)
		}, outside, webPublic, 443, "", "Allow; web in Allow all; maybe https: sources; card in Allow https", ""},
		"inside": {func(l *lab) {
			l.office(nil, nil, nil)
			l.Networks[mock.ID(1)] = l.Networks[mock.ID(1)][:2]
			delete(l.Cards[mock.ID(1)][0]["properties"].(entra.Object), "networkSecurityGroup")
		}, web, db, 1433, "", inside, ""},
		"card first on the way out":   {only(), web, db, 1433, "", "Allow; card ou Allow AllowVnetOutBound; web ou Allow AllowVnetOutBound; db in Allow AllowVnetInBound", ""},
		"to the internet":             {only(), db, outside, 443, "", "Allow; db ou Allow AllowInternetOutBound", "outside of what the relay reads"},
		"to Azure's own DNS":          {closedOut, db, "168.63.129.16", 53, "", "not known; db ou not known noout", "Azure's own services"},
		"to Azure's own data service": {closedOut, db, "169.254.169.254", 80, "", "not known; db ou not known noout", "Azure's own services"},
		"to our own load balancer": {func(l *lab) {
			l.office(nil, nil, nil)
			l.Addresses[mock.ID(1)] = append(l.Addresses[mock.ID(1)], mock.PublicAddress(1, "lb", "198.51.100.50", mock.NetworkID(1, "loadBalancers/lb/frontendIPConfigurations/f")))
		}, db, "198.51.100.50", 443, "", "not known; db ou Allow AllowInternetOutBound", "no network card has"},
		"from its public address inside": {only(), webPublic, db, 443, "", "not known; card ou Allow AllowVnetOutBound; web ou Allow AllowVnetOutBound; db in not known DenyAllInBound", "arrives with its private address"},
		"from our own load balancer": {func(l *lab) {
			l.office(nil, nil, nil)
			l.Addresses[mock.ID(1)] = append(l.Addresses[mock.ID(1)], mock.PublicAddress(1, "lb", "198.51.100.50", mock.NetworkID(1, "loadBalancers/lb/frontendIPConfigurations/f")))
		}, "198.51.100.50", db, 443, "", "not known; db in not known DenyAllInBound", "arrives with its private address"},
		"to a private endpoint":                  {private("privateEndpoint"), web, db, 1433, "", "not known; card ou Allow AllowVnetOutBound; web ou Allow AllowVnetOutBound; db in not known no", "private endpoint"},
		"to a private link service":              {private("privateLinkService"), web, db, 1433, "", "not known; card ou Allow AllowVnetOutBound; web ou Allow AllowVnetOutBound; db in not known no", "private link service"},
		"the same address in a foreign network":  {foreign(""), db, web, 443, "", "not known; db ou not known noout; web in not known all; card in not known all", "not connected for sure"},
		"a foreign network with other addresses": {foreign("10.7.0.4"), "10.7.0.4", web, 443, "", "Deny; db ou Deny noout; web in Allow all; card in Allow all", "not connected directly"},
		"a connected network": {func(l *lab) {
			foreign("10.7.0.4")(l)
			for i, other := range []string{"lab", "office"} {
				space := []string{"10.7.0.0/16", "10.0.0.0/16"}[i]
				l.Nets[mock.ID(1)][i]["properties"].(entra.Object)["virtualNetworkPeerings"] = entra.List{mock.Peering(space, "remoteVirtualNetwork", link(strings.ToUpper(mock.NetworkID(1, "virtualNetworks/"+other))))}
			}
		}, web, "10.7.0.4", 443, "", "Allow; card ou Allow AllowVnetOutBound; web ou Allow AllowVnetOutBound; db in Allow AllowVnetInBound", ""},
		// The machine in the group servers is in another network, so nobody knows who has the address in this one.
		"a group of servers in a foreign network": {func(l *lab) {
			foreign("")(l)
			servers := entra.List{link(mock.NetworkID(1, "applicationSecurityGroups/servers"))}
			for i, groups := range []any{nil, servers} {
				l.Cards[mock.ID(1)][i]["properties"].(entra.Object)["ipConfigurations"].(entra.List)[0].(entra.Object)["properties"].(entra.Object)["applicationSecurityGroups"] = groups
			}
			l.Networks[mock.ID(1)][0]["properties"].(entra.Object)["securityRules"] = rules(https("sourceAddressPrefix", "", "sourceApplicationSecurityGroups", servers))
		}, "10.0.2.4", web, 443, "", "not known; db ou not known noout; web in not known AllowVnetInBound; maybe https: sources; card in not known all", "not connected for sure"},
		"to somebody else inside":   {only(), db, "10.0.3.3", 443, "", "not known; db ou Allow AllowVnetOutBound", "nobody knows what lets the connection in"},
		"from somebody else inside": {only(), "10.0.3.3", db, 443, "", "not known; db in Allow AllowVnetInBound", "keeps the connection from leaving"},
		"to its public address":     {only(), db, webPublic, 443, "", "not known; db ou Allow AllowInternetOutBound; web in not known https; card in not known https", "a public address of the sender"},
		// The group sees another sender than the question names, so a Deny isn't sure either.
		"to its public address, closed": {func(l *lab) {
			l.office(rules(in("no", 90, "access", "Deny", "sourceAddressPrefix", "VirtualNetwork")), rules(https()), nil)
		}, db, webPublic, 443, "", "not known; db ou Allow AllowInternetOutBound; web in not known no; card in not known https", "a public address of the sender"},
		"no group at all, Standard": {func(l *lab) {
			l.office(nil, nil, nil)
			l.Networks[mock.ID(1)] = nil
			delete(l.Cards[mock.ID(1)][0]["properties"].(entra.Object), "networkSecurityGroup")
		}, outside, webPublic, 443, "", "Deny", "of the kind Standard"},
		"no group, another kind": {func(l *lab) {
			l.office(nil, nil, nil)
			l.Networks[mock.ID(1)] = nil
			delete(l.Cards[mock.ID(1)][0]["properties"].(entra.Object), "networkSecurityGroup")
			l.Addresses[mock.ID(1)][0]["sku"] = entra.Object{"name": "Basic"}
		}, outside, webPublic, 443, "", "not known", "No security group stands in front"},
		"no group inside": {func(l *lab) {
			l.office(nil, nil, nil)
			l.Networks[mock.ID(1)] = nil
			delete(l.Cards[mock.ID(1)][0]["properties"].(entra.Object), "networkSecurityGroup")
		}, web, db, 443, "", "Allow", ""},
		"a peered network":                   {net(func(o entra.Object) { o["virtualNetworkPeerings"] = entra.List{mock.Peering("172.16.0.0/16")} }), "172.16.0.9", db, 443, "", "not known; db in Allow AllowVnetInBound", ""},
		"a network that grew":                {net(grew), "172.16.0.9", db, 443, "", "not known; db in not known DenyAllInBound; maybe AllowVnetInBound: sources", "changed"},
		"a network that shrank":              {net(grew), "172.20.0.9", db, 443, "", "not known; db in not known DenyAllInBound; maybe AllowVnetInBound: sources", "changed"},
		"the part of a network that stayed":  {net(grew), "172.30.0.9", db, 443, "", "not known; db in Allow AllowVnetInBound", "keeps the connection from leaving"},
		"the part of a network that is gone": {net(grew), "172.31.0.9", db, 443, "", "not known; db in not known DenyAllInBound; maybe AllowVnetInBound: sources", "changed"},
		"a private address behind a gateway, allowed": {net(func(o entra.Object) {
			o["virtualNetworkPeerings"] = entra.List{mock.Peering("172.16.0.0/16", "useRemoteGateways", true)}
		}), "192.168.7.7", web, 443, "", "not known; web in Allow https; card in Allow https", "can lie in a virtual network"},
		"no group, and the card changes": {func(l *lab) {
			l.office(nil, nil, nil)
			l.Networks[mock.ID(1)] = nil
			card := l.Cards[mock.ID(1)][0]["properties"].(entra.Object)
			delete(card, "networkSecurityGroup")
			card["provisioningState"] = "Updating"
		}, outside, webPublic, 443, "", "not known", "last change of a network card"},
		"a peering that is not whole": {net(func(o entra.Object) {
			o["virtualNetworkPeerings"] = entra.List{mock.Peering("172.16.0.0/16", "peeringState", "Disconnected")}
		}), "172.16.0.9", db, 443, "", "not known; db in not known DenyAllInBound; maybe AllowVnetInBound: sources", "is not complete"},
		"a peering without access": {net(func(o entra.Object) {
			o["virtualNetworkPeerings"] = entra.List{mock.Peering("172.16.0.0/16", "allowVirtualNetworkAccess", false)}
		}), "172.16.0.9", db, 443, "", "not known; db in not known DenyAllInBound; maybe AllowVnetInBound: sources", "is not complete"},
		"a gateway next door": {net(func(o entra.Object) {
			o["virtualNetworkPeerings"] = entra.List{mock.Peering("172.16.0.0/16", "useRemoteGateways", true)}
		}), "192.168.7.7", db, 443, "", "not known; db in not known DenyAllInBound; maybe AllowVnetInBound: sources", "uses a gateway"},
		"a range nobody can read": {net(func(o entra.Object) { o["addressSpace"] = entra.Object{"addressPrefixes": entra.List{"quoted"}} }), outside, db, 443, "", "not known; db in not known DenyAllInBound; maybe AllowVnetInBound: sources destinations", "no network of IP addresses"},
		"an own gateway": {func(l *lab) {
			l.office(nil, nil, nil)
			l.Nets[mock.ID(1)][0] = mock.Net(1, "office", "10.0.0.0/16", []string{"web", "db", "GatewaySubnet"})
		}, "192.168.7.7", db, 443, "", "not known; db in not known DenyAllInBound; maybe AllowVnetInBound: sources", "uses a gateway"},
		"a route for everything": {func(l *lab) {
			l.office(nil, nil, nil)
			l.Routes[mock.ID(1)] = []entra.Object{mock.RouteTable(1, "all", "0.0.0.0/0")}
			l.Nets[mock.ID(1)][0]["properties"].(entra.Object)["subnets"].(entra.List)[0].(entra.Object)["properties"].(entra.Object)["routeTable"] = link(strings.ToUpper(mock.NetworkID(1, "routeTables/all")))
		}, outside, db, 443, "", "not known; db in not known DenyAllInBound; maybe AllowVnetInBound: sources", "A route of the virtual network names the address"},
		"a route table nobody sees": {net(func(o entra.Object) {
			o["subnets"].(entra.List)[0].(entra.Object)["properties"].(entra.Object)["routeTable"] = link(mock.NetworkID(1, "routeTables/gone"))
		}), outside, db, 443, "", "not known; db in not known DenyAllInBound; maybe AllowVnetInBound: sources", "that the relay doesn't see"},
		"a network that is missing": {func(l *lab) { l.office(nil, nil, nil); l.Nets[mock.ID(1)] = nil }, outside, db, 443, "", "not known", "not in the list of its subscription"},
		"a card that changes": {func(l *lab) {
			l.office(rules(https()), rules(https()), nil)
			l.Cards[mock.ID(1)][0]["properties"].(entra.Object)["provisioningState"] = "Failed"
		}, outside, webPublic, 443, "", "not known; web in not known https; card in not known https", "last change of a network card"},
		"a group that changes": {func(l *lab) {
			l.office(rules(https()), rules(https()), nil)
			l.Networks[mock.ID(1)][0]["properties"].(entra.Object)["provisioningState"] = "Updating"
		}, outside, webPublic, 443, "", "not known; web in not known https; card in Allow https", "last change of a security group"},
		"a closed group that changes": {func(l *lab) {
			l.office(nil, rules(https()), nil)
			l.Networks[mock.ID(1)][0]["properties"].(entra.Object)["provisioningState"] = "Failed"
		}, outside, webPublic, 443, "", "not known; web in not known DenyAllInBound; card in Allow https", "last change of a security group"},
		"lists that don't fit": {func(l *lab) {
			l.office(rules(https()), rules(https()), nil)
			delete(l.Cards[mock.ID(1)][0]["properties"].(entra.Object), "networkSecurityGroup")
		}, outside, webPublic, 443, "", "not known", "different security groups"},
		"the same address twice": {func(l *lab) {
			l.office(nil, nil, nil)
			l.Cards[mock.ID(1)][1]["properties"].(entra.Object)["ipConfigurations"].(entra.List)[0].(entra.Object)["properties"].(entra.Object)["privateIPAddress"] = web
		}, outside, web, 443, "", "error: several network cards", ""},
		"nobody has it":        {only(), outside, "192.0.2.5", 443, "", "error: no network card in the subscriptions", ""},
		"not both the same":    {only(), outside, "2001:db8::1", 443, "", "error: source_ip and destination_ip must both", ""},
		"a name":               {only(), "web", web, 443, "", "error: source_ip must be one IP", ""},
		"no port":              {only(), outside, web, 0, "", "error: port must be", ""},
		"a protocol like ICMP": {only(), outside, web, 443, `,"protocol":"icmp"`, "error: protocol must be", ""},
		"routes refused":       {func(l *lab) { only()(l); l.Refused[mock.ID(1)+"/routeTables"] = 403 }, outside, webPublic, 443, "", "error: no network card in the subscriptions", ""},
		"networks refused":     {func(l *lab) { only()(l); l.Refused[mock.ID(1)+"/virtualNetworks"] = 403 }, outside, webPublic, 443, "", "error: no network card in the subscriptions", ""},
	} {
		t.Run(name, func(t *testing.T) {
			l := start(t)
			c.change(l)
			d, text, err := l.decides(c.from, c.to, c.port, c.more)
			got := said(d)
			if err != nil {
				got = "error: " + text
			}
			if want, isError := strings.CutPrefix(c.want, "error: "); isError && !strings.Contains(got, want) || isError != (err != nil) || !isError && got != c.want || !strings.Contains(d.Note, c.note) {
				t.Errorf("%s\nwant %s\nnote %s", got, c.want, d.Note)
			}
		})
	}
	// Two subscriptions have the same private address. The one in the network of the other end is meant.
	l := start(t)
	l.office(nil, nil, nil)
	l.Subscriptions = append(l.Subscriptions, mock.Subscription(2, "Test"))
	l.Assignments[mock.ID(2)] = []entra.Object{mock.Assignment(2, 2, mock.Reader)}
	l.Cards[mock.ID(2)] = []entra.Object{mock.Card(2, "db", "db", "ipConfigurations", entra.List{entra.Object{"id": mock.CardID(2, "db"), "properties": entra.Object{"privateIPAddress": db, "subnet": link(mock.NetworkID(2, "virtualNetworks/office/subnets/db"))}}})}
	l.Nets[mock.ID(2)] = []entra.Object{mock.Net(2, "office", "10.0.0.0/16", []string{"db"})}
	if d, text, err := l.decides(web, db, 1433, ""); err != nil || d.Result != "Allow" || d.Destination == nil || !strings.Contains(d.Destination.Card, mock.ID(1)) || !strings.HasSuffix(d.Source.Machine, "/web") || d.Source.Public != webPublic {
		t.Errorf("%s %v", text, err)
	}
	if _, _, err := l.decides(outside, db, 1433, ""); err == nil || !strings.Contains(err.Error(), "several network cards") {
		t.Error(err)
	}
	// A subscription that the relay can't read may have the other end.
	l.Refused[mock.ID(2)+"/networkInterfaces"] = 403
	if d, _, err := l.decides(outside, webPublic, 22, ""); err != nil || d.Result != "Deny" || !strings.Contains(d.Note, "could not read 1 subscriptions") {
		t.Errorf("%+v %v", d, err)
	}
	l.Refused[mock.ID(2)+"/networkInterfaces"] = 429
	if _, _, err := l.decides(outside, webPublic, 22, ""); err == nil {
		t.Error("an answer although the list was refused")
	}
}

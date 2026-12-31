// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package azure is a small simulation of a few lists of Azure Resource Manager for tests, behind the sign-in of mock/entra. It follows
// Microsoft's public guide. All names and answers are made up.
package azure

import (
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/besfort-ai/besfort/mock/entra"
)

const (
	// ReadHost is the name under which the lists answer.
	ReadHost = "management.azure.com"
	// ObjectID is the ID of the app's own entry in the directory, and Group the one of a group that the app is in.
	ObjectID = "0b1ec700-0000-4000-8000-00000000000a"
	Group    = "960a0000-0000-4000-8000-00000000000b"

	// The IDs of roles that Microsoft made.
	Reader      = "acdd72a7-3385-48ef-bd42-f606fba81ae7"
	Owner       = "8e3af657-a8ff-443c-a75c-2fe8c4bcb635"
	Contributor = "b24988ac-6180-42a0-ab88-20f7382dd24c"
)

// Server answers like Microsoft does for one app.
type Server struct {
	*entra.Server
	Subscriptions []entra.Object
	Assignments   map[string][]entra.Object // the roles, by the ID of a subscription. They can be from above it, too
	Networks      map[string][]entra.Object // the network security groups, by the ID of a subscription
	Apps          map[string][]entra.Object // the application security groups, by the ID of a subscription
	Addresses     map[string][]entra.Object // the public addresses, by the ID of a subscription
	Cards         map[string][]entra.Object // the network cards, by the ID of a subscription
	Nets          map[string][]entra.Object // the virtual networks, by the ID of a subscription
	Routes        map[string][]entra.Object // the route tables, by the ID of a subscription
	Refused       map[string]int            // the code of the answer to a question about the roles, by the ID of a subscription. With / and the name of another list behind it, for that one
	PageSize      int                       // the most entries in a page
	NoFilter      bool                      // leaves the filter out of the address of the next page
}

// ID is the made-up ID of a subscription.
func ID(n int) string { return fmt.Sprintf("5b000000-0000-4000-8000-%012d", n) }

// New builds one subscription in which the app with this certificate has the role Reader.
func New(certificate *x509.Certificate) *Server {
	s := &Server{Server: entra.New(certificate), PageSize: 1000, Refused: map[string]int{}}
	s.Host, s.Resource, s.ObjectID, s.Roles, s.Wids, s.Read = ReadHost, "https://"+ReadHost+"/", ObjectID, nil, nil, s.read
	s.Subscriptions = []entra.Object{Subscription(1, "Production")}
	s.Assignments = map[string][]entra.Object{ID(1): {Assignment(1, 1, Reader)}}
	s.Networks, s.Apps = map[string][]entra.Object{}, map[string][]entra.Object{}
	s.Addresses, s.Cards = map[string][]entra.Object{}, map[string][]entra.Object{}
	s.Nets, s.Routes = map[string][]entra.Object{}, map[string][]entra.Object{}
	return s
}

// Subscription is one that is enabled, in the directory of the app. Each change is a field and its value.
func Subscription(n int, name string, changes ...any) entra.Object {
	return change(entra.Object{
		"id": "/subscriptions/" + ID(n), "subscriptionId": ID(n), "displayName": name, "state": "Enabled", "tenantId": entra.Directory, "authorizationSource": "RoleBased",
		"managedByTenants": entra.List{}, "subscriptionPolicies": entra.Object{"locationPlacementId": "Public_2014-09-01", "quotaId": "Made-up_2014-09-01", "spendingLimit": "Off"},
	}, changes)
}

// Assignment gives the app a role in all of a subscription. Each change is a field of its properties and the value.
func Assignment(n, subscription int, role string, changes ...any) entra.Object {
	scope, name := "/subscriptions/"+ID(subscription), fmt.Sprintf("a5000000-0000-4000-8000-%012d", n)
	return entra.Object{
		"id": scope + "/providers/Microsoft.Authorization/roleAssignments/" + name, "name": name, "type": "Microsoft.Authorization/roleAssignments",
		"properties": change(entra.Object{
			"roleDefinitionId": scope + "/providers/Microsoft.Authorization/roleDefinitions/" + role, "principalId": ObjectID, "principalType": "ServicePrincipal", "scope": scope,
			"condition": nil, "conditionVersion": nil, "createdOn": "2026-01-15T21:08:45.4904312Z", "description": "Made-up description",
		}, changes),
	}
}

const network = "/providers/Microsoft.Network/"

// NetworkID is the ID of something in Microsoft.Network, such as networkSecurityGroups/web.
func NetworkID(subscription int, what string) string {
	return "/subscriptions/" + ID(subscription) + "/resourceGroups/made-up" + network + what
}

// SecurityGroup is a network security group on one subnet, with these rules and the six of Azure. Each change is a field of
// its properties and the value.
func SecurityGroup(subscription int, name string, rules entra.List, changes ...any) entra.Object {
	other := []any{"access", "Deny", "sourceAddressPrefix", "*", "destinationAddressPrefix", "*"}
	return entra.Object{
		"id": NetworkID(subscription, "networkSecurityGroups/"+name), "name": name, "type": "Microsoft.Network/networkSecurityGroups", "location": "made-up",
		"properties": change(entra.Object{
			"provisioningState": "Succeeded", "resourceGuid": ID(99), "securityRules": rules, "subnets": entra.List{entra.Object{"id": NetworkID(subscription, "virtualNetworks/office/subnets/"+name)}},
			"defaultSecurityRules": entra.List{
				SecurityRule("AllowVnetInBound", 65000, "Inbound", "sourceAddressPrefix", "VirtualNetwork", "destinationAddressPrefix", "VirtualNetwork"),
				SecurityRule("AllowAzureLoadBalancerInBound", 65001, "Inbound", "sourceAddressPrefix", "AzureLoadBalancer"), SecurityRule("DenyAllInBound", 65500, "Inbound", other...),
				SecurityRule("AllowVnetOutBound", 65000, "Outbound", "sourceAddressPrefix", "VirtualNetwork", "destinationAddressPrefix", "VirtualNetwork"),
				SecurityRule("AllowInternetOutBound", 65001, "Outbound", "destinationAddressPrefix", "Internet"), SecurityRule("DenyAllOutBound", 65500, "Outbound", other...),
			},
		}, changes),
	}
}

// SecurityRule allows everything. Each change is a field of its properties and the value.
func SecurityRule(name string, priority int, direction string, changes ...any) entra.Object {
	return entra.Object{"name": name, "properties": change(entra.Object{
		"access": "Allow", "description": "Made-up description", "direction": direction, "priority": priority, "protocol": "*", "provisioningState": "Succeeded",
		"sourceAddressPrefix": "*", "sourcePortRange": "*", "destinationAddressPrefix": "*", "destinationPortRange": "*",
	}, changes)}
}

// AppGroup is an application security group.
func AppGroup(subscription int, name string) entra.Object {
	return entra.Object{"id": NetworkID(subscription, "applicationSecurityGroups/"+name), "name": name, "type": "Microsoft.Network/applicationSecurityGroups", "location": "made-up", "properties": entra.Object{"provisioningState": "Succeeded"}}
}

// PublicAddress is a public address of the kind Standard. usedBy is the ID of the IP configuration that has it, and empty when
// nothing uses it. Each change is a field of its properties and the value.
func PublicAddress(subscription int, name, address, usedBy string, changes ...any) entra.Object {
	p := entra.Object{"provisioningState": "Succeeded", "publicIPAddressVersion": "IPv4", "publicIPAllocationMethod": "Static", "idleTimeoutInMinutes": 4, "ipAddress": address}
	if usedBy != "" {
		p["ipConfiguration"] = entra.Object{"id": usedBy}
	}
	return entra.Object{"id": NetworkID(subscription, "publicIPAddresses/"+name), "name": name, "type": "Microsoft.Network/publicIPAddresses", "location": "made-up", "sku": entra.Object{"name": "Standard", "tier": "Regional"}, "properties": change(p, changes)}
}

// CardID is the ID of the only IP configuration of a network card.
func CardID(subscription int, name string) string {
	return NetworkID(subscription, "networkInterfaces/"+name+"/ipConfigurations/ipconfig1")
}

// Card is the network card of the machine with the same name, on the subnet with this name. Each change is a field of its
// properties and the value.
func Card(subscription int, name, subnet string, changes ...any) entra.Object {
	return entra.Object{"id": NetworkID(subscription, "networkInterfaces/"+name), "name": name, "type": "Microsoft.Network/networkInterfaces", "location": "made-up", "properties": change(entra.Object{
		"provisioningState": "Succeeded", "macAddress": "00-0D-3A-00-00-00", "primary": true,
		"virtualMachine": entra.Object{"id": "/subscriptions/" + ID(subscription) + "/resourceGroups/made-up/providers/Microsoft.Compute/virtualMachines/" + name},
		"ipConfigurations": entra.List{entra.Object{"id": CardID(subscription, name), "name": "ipconfig1", "properties": entra.Object{
			"primary": true, "privateIPAddress": "10.0.0.4", "subnet": entra.Object{"id": NetworkID(subscription, "virtualNetworks/office/subnets/"+subnet)},
		}}},
	}, changes)}
}

// Net is a virtual network with this range and these subnets. Each change is a field of its properties and the value.
func Net(subscription int, name, addresses string, subnets []string, changes ...any) entra.Object {
	all := entra.List{}
	for _, s := range subnets {
		all = append(all, entra.Object{"name": s, "id": NetworkID(subscription, "virtualNetworks/"+name+"/subnets/"+s), "properties": entra.Object{"provisioningState": "Succeeded"}})
	}
	return entra.Object{"id": NetworkID(subscription, "virtualNetworks/"+name), "name": name, "type": "Microsoft.Network/virtualNetworks", "location": "made-up", "properties": change(entra.Object{
		"provisioningState": "Succeeded", "addressSpace": entra.Object{"addressPrefixes": entra.List{addresses}}, "subnets": all, "virtualNetworkPeerings": entra.List{},
	}, changes)}
}

// Peering connects a virtual network with another one that has this range. Each change is a field of its properties and the value.
func Peering(addresses string, changes ...any) entra.Object {
	return entra.Object{"name": "peering", "properties": change(entra.Object{
		"peeringState": "Connected", "peeringSyncLevel": "FullyInSync", "allowVirtualNetworkAccess": true, "useRemoteGateways": false, "peerCompleteVnets": true,
		"remoteVirtualNetworkAddressSpace": entra.Object{"addressPrefixes": entra.List{addresses}},
		"remoteAddressSpace":               entra.Object{"addressPrefixes": entra.List{addresses}},
	}, changes)}
}

// RouteTable has a route to each of these places.
func RouteTable(subscription int, name string, to ...string) entra.Object {
	all := entra.List{}
	for _, prefix := range to {
		all = append(all, entra.Object{"name": "made-up", "properties": entra.Object{"addressPrefix": prefix, "nextHopType": "VirtualAppliance", "provisioningState": "Succeeded"}})
	}
	return entra.Object{"id": NetworkID(subscription, "routeTables/"+name), "name": name, "type": "Microsoft.Network/routeTables", "location": "made-up", "properties": entra.Object{"provisioningState": "Succeeded", "routes": all}}
}

func change(o entra.Object, changes []any) entra.Object {
	for i := 0; i < len(changes); i += 2 {
		o[changes[i].(string)] = changes[i+1]
	}
	return o
}

var (
	rolesOf  = regexp.MustCompile(`^/subscriptions/([0-9a-f-]{36})/providers/Microsoft\.Authorization/roleAssignments$`)
	groupsOf = regexp.MustCompile(`^/subscriptions/([0-9a-f-]{36})/providers/Microsoft\.Network/(networkSecurityGroups|applicationSecurityGroups|publicIPAddresses|networkInterfaces|virtualNetworks|routeTables)$`)
	filterRE = regexp.MustCompile(`^(?:principalId eq '([0-9a-f-]{36})'|assignedTo\('([0-9a-f-]{36})'\))$`)
)

// read answers a question about the subscriptions, or about the roles or a part of the network in one.
func (s *Server) read(u *url.URL) (int, entra.Object) {
	no := func(code int, text string) (int, entra.Object) {
		return code, entra.Object{"error": entra.Object{"code": "MadeUp", "message": "Made up: " + text}}
	}
	q, rows, fields := u.Query(), s.Subscriptions, 1
	version, filter, roles, groups := "2022-12-01", "", rolesOf.FindStringSubmatch(u.Path), groupsOf.FindStringSubmatch(u.Path)
	switch {
	case groups != nil:
		if code := s.Refused[groups[1]+"/"+groups[2]]; code != 0 {
			return no(code, "not now")
		}
		if !slices.ContainsFunc(s.Subscriptions, func(o entra.Object) bool { return o["subscriptionId"] == groups[1] }) {
			return no(http.StatusNotFound, "no such subscription")
		}
		version, rows = "2026-03-01", map[string]map[string][]entra.Object{"networkSecurityGroups": s.Networks, "applicationSecurityGroups": s.Apps, "publicIPAddresses": s.Addresses, "networkInterfaces": s.Cards, "virtualNetworks": s.Nets, "routeTables": s.Routes}[groups[2]][groups[1]]
	case roles != nil:
		if s.Refused[roles[1]] != 0 {
			return no(s.Refused[roles[1]], "not now")
		}
		if !slices.ContainsFunc(s.Subscriptions, func(o entra.Object) bool { return o["subscriptionId"] == roles[1] }) {
			return no(http.StatusNotFound, "no such subscription")
		}
		version, filter, fields = "2022-04-01", q.Get("$filter"), 2
		who := filterRE.FindStringSubmatch(filter)
		if who == nil {
			return no(http.StatusBadRequest, "wrong filter")
		}
		rows = slices.DeleteFunc(slices.Clone(s.Assignments[roles[1]]), func(o entra.Object) bool {
			p, _ := o["properties"].(entra.Object)
			return p["principalId"] != who[1]+who[2] && (who[1] != "" || who[2] != ObjectID || p["principalId"] != Group)
		})
	case u.Path != "/subscriptions":
		return no(http.StatusNotFound, "not there")
	}
	if q.Has("$skiptoken") {
		fields++
	}
	if len(q) != fields || !slices.Equal(q["api-version"], []string{version}) {
		return no(http.StatusBadRequest, "wrong query")
	}
	from := 0
	if token := q.Get("$skiptoken"); token != "" {
		for from = s.PageSize; from < len(rows) && place(u.Path+filter, from) != token; from += s.PageSize {
		}
		if from >= len(rows) {
			return no(http.StatusBadRequest, "no such page")
		}
	}
	to := min(from+s.PageSize, len(rows))
	answer := entra.Object{"value": append([]entra.Object{}, rows[from:to]...)}
	if to < len(rows) {
		link := "https://" + ReadHost + u.Path + "?api-version=" + version + "&%24skiptoken=" + url.QueryEscape(place(u.Path+filter, to))
		if filter != "" && !s.NoFilter {
			link += "&%24filter=" + strings.ReplaceAll(url.QueryEscape(filter), "+", "%20")
		}
		answer["nextLink"] = link
	}
	return http.StatusOK, answer
}

// place is the text that says where a page begins.
func place(list string, from int) string {
	return base64.StdEncoding.EncodeToString(fmt.Appendf(nil, "%d %s", from, list))
}

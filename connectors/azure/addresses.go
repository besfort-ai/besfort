// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package azure

import (
	"cmp"
	"context"
	"errors"
	"math"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/besfort-ai/besfort/pkg/sdk"
)

const (
	mostAddresses = 10_000 // in one subscription
	mostCards     = 70_000 // in one subscription. Microsoft's limit is 65,536 in a region
)

// AddressArgs say which part of the public addresses is in the answer.
type AddressArgs struct {
	DeviceArg
	Offset int `json:"offset,omitempty" jsonschema:"Skip this many addresses. Default 0."`
	Limit  int `json:"limit,omitempty" jsonschema:"Return at most this many addresses. Default 100, at most 500."`
}

// AddressPage is a part of all public addresses.
type AddressPage struct {
	Device        string          `json:"device"`
	Subscriptions []AddressSource `json:"subscriptions"`
	Total         int             `json:"total"`
	Offset        int             `json:"offset"`
	More          bool            `json:"more"`
	Items         []PublicAddress `json:"items"`
	Notes         []string        `json:"notes"`
}

// AddressSource is a subscription, and whether its addresses are in the list.
type AddressSource struct {
	ID        string `json:"id"`
	Name      string `json:"name,omitempty"`
	Read      bool   `json:"addresses_read"`
	Reason    string `json:"reason,omitempty"` // why they are not
	Addresses int    `json:"addresses"`
	Note      string `json:"note,omitempty"`
}

// PublicAddress is one, with what stands behind it.
type PublicAddress struct {
	Subscription  string `json:"subscription"`
	ResourceGroup string `json:"resource_group"`
	Name          string `json:"name"`
	Address       string `json:"address,omitempty"`
	SKU           string `json:"sku"`
	UsedBy        string `json:"used_by"`
	UsedByID      string `json:"used_by_id,omitempty"`
	// The next four are only there for a network card.
	Machine string    `json:"machine,omitempty"`
	Private string    `json:"private_address,omitempty"`
	Subnet  string    `json:"subnet,omitempty"`
	Groups  []InFront `json:"security_groups,omitempty"`
	// Inbound says what that means for traffic from the internet.
	Inbound string   `json:"inbound,omitempty"`
	Notes   []string `json:"notes,omitempty"`
}

// InFront is a network security group in front of a network card.
type InFront struct {
	At string `json:"at"` // subnet or network card
	ID string `json:"id"`
}

// What Microsoft sends.
type (
	publicAddress struct {
		resource
		SKU struct {
			Name string `json:"name"`
		} `json:"sku"`
		Properties struct {
			State   string    `json:"provisioningState"`
			Address string    `json:"ipAddress"`
			UsedBy  *resource `json:"ipConfiguration"`
			NAT     *resource `json:"natGateway"`
		} `json:"properties"`
	}
	networkCard struct {
		resource
		Properties struct {
			State   string          `json:"provisioningState"`
			Machine *resource       `json:"virtualMachine"`
			Private *resource       `json:"privateEndpoint"`
			Link    *resource       `json:"privateLinkService"`
			Group   *resource       `json:"networkSecurityGroup"`
			Configs []configuration `json:"ipConfigurations"`
		} `json:"properties"`
	}
	configuration struct {
		resource
		Properties struct {
			Private string     `json:"privateIPAddress"`
			Subnet  *resource  `json:"subnet"`
			Apps    []resource `json:"applicationSecurityGroups"`
		} `json:"properties"`
	}
)

func (a publicAddress) id() string { return a.known(publicAddresses) }
func (n networkCard) id() string   { return n.known(networkCards) }

// ownerRE finds the kind of what has an IP configuration, and the whole ID of it.
var ownerRE = regexp.MustCompile(`(?i)^(/subscriptions/` + guid + `/resourceGroups/[^/]+/providers/([^/]+/[^/]+)/[^/]+)(?:/|$)`)

const (
	cardKind = "network card"
	natKind  = "NAT gateway"
)

// kinds are the words for what can have a public address.
var kinds = map[string]string{
	"microsoft.network/networkinterfaces":       cardKind,
	"microsoft.network/loadbalancers":           "load balancer",
	"microsoft.network/applicationgateways":     "application gateway",
	"microsoft.network/virtualnetworkgateways":  "virtual network gateway",
	"microsoft.network/azurefirewalls":          "Azure Firewall",
	"microsoft.network/bastionhosts":            "Azure Bastion",
	"microsoft.network/natgateways":             natKind,
	"microsoft.compute/virtualmachinescalesets": "scale set of virtual machines",
}

// Addresses lists the public addresses in the subscriptions that the relay may use, and what stands in front of them.
func (c *Connector) Addresses(ctx context.Context, a AddressArgs) (*AddressPage, error) {
	cl, err := c.client(ctx, a.Device)
	if err != nil {
		return nil, err
	}
	if a.Offset < 0 || a.Limit < 0 {
		return nil, &sdk.ArgError{Err: errors.New("offset and limit must not be negative")}
	}
	q := &question{c: cl}
	subscriptions, token, err := q.subscriptions(ctx)
	if err != nil {
		return nil, err
	}
	out := &AddressPage{Device: cl.name, Subscriptions: []AddressSource{}, Offset: a.Offset, Items: []PublicAddress{}}
	if len(subscriptions) == 0 {
		out.Notes = append(out.Notes, noSubscription)
	}
	out.Notes = append(out.Notes, onlyWithRole)
	var all []PublicAddress
	for _, s := range subscriptions {
		from := AddressSource{ID: s.ID, Name: s.Name, Reason: s.Reason, Note: s.Note}
		if s.Used {
			some, err := q.addresses(ctx, token.app, s.ID)
			switch {
			case err == nil:
				from.Read, from.Addresses = true, len(some)
				all = append(all, some...)
			case q.stays(ctx, err):
				from.Reason = "The relay couldn't read all of what it needs there, so it shows no address of this subscription. " + err.Error()
			default:
				return nil, err
			}
		}
		out.Subscriptions = append(out.Subscriptions, from)
	}
	first := min(a.Offset, math.MaxInt32)
	end := first + min(cmp.Or(a.Limit, 100), 500)
	out.Total, out.More = len(all), end < len(all)
	out.Items = append(out.Items, all[min(first, len(all)):min(end, len(all))]...)
	return out, nil
}

// addresses reads the public addresses of a subscription, by their IDs, and what stands in front of them.
func (q *question) addresses(ctx context.Context, app, subscription string) ([]PublicAddress, error) {
	f, all, err := q.fronts(ctx, app, subscription)
	if err != nil {
		return nil, err
	}
	var out []PublicAddress
	for _, one := range all {
		n, _ := one.parts(publicAddresses)
		p := PublicAddress{Subscription: n.Subscription, ResourceGroup: n.ResourceGroup, Name: n.Group, SKU: notKnown}
		f.describe(&p, one)
		out = append(out, p)
	}
	return out, nil
}

// fronts reads everything that says what stands in front of the machines of a subscription, and its public addresses by their IDs.
func (q *question) fronts(ctx context.Context, app, subscription string) (*fronts, []publicAddress, error) {
	path := subscriptionsPath + "/" + subscription + networkPath
	version := url.Values{versionField: {networkVersion}}
	all, first, err := list[publicAddress](ctx, q, path+publicAddresses, version, mostAddresses)
	if err != nil {
		return nil, nil, err
	}
	cards, second, err := list[networkCard](ctx, q, path+networkCards, version, mostCards)
	if err != nil {
		return nil, nil, err
	}
	groups, third, err := list[securityGroup](ctx, q, path+securityGroups, version, mostGroups)
	switch {
	case err != nil:
		return nil, nil, err
	case first.app != app || second.app != app || third.app != app: // a new token came in the middle
		return nil, nil, q.incomplete(path+securityGroups, "the token no longer says which app this is")
	}
	f := &fronts{read: groups, subscription: subscription, cards: map[string]oneCard{}, groups: map[string][]string{}, unsure: map[string]bool{}}
	for _, g := range groups {
		if n, _ := g.parts(securityGroups); n.Subscription != subscription {
			return nil, nil, q.incomplete(path+securityGroups, "an entry belongs to another subscription")
		}
		f.unsure[strings.ToLower(g.ID)] = !strings.EqualFold(g.Properties.State, "Succeeded")
		for _, place := range slices.Concat(g.Properties.Subnets, g.Properties.Cards) {
			id := strings.ToLower(place.ID)
			if !strings.HasPrefix(id, "/subscriptions/") { // then nobody can say that a place has no group
				return nil, nil, q.incomplete(path+securityGroups, "a group hangs on something without an ID that the relay understands")
			}
			if !slices.ContainsFunc(f.groups[id], func(other string) bool { return strings.EqualFold(other, g.ID) }) {
				f.groups[id] = append(f.groups[id], g.ID)
			}
		}
	}
	for _, card := range cards {
		if n, _ := card.parts(networkCards); n.Subscription != subscription {
			return nil, nil, q.incomplete(path+networkCards, "an entry belongs to another subscription")
		}
		for _, one := range card.Properties.Configs {
			id := strings.ToLower(one.ID)
			if _, twice := f.cards[id]; twice {
				return nil, nil, q.incomplete(path+networkCards, "two network cards have an IP configuration with the same ID. "+changed)
			}
			f.cards[id] = oneCard{card, one}
		}
	}
	slices.SortFunc(all, func(a, b publicAddress) int { return strings.Compare(strings.ToLower(a.ID), strings.ToLower(b.ID)) })
	for _, one := range all {
		if n, _ := one.parts(publicAddresses); n.Subscription != subscription {
			return nil, nil, q.incomplete(path+publicAddresses, "an entry belongs to another subscription")
		}
	}
	return f, all, nil
}

// oneCard is an IP configuration and the network card that has it.
type oneCard struct {
	card   networkCard
	config configuration
}

// fronts is what stands in front of the addresses of one subscription.
type fronts struct {
	read         []securityGroup
	public       []publicAddress     // this and the next two only when somebody asks which rule decides
	apps         map[string]bool     // the application security groups, by their IDs in small letters
	nets         map[string]*network // by their IDs in small letters
	subscription string
	cards        map[string]oneCard  // by the ID of the IP configuration, in small letters
	groups       map[string][]string // the IDs of the groups, by the ID of a subnet or a network card in small letters
	unsure       map[string]bool     // the groups whose last change has not succeeded, by their IDs in small letters
}

func (f *fronts) describe(p *PublicAddress, a publicAddress) {
	if ip, err := netip.ParseAddr(a.Properties.Address); err == nil && ip.Zone() == "" {
		p.Address = ip.String()
	} else if a.Properties.Address == "" {
		p.Notes = append(p.Notes, "Microsoft sends no address for it right now.")
	} else {
		p.Notes = append(p.Notes, "Microsoft sends an address that the relay doesn't understand, so it is left out.")
	}
	if sku := a.SKU.Name; slices.Contains([]string{"Basic", "Standard", "StandardV2"}, sku) {
		p.SKU = sku
	}
	if !strings.EqualFold(a.Properties.State, "Succeeded") {
		p.Notes = append(p.Notes, "Azure doesn't say that the last change of this address has succeeded. So it may be different from what stands here.")
	}
	user := a.Properties.UsedBy
	if user == nil {
		user = a.Properties.NAT
	}
	if user == nil {
		p.UsedBy = "nothing"
		p.Inbound = "Microsoft names nothing that uses this address."
		return
	}
	p.UsedBy, p.Inbound = "something else", "The relay looks only at what stands in front of a network card. It doesn't know what gets in here."
	owner := ownerRE.FindStringSubmatch(user.ID)
	if owner == nil || len(user.ID) > longestID {
		p.UsedBy = notKnown
		return
	}
	p.UsedByID = owner[1]
	if kind := kinds[strings.ToLower(owner[2])]; kind != "" {
		p.UsedBy = kind
	}
	if p.UsedBy == cardKind {
		f.card(p, strings.ToLower(user.ID))
	}
}

// before are the security groups in front of an IP configuration: that of the subnet, then that of the card. wrong says why nobody
// knows them.
func (f *fronts) before(one oneCard) (subnet string, groups []InFront, wrong string) {
	s := one.config.Properties.Subnet
	if s == nil || !strings.HasPrefix(strings.ToLower(s.ID), "/subscriptions/"+f.subscription+"/") || len(s.ID) > longestID {
		return "", nil, "Microsoft names no subnet of this subscription for the network card. "
	}
	atSubnet, atCard := f.groups[strings.ToLower(s.ID)], f.groups[strings.ToLower(one.card.ID)]
	own := one.card.Properties.Group
	if len(atSubnet) > 1 || len(atCard) > 1 || (own != nil) != (len(atCard) == 1) || own != nil && !strings.EqualFold(own.ID, atCard[0]) {
		return s.ID, nil, "The lists of Microsoft don't fit together: they name different security groups for the same place. " + changed + ". "
	}
	for _, id := range atSubnet {
		groups = append(groups, InFront{"subnet", id})
	}
	for _, id := range atCard {
		groups = append(groups, InFront{cardKind, id})
	}
	return s.ID, groups, ""
}

// card says what stands in front of the network card with this IP configuration.
func (f *fronts) card(p *PublicAddress, config string) {
	const unknown = "So the relay doesn't know which security groups stand in front of it, or what gets in."
	one, ok := f.cards[config]
	if !ok {
		p.Inbound = "This network card is not in the list of this subscription. " + unknown
		return
	}
	if m := one.card.Properties.Machine; m == nil {
		p.Notes = append(p.Notes, "Microsoft names no virtual machine that has this network card.")
	} else if m := ownerRE.FindString(m.ID + "/"); m != "" && len(m) <= longestID {
		p.Machine = strings.TrimSuffix(m, "/")
	} else {
		p.Notes = append(p.Notes, "A virtual machine has this network card, but Microsoft sends no ID of it that the relay understands.")
	}
	if ip, err := netip.ParseAddr(one.config.Properties.Private); err == nil && ip.Zone() == "" {
		p.Private = ip.String()
	}
	var wrong string
	if p.Subnet, p.Groups, wrong = f.before(one); wrong != "" {
		p.Inbound = wrong + unknown
		return
	}
	// Rules of Azure Virtual Network Manager come before all groups, and can let traffic in as well as keep it out.
	const manager = " A rule of Azure Virtual Network Manager can change that. The relay doesn't read those."
	if !strings.EqualFold(one.card.Properties.State, "Succeeded") || slices.ContainsFunc(p.Groups, func(g InFront) bool { return f.unsure[strings.ToLower(g.ID)] }) {
		p.Notes = append(p.Notes, "Azure doesn't say that the last change of the network card, and of each group in front of it, has succeeded. So something else may be in force than what stands here.")
	}
	switch {
	case len(p.Groups) == 2:
		p.Inbound = "Traffic from the internet has to pass both groups: first the one of the subnet, then the one of the network card. Their rules say what gets in." + manager
	case len(p.Groups) == 1:
		p.Inbound = "The rules of this one group say what gets in." + manager
	case p.SKU == "Standard":
		p.Inbound = "Neither the subnet nor the network card has a security group. Microsoft's guide says that nothing gets in from the internet then, because this is an address of the kind Standard. With the first group, its rules decide." + manager
	default:
		p.Inbound = "Neither the subnet nor the network card has a security group. The relay knows only for an address of the kind Standard that nothing gets in then. So this one may be open to the internet on every port." + manager
	}
}

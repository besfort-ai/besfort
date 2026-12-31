// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package azure

import (
	"context"
	"net/netip"
	"net/url"
	"slices"
	"strings"

	"github.com/besfort-ai/besfort/internal/rules"
)

const mostNetworks = 10_000 // of one kind in one subscription. More than that is no answer

// What Microsoft sends.
type (
	ranges struct {
		Prefixes []string `json:"addressPrefixes"`
	}
	virtualNetwork struct {
		resource
		Properties struct {
			State   string `json:"provisioningState"`
			Space   ranges `json:"addressSpace"`
			Subnets []struct {
				resource
				Properties struct {
					Routes *resource `json:"routeTable"`
				} `json:"properties"`
			} `json:"subnets"`
			Peerings []struct {
				Properties struct {
					State    string    `json:"peeringState"`
					Other    *resource `json:"remoteVirtualNetwork"`
					Access   *bool     `json:"allowVirtualNetworkAccess"`
					Gateways bool      `json:"useRemoteGateways"`
					Whole    *bool     `json:"peerCompleteVnets"`
					Now      *ranges   `json:"remoteVirtualNetworkAddressSpace"`
					Space    ranges    `json:"remoteAddressSpace"`
				} `json:"properties"`
			} `json:"virtualNetworkPeerings"`
		} `json:"properties"`
	}
	routeTable struct {
		resource
		Properties struct {
			Routes []struct {
				Properties struct {
					To string `json:"addressPrefix"`
				} `json:"properties"`
			} `json:"routes"`
		} `json:"properties"`
	}
)

func (n virtualNetwork) id() string { return n.known(virtualNetworks) }
func (r routeTable) id() string     { return r.known(routeTables) }

// network says which addresses are in the service tag VirtualNetwork, seen from one virtual network. Microsoft's guide: its own
// ones, those of networks that are connected with it, those behind a gateway, the one of the host, and those of routes.
type network struct {
	id          string          // in small letters
	own         []netip.Prefix  // its own ranges
	peers       map[string]bool // the networks that are connected with it for sure, by their IDs in small letters
	sure, maybe []netip.Prefix
	open        bool   // it may hold others that nobody can name here
	why         string // what makes that unsure, for a sentence
}

func (n *network) doubt(why string) {
	if n.why == "" {
		n.why = why
	}
}

// near says whether an address is in the tag VirtualNetwork.
func (n *network) near(ip netip.Addr) rules.Answer {
	in := func(all []netip.Prefix) bool {
		for _, p := range all {
			if p.Contains(ip) {
				return true
			}
		}
		return false
	}
	switch {
	case ip == hostAddress || in(n.sure):
		return rules.Yes
	case n.open || in(n.maybe):
		return rules.CantTell
	}
	return rules.No
}

// joined says that two virtual networks are the same one, or connected for sure.
func (n *network) joined(o *network) bool {
	return n != nil && o != nil && (n.id == o.id || n.peers[o.id] || o.peers[n.id])
}

// outside says whether an address is in the tag Internet: outside of the virtual network, and one that the internet knows.
func (n *network) outside(ip netip.Addr) rules.Answer {
	near := n.near(ip)
	if near == rules.No && (!ip.IsGlobalUnicast() || ip.IsPrivate() || shared.Contains(ip)) {
		return rules.CantTell
	}
	return -near
}

var shared = netip.MustParsePrefix("100.64.0.0/10") // for the networks of providers

// everything reads what stands in front of the machines of a subscription, and which addresses are near to them.
func (q *question) everything(ctx context.Context, app, subscription string) (*fronts, error) {
	f, public, err := q.fronts(ctx, app, subscription)
	if err != nil {
		return nil, err
	}
	f.public = public
	if f.apps, err = q.apps(ctx, app, subscription); err != nil {
		return nil, err
	}
	path := subscriptionsPath + "/" + subscription + networkPath
	version := url.Values{versionField: {networkVersion}}
	nets, first, err := list[virtualNetwork](ctx, q, path+virtualNetworks, version, mostNetworks)
	if err != nil {
		return nil, err
	}
	tables, second, err := list[routeTable](ctx, q, path+routeTables, version, mostNetworks)
	switch {
	case err != nil:
		return nil, err
	case first.app != app || second.app != app:
		return nil, q.incomplete(path+routeTables, "the token no longer says which app this is")
	}
	routes := map[string]routeTable{}
	for _, t := range tables {
		routes[strings.ToLower(t.ID)] = t
	}
	f.nets = map[string]*network{}
	for _, n := range nets {
		if p, _ := n.parts(virtualNetworks); p.Subscription != subscription {
			return nil, q.incomplete(path+virtualNetworks, "an entry belongs to another subscription")
		}
		f.nets[strings.ToLower(n.ID)] = n.read(routes)
	}
	return f, nil
}

// common are the ranges that are in both lists, and all others. What is no range is one of the others.
func common(a, b []string) (both, rest []string) {
	inside := func(text string, all []string) bool {
		p, err := netip.ParsePrefix(text)
		return err == nil && slices.ContainsFunc(all, func(other string) bool {
			o, err := netip.ParsePrefix(other)
			return err == nil && o.Bits() <= p.Bits() && o.Contains(p.Addr())
		})
	}
	for i, all := range [][]string{a, b} {
		for _, text := range all {
			if inside(text, [][]string{b, a}[i]) {
				both = append(both, text)
			} else {
				rest = append(rest, text)
			}
		}
	}
	return both, rest
}

const tagNote = " So nobody can tell from here whether an address outside of the known ranges belongs to the service tag VirtualNetwork."

func (n virtualNetwork) read(routes map[string]routeTable) *network {
	out := &network{id: strings.ToLower(n.ID), peers: map[string]bool{}}
	add := func(all *[]netip.Prefix, texts []string, why string) {
		for _, text := range texts {
			p, err := netip.ParsePrefix(text)
			if err != nil { // a route can have a service tag
				out.open = true
				out.doubt("The virtual network has a range or a route that is no network of IP addresses." + tagNote)
				continue
			}
			if *all = append(*all, p); why != "" {
				out.doubt(why)
			}
		}
	}
	add(&out.sure, n.Properties.Space.Prefixes, "")
	out.own = slices.Clone(out.sure)
	if len(n.Properties.Space.Prefixes) == 0 || !strings.EqualFold(n.Properties.State, "Succeeded") {
		out.open = true
		out.doubt("Azure doesn't say which addresses the virtual network has, or that its last change has succeeded." + tagNote)
	}
	const learns = "The virtual network uses a gateway, which can bring addresses of other places with it, also all of the internet." + tagNote
	for _, p := range n.Properties.Peerings {
		p := p.Properties
		if p.Gateways {
			out.open = true
			out.doubt(learns)
		}
		if strings.EqualFold(p.State, "Connected") && p.Access != nil && *p.Access && (p.Whole == nil || *p.Whole) {
			if p.Other != nil {
				out.peers[strings.ToLower(p.Other.ID)] = true
			}
			// Now is what the other network has, and Space is what is connected. They differ after a change over there.
			now, space := p.Now, p.Space.Prefixes
			if now == nil {
				now = &ranges{}
			}
			both, rest := common(now.Prefixes, space)
			add(&out.sure, both, "")
			add(&out.maybe, rest, "The addresses of a connected virtual network changed, and Azure names different ones for the connection. So nobody can tell from here whether they belong to the service tag VirtualNetwork.")
		} else {
			space := slices.Clone(p.Space.Prefixes)
			if p.Now != nil {
				space = append(space, p.Now.Prefixes...)
			}
			add(&out.maybe, space, "The connection to another virtual network is not complete, or only for a part of it. So nobody can tell from here whether its addresses belong to the service tag VirtualNetwork.")
		}
	}
	for _, s := range n.Properties.Subnets {
		_, name, _ := strings.Cut(strings.ToLower(s.ID), "/subnets/")
		if name == "gatewaysubnet" || name == "routeserversubnet" {
			out.open = true
			out.doubt(learns)
		}
		if s.Properties.Routes == nil {
			continue
		}
		table, there := routes[strings.ToLower(s.Properties.Routes.ID)]
		if !there {
			out.open = true
			out.doubt("The virtual network has a route table that the relay doesn't see." + tagNote)
		}
		for _, r := range table.Properties.Routes {
			add(&out.maybe, []string{r.Properties.To}, "A route of the virtual network names the address, so the relay can't tell whether it belongs to the service tag VirtualNetwork.")
		}
	}
	return out
}

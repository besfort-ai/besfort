// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"context"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
)

// NATRule is one entry that changes an address: a virtual IP, a group of them, or an IP pool.
type NATRule struct {
	Kind         string   `json:"kind"` // forward, group or pool
	Name         string   `json:"name"`
	Type         string   `json:"type,omitempty"`    // FortiOS's own word, such as static-nat or overload
	Enabled      *bool    `json:"enabled,omitempty"` // nil when the FortiGate has or sent no switch
	Interfaces   []string `json:"interfaces,omitempty"`
	Outside      []string `json:"outside,omitempty"`
	Protocol     string   `json:"protocol,omitempty"`
	OutsidePorts string   `json:"outside_ports,omitempty"`
	Inside       []string `json:"inside,omitempty"`
	InsidePorts  string   `json:"inside_ports,omitempty"`

	// Where traffic to an IPv4 address goes to IPv6 (NAT46), and the other way round (NAT64).
	InsideIPv6      []string `json:"inside_ipv6,omitempty"`
	InsideIPv6Ports string   `json:"inside_ipv6_ports,omitempty"`
	InsideIPv4      []string `json:"inside_ipv4,omitempty"`
	InsideIPv4Ports string   `json:"inside_ipv4_ports,omitempty"`

	Servers  []NATServer `json:"servers,omitempty"`
	Services []string    `json:"services,omitempty"`
	OnlyFrom []string    `json:"only_from,omitempty"`
	OnlyVia  []string    `json:"only_via,omitempty"`
	Members  []string    `json:"members,omitempty"`
	Comment  string      `json:"comment,omitempty"`
	NotSent  []string    `json:"not_sent,omitempty"` // fields the FortiGate left out

	objects []string // the address objects in it. A name can look like an address
	clients []string // for each of the servers, who may use it, as the FortiGate sent it. "" is unknown
	odd     bool     // it, or one of its servers, is of a kind that the relay doesn't know, so nobody knows where it leads
	inOrder bool     // the first port outside leads to the first one inside, and so on
}

// NATServer is one of the servers that a load balancer spreads its traffic over.
type NATServer struct {
	Address string `json:"address,omitempty"`
	Port    string `json:"port,omitempty"`
	Status  string `json:"status,omitempty"` // active, standby or disable
}

// ranges are addresses. FortiOS sends a list of objects, and one text for IPv6.
type ranges []string

func (r *ranges) UnmarshalJSON(b []byte) error {
	var one string
	if json.Unmarshal(b, &one) == nil {
		*r = some(one)
		return nil
	}
	var list []struct {
		Range string `json:"range"`
	}
	if err := json.Unmarshal(b, &list); err != nil {
		return err
	}
	for _, x := range list {
		if x.Range != "" {
			*r = append(*r, x.Range)
		}
	}
	return nil
}

// some is a list with the text, and none for an empty one.
func some(text string) []string {
	if text == "" {
		return nil
	}
	return []string{text}
}

// vip is a virtual IP as FortiOS sends it. The relay takes only these fields: others can hold
// certificates and keys.
type vip struct {
	Name        string    `json:"name"`
	Type        string    `json:"type"`
	Status      string    `json:"status"`
	ExtIntf     string    `json:"extintf"`
	ExtIP       string    `json:"extip"`
	ExtAddr     []nameRef `json:"extaddr"`
	MappedIP    ranges    `json:"mappedip"`
	MappedAddr  string    `json:"mapped-addr"`
	NAT44       string    `json:"nat44"`
	NAT46       string    `json:"nat46"`
	NAT66       string    `json:"nat66"`
	NAT64       string    `json:"nat64"`
	Embedded    string    `json:"embedded-ipv4-address"`
	IPv4        string    `json:"ipv4-mappedip"`
	IPv4Port    string    `json:"ipv4-mappedport"`
	IPv6        string    `json:"ipv6-mappedip"`
	IPv6Port    string    `json:"ipv6-mappedport"`
	ServerType  string    `json:"server-type"`
	PortForward string    `json:"portforward"`
	Protocol    string    `json:"protocol"`
	ExtPort     string    `json:"extport"`
	MappedPort  string    `json:"mappedport"`
	PortMapping string    `json:"portmapping-type"`
	Service     []nameRef `json:"service"`
	SrcFilter   ranges    `json:"src-filter"`
	SrcIntf     []struct {
		Name string `json:"interface-name"`
	} `json:"srcintf-filter"`
	RealServers []struct {
		IP      string          `json:"ip"`
		Address string          `json:"address"`
		Type    string          `json:"type"`
		Port    maybeInt        `json:"port"`
		Status  string          `json:"status"`
		Clients json.RawMessage `json:"client-ip"`
	} `json:"realservers"`
	Comment string `json:"comment"`
}

// NATRules lists virtual IPs, their groups and the IP pools, for IPv4 and then for IPv6.
func (c *Client) NATRules(ctx context.Context) ([]NATRule, error) {
	out := []NATRule{}
	for _, six := range []bool{false, true} {
		forwards, err := c.forwards(ctx, six)
		if err != nil {
			return nil, err
		}
		out = append(out, forwards...)
		pools := PathIPPools
		if six {
			pools = PathIPPools6
		}
		var p []entry[struct {
			Name     string `json:"name"`
			Type     string `json:"type"`
			Start    string `json:"startip"`
			End      string `json:"endip"`
			Comments string `json:"comments"`
		}]
		if _, err := c.get(ctx, pools, &p); err != nil {
			return nil, err
		}
		for _, e := range p {
			r := NATRule{Kind: "pool", Name: e.raw.Name, Type: e.raw.Type, Comment: e.raw.Comments, NotSent: e.notSent("name", "startip", "endip")}
			if !six { // a pool for IPv6 has no type
				r.NotSent = append(r.NotSent, e.notSent("type")...)
			}
			if e.notSent("startip", "endip") == nil {
				r.Outside = []string{e.raw.Start}
				if e.raw.End != e.raw.Start {
					r.Outside[0] += "-" + e.raw.End
				}
			}
			out = append(out, r)
		}
	}
	return out, nil
}

// forwards are the virtual IPs and their groups, for IPv4 or with six for IPv6.
func (c *Client) forwards(ctx context.Context, six bool) (out []NATRule, _ error) {
	vips, groups := PathVIPs, PathVIPGroups
	if six {
		vips, groups = PathVIPs6, PathVIPGroups6
	}
	var raw []entry[vip]
	if _, err := c.get(ctx, vips, &raw); err != nil {
		return nil, err
	}
	for _, e := range raw {
		out = append(out, forward(e, six))
	}
	var g []entry[struct {
		Name      string    `json:"name"`
		Interface string    `json:"interface"`
		Member    []nameRef `json:"member"`
		Comments  string    `json:"comments"`
	}]
	if _, err := c.get(ctx, groups, &g); err != nil {
		return nil, err
	}
	for _, e := range g {
		r := NATRule{Kind: "group", Name: e.raw.Name, Interfaces: some(e.raw.Interface), Members: names(e.raw.Member), Comment: e.raw.Comments,
			NotSent: append(e.notSent("name"), e.without("member")...)}
		if !six { // a group for IPv6 has no interface
			r.NotSent = append(r.NotSent, e.notSent("interface")...)
		}
		out = append(out, r)
	}
	return out, nil
}

func forward(e entry[vip], six bool) NATRule {
	v := e.raw
	r := NATRule{Kind: "forward", Name: v.Name, Type: v.Type, Interfaces: some(v.ExtIntf), Services: names(v.Service), OnlyFrom: v.SrcFilter, Comment: v.Comment}
	r.odd = !slices.Contains([]string{"static-nat", "load-balance", "server-load-balance", "dns-translation", "fqdn", "access-proxy"}, v.Type)
	unsent := func(fields []string) { r.NotSent = append(r.NotSent, fields...) }
	unsent(e.notSent("name", "type"))
	unsent(e.lacks("range", "src-filter")) // a limit that nobody knows is not the same as none
	if !six {                              // one for IPv6 has no interface, no switch and no services
		unsent(e.notSent("status", "extintf"))
		unsent(e.without("service"))
		unsent(e.lacks("interface-name", "srcintf-filter"))
		if e.all["status"] != nil {
			on := v.Status != "disable"
			r.Enabled = &on
		}
	}
	for _, i := range v.SrcIntf {
		r.OnlyVia = append(r.OnlyVia, some(i.Name)...)
	}
	if len(v.ExtAddr) > 0 {
		r.Outside = names(v.ExtAddr)
		r.objects = r.Outside
		unsent(e.without("extaddr"))
	} else {
		r.Outside = some(v.ExtIP)
		if !six && e.all["extaddr"] == nil { // it may be known by a name, and then extip is only empty
			unsent([]string{"extaddr"})
			if v.ExtIP == "0.0.0.0" {
				r.Outside = nil
			}
		}
		unsent(e.notSent("extip"))
	}

	if v.Type == "server-load-balance" || v.Type == "access-proxy" {
		// These always listen on extport, whatever portforward says. With "ip" they take everything.
		r.Protocol = v.ServerType
		unsent(e.notSent("server-type"))
		if v.ServerType != "ip" {
			r.OutsidePorts = v.ExtPort
			unsent(e.notSent("extport"))
		}
		if v.Type == "server-load-balance" { // the servers behind the other one are set in another place
			var all bool
			for _, s := range v.RealServers {
				r.clients = append(r.clients, strings.TrimSuffix(string(s.Clients), "null"))
				r.odd = r.odd || !six && s.Type != "ip" && s.Type != "address" // one for IPv6 has no type
				if s.Type == "address" {
					r.objects = append(slices.Clone(r.objects), s.Address)
				}
			}
			if r.Servers, all = servers(v, six); !all || e.all["realservers"] == nil {
				unsent([]string{"realservers"})
			}
		}
		return r
	}

	// The target can be of the same kind of address, of the other kind, or both.
	same, other := true, false
	switch {
	case v.Type == "fqdn":
		r.Inside = some(v.MappedAddr)
		r.objects = append(slices.Clone(r.objects), r.Inside...)
		unsent(e.notSent("mapped-addr"))
	case six:
		same, other = v.NAT66 != "disable", v.NAT64 == "enable"
		unsent(e.notSent("nat66", "nat64"))
	default:
		same, other = v.NAT44 != "disable", v.NAT46 == "enable"
		unsent(e.notSent("nat44", "nat46"))
	}
	if same && v.Type != "fqdn" {
		r.Inside = targets(v.MappedIP...)
		unsent(e.lacks("range", "mappedip"))
	}
	switch {
	case other && !six:
		r.InsideIPv6 = targets(v.IPv6)
		unsent(e.notSent("ipv6-mappedip"))
	case other && v.Embedded == "enable":
		r.InsideIPv4 = []string{"the last 32 bits of the outside address"}
	case other:
		r.InsideIPv4 = targets(v.IPv4)
		unsent(e.notSent("embedded-ipv4-address", "ipv4-mappedip"))
	}

	// Without port forwarding every port goes to the same port inside, and FortiOS sends these fields
	// although they mean nothing.
	if v.PortForward != "enable" && v.PortForward != "disable" { // missing, or a word that nobody knows
		unsent([]string{"portforward"})
	}
	if v.PortForward != "enable" {
		return r
	}
	r.Protocol = v.Protocol
	unsent(e.notSent("protocol"))
	if v.Protocol == "icmp" {
		return r
	}
	r.OutsidePorts = v.ExtPort
	r.inOrder = v.PortMapping == "1-to-1" && v.Type != "load-balance"
	unsent(e.notSent("extport"))
	if same {
		r.InsidePorts = v.MappedPort
		unsent(e.notSent("mappedport"))
	}
	switch {
	case other && !six:
		r.InsideIPv6Ports = v.IPv6Port
		unsent(e.notSent("ipv6-mappedport"))
	case other:
		r.InsideIPv4Ports = v.IPv4Port
		unsent(e.notSent("ipv4-mappedport"))
	}
	return r
}

// targets leaves out what FortiOS sends when no target is set.
func targets(all ...string) (out []string) {
	for _, t := range all {
		if t != "" && t != "::" && t != "0.0.0.0" {
			out = append(out, t)
		}
	}
	return out
}

// servers are those behind a load balancer. all is false when the FortiGate left out the address, the
// port or the status of one of them. The type says which field holds the address: without it, nobody
// knows. A server for IPv6 has no type, only an IP address.
func servers(v vip, six bool) (out []NATServer, all bool) {
	all = true
	for _, s := range v.RealServers {
		one, address := NATServer{Status: s.Status}, s.IP
		switch {
		case s.Type == "address":
			address = s.Address
		case s.Type == "" && !six:
			address = ""
		}
		if targets(address) != nil {
			one.Address = address
		}
		if s.Port.n != nil && *s.Port.n != 0 { // 0 is what FortiOS sends when no port is set
			one.Port = strconv.FormatInt(*s.Port.n, 10)
		}
		all = all && one.Address != "" && s.Port.n != nil && s.Status != ""
		out = append(out, one)
	}
	return out, all
}

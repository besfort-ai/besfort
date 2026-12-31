// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package azure

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/besfort-ai/besfort/internal/rules"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

// TrafficArgs is the traffic that somebody asks about. A FortiGate has the same, and the interfaces.
type TrafficArgs struct {
	Device        string `json:"device,omitempty" jsonschema:"Name of the device, as list_devices gives it. Leave out when there is only one."`
	SourceIP      string `json:"source_ip" jsonschema:"The IP address that begins the connection."`
	DestinationIP string `json:"destination_ip" jsonschema:"The IP address that it goes to. Both must be IPv4, or both IPv6."`
	Port          int    `json:"port" jsonschema:"The port that it goes to, such as 443. Needed for tcp and udp. Leave it out for icmp."`
	Protocol      string `json:"protocol,omitempty" jsonschema:"tcp or udp. Default tcp. A FortiGate and an OPNsense also take icmp, for ping (an ICMP echo request)."`
}

// Decision is what the security groups say about some traffic.
type Decision struct {
	Device string `json:"device"`
	// Result is Allow, Deny or "not known".
	Result      string   `json:"result"`
	Source      *Machine `json:"source,omitempty"`
	Destination *Machine `json:"destination,omitempty"`
	Groups      []Stage  `json:"security_groups"`
	Note        string   `json:"decision_note"`
}

// Machine is a network card that has one of the two addresses.
type Machine struct {
	Machine string `json:"machine,omitempty"`
	Card    string `json:"network_card"`
	Subnet  string `json:"subnet,omitempty"`
	Private string `json:"private_address"`
	Public  string `json:"public_address,omitempty"`
}

// Stage is one security group on the way, with its rule that decides.
type Stage struct {
	GroupName
	At        string `json:"at"` // subnet or network card
	Direction string `json:"direction"`
	Result    string `json:"result"`
	// Rule is the one that decides, when none of Before fits.
	Rule       *Rule      `json:"rule,omitempty"`
	Before     []nearRule `json:"may_come_first,omitempty"`
	MoreBefore int        `json:"more_may_come_first,omitempty"`
	Near       []nearRule `json:"nearly,omitempty"`
}

// nearRule is another rule that somebody should know about, and why.
type nearRule struct {
	Name     string   `json:"name"`
	Priority int      `json:"priority"`
	Access   string   `json:"access"`
	Unsure   []string `json:"unsure,omitempty"` // what nobody can tell from here
	Why      string   `json:"why,omitempty"`
}

const (
	shownBefore = 20
	shownNear   = 5
	allow, deny = "Allow", "Deny"
)

// hostAddress is the one that Azure has on every machine. Its health probes come from there.
var hostAddress = netip.MustParseAddr("168.63.129.16")

// platform are the addresses of Azure's own services for a machine. The relay never says that a group decides about them.
var platform = []netip.Addr{hostAddress, netip.MustParseAddr("169.254.169.254")}

type traffic struct {
	from, to netip.Addr
	port     int
	protocol string
	unsure   bool // it arrives with another address of the sender than from, or the network card may be another one
}

func (a TrafficArgs) traffic() (p traffic, err error) {
	var errs [2]error
	for i, x := range []struct {
		field, text string
		ip          *netip.Addr
	}{{"source_ip", a.SourceIP, &p.from}, {"destination_ip", a.DestinationIP, &p.to}} {
		ip, err := netip.ParseAddr(x.text)
		if err != nil || ip.Zone() != "" {
			errs[i] = fmt.Errorf("%s must be one IP address, such as 192.0.2.10 or 2001:db8::10, not a name or a network", x.field)
		}
		*x.ip = ip.Unmap()
	}
	p.port, p.protocol = a.Port, strings.ToUpper(a.Protocol)
	if p.protocol == "" {
		p.protocol = "TCP"
	}
	err = errors.Join(errs[:]...)
	switch {
	case err != nil:
	case p.from.Is4() != p.to.Is4():
		err = errors.New("source_ip and destination_ip must both be IPv4 or both be IPv6")
	case a.Port < 1 || a.Port > 65535:
		err = errors.New("port must be a number from 1 to 65535")
	case p.protocol != "TCP" && p.protocol != "UDP":
		err = errors.New("protocol must be tcp or udp")
	default:
		return p, nil
	}
	return p, &sdk.ArgError{Err: err}
}

// nic is a network card with one of the two addresses.
type nic struct {
	f       *fronts
	one     oneCard
	private netip.Addr
	public  *publicAddress
	net     *network
	subnet  string
	groups  []InFront
	wrong   string // why nobody knows the groups
}

func (e *nic) machine() *Machine {
	if e == nil {
		return nil
	}
	m := &Machine{Card: e.one.card.ID, Subnet: e.subnet, Private: e.private.String()}
	if e.public != nil {
		m.Public = e.public.address().String()
	}
	if vm := e.one.card.Properties.Machine; vm != nil {
		if id := ownerRE.FindString(vm.ID + "/"); len(id) <= longestID {
			m.Machine = strings.TrimSuffix(id, "/")
		}
	}
	return m
}

// service says that this is the network card of a private endpoint or a private link service.
func (e *nic) service() bool {
	return e.one.card.Properties.Private != nil || e.one.card.Properties.Link != nil
}

func (e *nic) settled() bool { return strings.EqualFold(e.one.card.Properties.State, "Succeeded") }

// has says that this is a public address of the subscription, whatever uses it.
func (f *fronts) has(ip netip.Addr) bool {
	return slices.ContainsFunc(f.public, func(a publicAddress) bool { return a.address() == ip })
}

func (a publicAddress) address() netip.Addr {
	ip, err := netip.ParseAddr(a.Properties.Address)
	if err != nil || ip.Zone() != "" {
		return netip.Addr{}
	}
	return ip.Unmap()
}

// ends are the network cards of a subscription with this address, their own or a public one.
func (f *fronts) ends(ip netip.Addr) (out []*nic) {
	for id, one := range f.cards {
		private, err := netip.ParseAddr(one.config.Properties.Private)
		if private = private.Unmap(); err != nil {
			continue
		}
		e := &nic{f: f, one: one, private: private}
		for i, a := range f.public {
			if a.Properties.UsedBy != nil && strings.EqualFold(a.Properties.UsedBy.ID, id) && a.address().IsValid() {
				if e.public = &f.public[i]; a.address() == ip {
					break
				}
			}
		}
		if private != ip && (e.public == nil || e.public.address() != ip) {
			continue
		}
		e.subnet, e.groups, e.wrong = f.before(one)
		vnet, _, _ := strings.Cut(strings.ToLower(e.subnet), "/subnets/")
		if e.net = f.nets[vnet]; e.net == nil && e.wrong == "" {
			e.wrong = "The virtual network of a network card is not in the list of its subscription. "
		}
		out = append(out, e)
	}
	return out
}

// Decide says which rules of the security groups decide about some traffic.
func (c *Connector) Decide(ctx context.Context, a TrafficArgs) (*Decision, error) {
	p, err := a.traffic()
	if err != nil {
		return nil, err
	}
	cl, err := c.client(ctx, a.Device)
	if err != nil {
		return nil, err
	}
	q := &question{c: cl}
	subscriptions, token, err := q.subscriptions(ctx)
	if err != nil {
		return nil, err
	}
	var doubts, notes []string
	doubt := func(text string) {
		if !slices.Contains(doubts, text) {
			doubts = append(doubts, text)
		}
	}
	var sources, destinations []*nic
	unread, ownSource, ownDestination := 0, false, false // own: a public address of a subscription that the relay reads
	for _, s := range subscriptions {
		if !s.Used {
			unread++
			continue
		}
		f, err := q.everything(ctx, token.app, s.ID)
		switch {
		case err == nil:
			sources, destinations = append(sources, f.ends(p.from)...), append(destinations, f.ends(p.to)...)
			ownSource, ownDestination = ownSource || f.has(p.from), ownDestination || f.has(p.to)
		case q.stays(ctx, err):
			unread++
		default:
			return nil, err
		}
	}
	sources, destinations = together(sources, destinations)
	if len(sources) > 1 || len(destinations) > 1 {
		return nil, &sdk.ArgError{Err: errors.New("several network cards in Azure have one of these addresses, so nobody knows which one is meant. The public address of the machine says it, if it has one")}
	}
	if len(sources)+len(destinations) == 0 {
		text := "no network card in the subscriptions that the relay reads has one of these addresses. A load balancer, a gateway or a database service can have it, and the relay doesn't look behind those"
		if unread > 0 {
			text += fmt.Sprintf(". It could not read %d subscriptions: get_device_status says why", unread)
		}
		return nil, &sdk.ArgError{Err: errors.New(text)}
	}
	d := &Decision{Device: cl.name, Groups: []Stage{}}
	var from, to *nic
	if len(sources) == 1 {
		from = sources[0]
	}
	if len(destinations) == 1 {
		to = destinations[0]
	}
	if from != nil && to != nil && strings.EqualFold(from.one.card.ID, to.one.card.ID) {
		return nil, &sdk.ArgError{Err: errors.New("source_ip and destination_ip belong to the same network card, so this is one machine that connects to itself. The relay doesn't answer that from the security groups. Ask with the address of another machine")}
	}
	d.Source, d.Destination = from.machine(), to.machine()
	if unread > 0 && (from == nil || to == nil) {
		doubt(fmt.Sprintf("The relay could not read %d subscriptions, and one of the two addresses may belong to a machine there.", unread))
	}
	// Two networks that are not connected can have the same addresses. Then the card can be another one than the person means.
	var otherFrom, otherTo bool
	if from != nil && to != nil && from.net != nil && to.net != nil && !from.net.joined(to.net) {
		otherFrom = p.from == from.private && to.net.near(p.from) != rules.No
		otherTo = p.to == to.private && from.net.near(p.to) != rules.No
		if otherFrom || otherTo {
			doubt("The two network cards are in virtual networks that are not connected for sure, and an address can be there more than once. So one of them can be another machine than the one that is meant.")
		} else {
			notes = append(notes, "The two network cards are in virtual networks that are not connected directly. The relay doesn't know whether there is another way between them.")
		}
	}
	if from != nil {
		out := p
		out.from, out.unsure = from.private, otherFrom
		if slices.Contains(platform, p.to) {
			out.unsure = true
			doubt("destination_ip belongs to Azure's own services for a machine, such as DNS. The relay can't tell whether a security group counts for them.")
		}
		d.Groups = append(d.Groups, from.pass(out, "Outbound", doubt)...)
	}
	closed := false // the relay takes it as closed for the internet, because there is no group
	switch {
	case to != nil:
		in := p
		in.to, in.unsure = to.private, otherTo
		switch {
		case from != nil && p.from == from.private && p.to != to.private:
			in.unsure = true
			doubt("The connection goes to a public address, so it doesn't arrive with source_ip, but with a public address of the sender. Ask with that one, too.")
		case ownSource && p.to == to.private:
			in.unsure = true
			doubt("source_ip is a public address in Azure, and destination_ip a private one. Inside of Azure, a machine arrives with its private address. So ask with that one.")
		}
		closed = !in.unsure && to.closed(p.from)
		if from == nil && to.public == nil && to.net != nil && to.net.outside(p.from) == rules.Yes {
			notes = append(notes, "The relay sees no public address for destination_ip. So this only says what the security groups let through, not that somebody on the internet gets there.")
		}
		d.Groups = append(d.Groups, to.pass(in, "Inbound", doubt)...)
	case slices.Contains(platform, p.to): // said above
	case ownDestination:
		doubt("destination_ip is a public address in Azure that no network card has. A load balancer or a gateway can have it, and the relay doesn't look behind those.")
	case from.net != nil && from.net.outside(p.to) == rules.Yes:
		notes = append(notes, "destination_ip is outside of what the relay reads, so this is only about the way out.")
	default:
		doubt("No network card that the relay reads has destination_ip. So nobody knows what lets the connection in there.")
	}
	if from == nil {
		near := rules.No
		if to.net != nil {
			near = to.net.near(p.from)
		}
		switch {
		case near == rules.CantTell && p.from.IsPrivate():
			doubt("source_ip can lie in a virtual network, and no network card that the relay reads has it. So nobody knows whether something keeps the connection from leaving there.")
		case near == rules.Yes:
			doubt("source_ip lies in a virtual network, but no network card that the relay reads has it. So nobody knows whether something keeps the connection from leaving there.")
		default:
			notes = append(notes, "No network card that the relay reads has source_ip, so this is only about the way in.")
		}
	}
	denied, open := false, true // open: every group on the way allows it for sure
	for _, s := range d.Groups {
		denied, open = denied || s.Result == deny, open && s.Result == allow
		if s.Result == notKnown && len(s.Before) > 0 {
			doubt("In one group, a rule in may_come_first can decide otherwise: unsure says what nobody can tell from here.")
		}
	}
	switch {
	case denied || closed:
		d.Result = deny
	case len(doubts) > 0 || !open:
		d.Result = notKnown
	default:
		d.Result = allow
	}
	if closed {
		notes = append(notes, "No security group stands in front of the destination, and its public address is of the kind Standard. The relay takes that as closed for the internet.")
	}
	d.Note = strings.Join(slices.Concat(doubts, notes, []string{
		"All groups on the way have to allow it: first the one of the network card and then of the subnet of the sender, then the one of the subnet and of the network card of the destination. In each group, the first rule that fits decides.",
		"The relay does not read routes as such, rules of Azure Virtual Network Manager, which come before all groups, an Azure Firewall, or the firewall on the machine itself.",
	}), " ")
	return d, ctx.Err()
}

// together keeps the cards in a virtual network that has both ends, when an address is there more than once.
func together(from, to []*nic) (a, b []*nic) {
	if len(from) <= 1 && len(to) <= 1 {
		return from, to
	}
	shares := func(all []*nic) func(*nic) bool {
		return func(e *nic) bool {
			return !slices.ContainsFunc(all, func(o *nic) bool { return e.net != nil && o.net == e.net })
		}
	}
	a, b = slices.DeleteFunc(slices.Clone(from), shares(to)), slices.DeleteFunc(slices.Clone(to), shares(from))
	if len(a) == 1 && len(b) == 1 {
		return a, b
	}
	return from, to
}

// closed says that nothing gets in from the internet, because there is no group.
func (e *nic) closed(from netip.Addr) bool {
	return len(e.groups) == 0 && e.wrong == "" && e.settled() && !e.service() && e.net.outside(from) == rules.Yes && e.public != nil && e.public.SKU.Name == "Standard"
}

// pass asks each group in front of a network card, in the order in which Azure does. Inbound, the one of the subnet is the first.
func (e *nic) pass(p traffic, direction string, doubt func(string)) (out []Stage) {
	if e.wrong != "" {
		doubt(e.wrong + "So the relay doesn't know which security groups stand in front of it.")
		return nil
	}
	unsure := p.unsure
	if e.service() {
		unsure = true
		doubt("One of the network cards belongs to a private endpoint or a private link service. By default, Azure doesn't apply the security groups of the subnet to those.")
	}
	if !e.settled() {
		unsure = true
		doubt("Azure doesn't say that the last change of a network card has succeeded.")
	}
	in := direction == "Inbound"
	if in && len(e.groups) == 0 && e.net.outside(p.from) != rules.No && !e.closed(p.from) {
		doubt("No security group stands in front of the destination. For traffic from the internet, the relay knows only for a public address of the kind Standard what that means.")
	}
	groups := slices.Clone(e.groups)
	if !in {
		slices.Reverse(groups)
	}
	for _, one := range groups {
		i := slices.IndexFunc(e.f.read, func(g securityGroup) bool { return strings.EqualFold(g.ID, one.ID) })
		g, wrong := e.f.read[i].read(e.f.apps)
		if wrong != "" {
			doubt("The relay can't read one of the security groups on the way: " + wrong + ".")
			continue
		}
		if g.unsure {
			doubt("Azure doesn't say that the last change of a security group on the way has succeeded.")
		}
		s := Stage{GroupName: g.GroupName, At: one.At, Direction: direction}
		s.walk(g.rules, p, e, in)
		if s.Result == notKnown {
			for _, ip := range []netip.Addr{p.from, p.to} {
				if e.net.near(ip) == rules.CantTell {
					doubt(e.net.why)
				}
			}
		}
		if unsure || g.unsure { // so a Deny isn't sure either
			s.Result = notKnown
		}
		out = append(out, s)
	}
	return out
}

// walk looks at the rules in the order in which Azure does.
func (s *Stage) walk(all []*rule, p traffic, e *nic, in bool) {
	accesses := map[string]bool{}
	var later, near []nearRule
	for _, r := range all {
		if r.Direction != s.Direction {
			continue
		}
		var misses, unsure []string
		for _, q := range []struct {
			name string
			fits rules.Answer
		}{
			{"protocol", r.isFor(p.protocol)}, {"sources", e.any(r, "sources", r.from, p.from, !in)}, {"source_ports", r.fromAnyPort()},
			{"destinations", e.any(r, "destinations", r.to, p.to, in)}, {"destination_ports", r.opens(p.port)},
			{"state", known(!r.unsure)}, {"place", known(!r.tied)},
		} {
			switch q.fits {
			case rules.No:
				misses = append(misses, q.name)
			case rules.CantTell:
				unsure = append(unsure, q.name)
			}
		}
		n := nearRule{Name: r.Name, Priority: r.Priority, Access: r.Access, Unsure: unsure}
		switch {
		case len(misses) == 1 && len(unsure) == 0:
			if n.Why = "everything fits but " + misses[0]; !r.Default {
				near = append(near, n)
			}
		case len(misses) > 0:
		case s.Rule != nil:
			if len(unsure) == 0 && r.Access != s.Rule.Access && !r.Default {
				n.Why = "it fits, but the rule that decides comes before it"
				later = append(later, n)
			}
		case len(unsure) > 0:
			accesses[r.Access] = true
			if len(s.Before) < shownBefore {
				s.Before = append(s.Before, n)
			} else {
				s.MoreBefore++
			}
		default:
			accesses[r.Access], s.Rule = true, &r.Rule
		}
	}
	near = append(later, near...)
	s.Near = near[:min(len(near), shownNear)]
	s.Result = notKnown
	if len(accesses) == 1 && s.Rule != nil { // each group ends with a rule of Azure that fits everything
		s.Result = s.Rule.Access
	}
}

func known(sure bool) rules.Answer {
	if sure {
		return rules.Yes
	}
	return rules.CantTell
}

func (r *rule) isFor(protocol string) rules.Answer {
	switch {
	case r.Protocol == notKnown:
		return rules.CantTell
	case r.Protocol == every, strings.EqualFold(r.Protocol, protocol):
		return rules.Yes
	}
	return rules.No
}

// fromAnyPort is about the port of the sender, that nobody asked about.
func (r *rule) fromAnyPort() rules.Answer {
	return known(!slices.Contains(r.unread, "source_ports") && everyPort(r.fromPorts))
}

func (r *rule) opens(port int) rules.Answer {
	switch {
	case r.portsUnread, slices.Contains(r.unread, "destination_ports"):
		return rules.CantTell
	case slices.ContainsFunc(r.toPorts, func(p rules.Ports) bool { return p.From <= port && port <= p.To }):
		return rules.Yes
	}
	return rules.No
}

// any says whether an address is one of these. own: it is the one of this network card.
func (e *nic) any(r *rule, field string, all []address, ip netip.Addr, own bool) rules.Answer {
	if slices.Contains(r.unread, field) {
		return rules.CantTell
	}
	out := rules.No
	for _, a := range all {
		out = max(out, e.is(a, ip, own))
	}
	return out
}

func (e *nic) is(a address, ip netip.Addr, own bool) rules.Answer {
	switch {
	case !a.known:
		return rules.CantTell
	case a.name == every:
		return rules.Yes
	case a.name == "0.0.0.0/0" && ip.Is6(): // the relay can't tell whether that means IPv6, too
		return rules.CantTell
	case a.net.IsValid():
		if a.net.Contains(ip) {
			return rules.Yes
		}
		return rules.No
	case a.name == nearby:
		return e.net.near(ip)
	case a.name == internet:
		return e.net.outside(ip)
	case a.name == "azureloadbalancer" && ip.Is4():
		if ip == hostAddress {
			return rules.Yes
		}
		return rules.No
	case strings.HasPrefix(a.name, "/subscriptions/"): // an application security group. Only network cards are in one
		card := e
		if !own {
			// Another network can have the same address, and is no part of this.
			other := slices.DeleteFunc(e.f.ends(ip), func(o *nic) bool { return !e.net.joined(o.net) })
			switch {
			case len(other) == 0 && e.net.near(ip) == rules.No:
				return rules.No
			case len(other) != 1 || other[0].private != ip:
				return rules.CantTell
			default:
				card = other[0]
			}
		}
		if slices.ContainsFunc(card.one.config.Properties.Apps, func(g resource) bool { return strings.EqualFold(g.ID, a.name) }) {
			return rules.Yes
		}
		return rules.No
	}
	return rules.CantTell // the addresses of another service tag change every week
}

// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/besfort-ai/besfort/internal/guard"
	"github.com/besfort-ai/besfort/internal/nextcall"
	"github.com/besfort-ai/besfort/internal/rules"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

// TrafficArgs is the traffic that somebody asks about.
type TrafficArgs struct {
	Device        string `json:"device,omitempty" jsonschema:"Name of the device, as list_devices gives it. Leave out when there is only one."`
	SourceIP      string `json:"source_ip" jsonschema:"The IP address that begins the connection."`
	DestinationIP string `json:"destination_ip" jsonschema:"The IP address that it goes to. Both must be IPv4, or both IPv6."`
	Port          int    `json:"port,omitempty" jsonschema:"The port that it goes to, such as 443. Needed for tcp and udp. Leave it out for icmp."`
	Protocol      string `json:"protocol,omitempty" jsonschema:"tcp or udp. Default tcp. A FortiGate and an OPNsense also take icmp, for ping (an ICMP echo request)."`
	From          string `json:"from_interface,omitempty" jsonschema:"The interface or zone on which it comes in. Leave out when source_ip is in the network of an interface, and for an address from the internet: the relay then takes the interface of the firewall's own route back to it."`
	To            string `json:"to_interface,omitempty" jsonschema:"The interface or zone on which it goes out. Leave out when destination_ip is in the network of an interface, and for every other IPv4 address behind a FortiGate: the relay then asks it for its route. Otherwise name the interface that leads there, also for the internet. For an address behind a VPN of an OPNsense, take the tunnel if list_interfaces shows one, else IPsec, OpenVPN or WireGuard."`
}

// Decision is what the rules say about some traffic.
type Decision struct {
	VersionNote string `json:"version_note,omitempty"`
	Device      string `json:"device"`
	From        string `json:"from_interface"`
	To          string `json:"to_interface"`
	// Result is the action that the traffic gets by the rules, or "not known".
	Result string `json:"result"`
	// Rule is the first one that fits for sure. nil means that none does.
	Rule  *Policy `json:"rule,omitempty"`
	Place int     `json:"place,omitempty"`
	// Before are the rules above it that may fit. If one does, it decides.
	Before     []nearRule `json:"may_come_first,omitempty"`
	MoreBefore int        `json:"more_may_come_first,omitempty"`
	Near       []nearRule `json:"nearly,omitempty"`
	// Virtual are the rules that name the virtual IP that has destination_ip outside.
	Virtual     []virtualRule `json:"virtual_ip_rules,omitempty"`
	MoreVirtual int           `json:"more_virtual_ip_rules,omitempty"`
	Checked     int           `json:"rules_checked"`
	can         []int         // the numbers of all rules that can be the one that decides
	guessed     bool          // From is only where the FortiGate's own route back to the source leads
	Note        string        `json:"decision_note"`
}

// nearRule is another rule that somebody should know about, and why.
type nearRule struct {
	ID     *int   `json:"id,omitempty"`
	Name   string `json:"name,omitempty"`
	Place  int    `json:"place"`
	Action string `json:"action"`
	// Unsure is what nobody can tell from here.
	Unsure []string `json:"unsure,omitempty"`
	Why    string   `json:"why,omitempty"`
}

// virtualRule is a rule that can let the traffic in through a virtual IP, and where that leads.
type virtualRule struct {
	nearRule
	VirtualIP   string   `json:"virtual_ip"`
	Inside      []string `json:"inside,omitempty"`
	MoreInside  int      `json:"more_inside,omitempty"`
	InsidePorts string   `json:"inside_ports,omitempty"`
}

const (
	notKnown    = "not known"
	shownBefore = 20
	shownNear   = 5
	shownInside = 10
)

const ping = "icmp" // an echo request

func (a TrafficArgs) protocol() string { return cmp.Or(strings.ToLower(a.Protocol), "tcp") }

func (a TrafficArgs) check(h *guard.Hide) (from, to netip.Addr, err error) {
	from, err1 := oneAddress("source_ip", a.SourceIP, h)
	to, err2 := oneAddress("destination_ip", a.DestinationIP, h)
	switch {
	case err1 != nil || err2 != nil:
		return from, to, errors.Join(err1, err2)
	case !from.IsValid() || !to.IsValid():
		err = errors.New("source_ip and destination_ip are both needed")
	case from.Is4() != to.Is4():
		err = errors.New("source_ip and destination_ip must both be IPv4 or both be IPv6")
	case !slices.Contains([]string{"tcp", "udp", ping}, a.protocol()):
		err = errors.New("protocol must be tcp or udp, or icmp for ping")
	case a.protocol() == ping && a.Port != 0:
		err = errors.New("ping has no port, so leave out port with the protocol icmp")
	case a.protocol() != ping && (a.Port < 1 || a.Port > 65535):
		err = errors.New("port must be a number from 1 to 65535")
	default:
		return from, to, nil
	}
	return from, to, &sdk.ArgError{Err: err}
}

// Decide says which rule decides about some traffic, as far as the relay can know it.
func (c *Client) Decide(ctx context.Context, a TrafficArgs) (*Decision, error) {
	if _, _, err := a.check(c.shown(ctx)); err != nil {
		return nil, err
	}
	all, err := c.Policies(ctx)
	if err != nil {
		return nil, err
	}
	return c.decide(ctx, a, all)
}

// knowsKey is for the function that says which fields the relay knows, see WouldAllow.
type knowsKey struct{}

// holdsLess says for WouldAllow whether something is in a field of this object that the relay doesn't know. Then the object can hold less
// than it seems, and nobody can be sure that it fits. Elsewhere the answer is no.
func holdsLess(ctx context.Context, path string, all map[string]any) bool {
	knows, _ := ctx.Value(knowsKey{}).(func(path, field string) bool)
	if knows == nil {
		return false
	}
	for field, v := range all {
		if !knows(path, field) && filled(v) {
			return true
		}
	}
	return false
}

// WouldAllow says whether the rules of the FortiGate would let some traffic through if it had these objects: yes, no, or what nobody can
// tell. They are by the path that they come from, in the words of FortiOS and in their order, as version sends them. The rules
// have to be among them. What isn't there is read from the FortiGate. knows says which fields of the objects the relay knows. With yes come the numbers of the rules that can be the
// one that lets it through. A change that could take the relay its own way depends on this answer, so where the route back leads is not
// enough to know the way in.
func (c *Client) WouldAllow(ctx context.Context, a TrafficArgs, with map[string][]map[string]any, version string, knows func(path, field string) bool) (answer rules.Answer, by []int, err error) {
	b, err := json.Marshal(with[PathPolicies])
	if err != nil {
		return rules.CantTell, nil, err
	}
	var raw []entry[rawPolicy]
	if err := json.Unmarshal(b, &raw); err != nil {
		return rules.CantTell, nil, err
	}
	instead := map[string][]byte{}
	for path, all := range with {
		if instead[path], err = json.Marshal(all); err != nil {
			return rules.CantTell, nil, err
		}
	}
	ctx = context.WithValue(context.WithValue(ctx, insteadKey{}, instead), knowsKey{}, knows)
	d, err := c.decide(ctx, a, policiesOf(raw, version))
	switch {
	case err != nil:
		return rules.CantTell, nil, err
	case d.guessed:
		return rules.CantTell, nil, nil
	case d.Result == actionName("accept"):
		return rules.Yes, d.can, nil
	case d.Result == actionName("deny"):
		return rules.No, nil, nil
	}
	return rules.CantTell, nil, nil
}

// decide is Decide with these rules.
func (c *Client) decide(ctx context.Context, a TrafficArgs, all []Policy) (*Decision, error) {
	h := c.shown(ctx)
	from, to, err := a.check(h)
	if err != nil {
		return nil, err
	}
	var doubts []string // why the rules alone don't say what happens
	unread := func(what string, err error) error {
		if doubt := "The relay could not read " + what + "."; err != nil && !slices.Contains(doubts, doubt) {
			doubts = append(doubts, doubt)
		}
		return ctx.Err()
	}
	net, err := c.network(ctx, unread)
	if err != nil {
		return nil, err
	}
	d := &Decision{Device: c.name, From: net.named(h, a.From), To: net.named(h, a.To)}
	var assumed []string
	asked := false // the FortiGate for its route to destination_ip
	for _, x := range []struct {
		field, address string
		ip             netip.Addr
		name           *string
	}{{"from_interface", "source_ip", from, &d.From}, {"to_interface", "destination_ip", to, &d.To}} {
		if certain(*x.name) {
			continue
		}
		if *x.name, err = net.behind(x.ip); errors.Is(err, errBehindNone) && x.field == "to_interface" && hasRoute(x.ip) {
			leads, why := c.route(ctx, x.ip, net)
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if why != nil {
				return nil, &sdk.ArgError{Err: fmt.Errorf("to_interface is needed: %w, and %w. list_interfaces shows the interfaces", err, why)}
			}
			*x.name = leads
			assumed = append(assumed, "to_interface was not given, and no interface has destination_ip in its network. So the relay asked the FortiGate for its route to destination_ip, and to_interface is where that one leads now. A policy route, a rule of the SD-WAN or a second route that is as good can lead another way: if you know of one, ask again with the right interface.")
			if net.otherZone(leads) {
				doubts = append(doubts, "The route leads to a member of a zone of SD-WAN, and another such zone has members too. A rule of the SD-WAN can choose one of those. Name the interface or the zone in to_interface to see what the rules say about it.")
			}
			asked = true
			continue
		}
		if err != nil && x.field == "from_interface" {
			if *x.name, err = c.wayBack(ctx, x.ip, net, err); err != nil {
				return nil, err
			}
			assumed = append(assumed, "from_interface was not given, and no interface has source_ip in its network. So the relay asked the FortiGate for its route back to source_ip, and from_interface is where that one leads now. Traffic can come in on another interface than that, for example with a policy route: if you know of one, ask again with the right interface.")
			d.guessed = true
			continue
		}
		if err != nil {
			return nil, &sdk.ArgError{Err: fmt.Errorf("%s is needed: %w. The relay does not read the routes. list_interfaces shows the interfaces; for an address behind a VPN, take the tunnel if it is there, otherwise and for the internet, the one that leads there", x.field, err)}
		}
		assumed = append(assumed, fmt.Sprintf("%s was not given, so the relay took the interface that has %s in its network. If a route leads another way, ask again with the right one.", x.field, x.address))
	}
	ask, notes, err := c.questions(ctx, all, PolicyArgs{From: d.From, To: d.To, SourceIP: a.SourceIP, DestinationIP: a.DestinationIP}, &net)
	if err != nil {
		return nil, err
	}
	services, err := c.Services(ctx)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		notes = append(notes, "The relay could not read the services, so more rules than usual can be unsure.")
	}
	ask = append(ask, opens(services, a, to.Is6(), err == nil))

	var settings struct {
		Mode string `json:"ngfw-mode"`
	}
	_, err = c.get(ctx, PathSettings, &settings)
	switch {
	case ctx.Err() != nil:
		return nil, ctx.Err()
	case err != nil:
		doubts = append(doubts, "The relay could not read whether the FortiGate works with rules by application (NGFW mode). The reason: "+err.Error()+".")
	case settings.Mode != "profile-based":
		doubts = append(doubts, "The FortiGate works with rules by application (NGFW mode), or does not say that it doesn't. Then rules that the relay does not read decide too.")
	}
	if net.owns(to) {
		doubts = append(doubts, "destination_ip is an address of the FortiGate itself. About traffic to it, these rules decide only when a virtual IP leads on from there.")
	}
	if net.owns(from) {
		doubts = append(doubts, "source_ip is an address of the FortiGate itself. These rules do not decide about what it sends itself.")
	}
	if to.IsMulticast() || net.broadcast(to) {
		doubts = append(doubts, "destination_ip is for many devices at once. These rules do not decide about multicast and broadcast.")
	}
	if len(all) == 0 {
		doubts = append(doubts, "The FortiGate sent no rules at all. The key may lack the right to read them.")
	}
	for i := range all {
		p := &all[i]
		back := func(names []string, side string) bool { return net.leads(names, net.with(side), false) != no }
		if p.Enabled && p.Action == "ipsec" && p.inbound && back(p.To, d.From) && back(p.From, d.To) {
			doubts = append(doubts, "A rule with the action ipsec can let traffic in through its VPN in the other direction too.")
			break
		}
	}
	why, virtual, forwards, err := c.outside(ctx, net, d.From, to)
	if err != nil {
		return nil, err
	}
	if why != "" {
		doubts = append(doubts, why)
	}
	if len(virtual) == 0 && net.together(d.From, d.To) { // through a virtual IP it can leave somewhere else
		doubts = append(doubts, "Both sides are the same interface or zone. Such traffic can pass without a rule.")
	}
	ask = append(ask, conditions(time.Now())...)
	doubts = append(doubts, c.walk(d, all, ask, a.protocol() == "tcp")...)
	if len(doubts) > 0 {
		d.Result = notKnown
	}
	for _, v := range virtual {
		d.through(v, net, forwards, all, ask, a, to, services)
	}
	if len(d.Virtual) > 0 {
		doubts = append(doubts, "virtual_ip_rules has the enabled rules that name the virtual IP and can fit, in their order, each with the address inside. That doesn't say which one decides. "+
			"With to_interface in unsure, the rule may lead to another interface than the one of the address inside, and with virtual_ip, the rule may not be able to use this virtual IP, for example because that one is set for another interface.")
	}
	if d.MoreVirtual > 0 {
		doubts = append(doubts, fmt.Sprintf("%d more such rules come after these.", d.MoreVirtual))
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var first []string
	if d.Result == notKnown {
		first = []string{"Not known: the relay can't say what happens to this traffic."}
	}
	if a.protocol() == ping {
		notes = append(notes, "This is about ping, an ICMP echo request. Whether the other end answers is not in the rules.")
	}
	unseen := "routes, policy routes"
	switch {
	case asked:
		unseen = "policy routes"
	case d.guessed:
		unseen = "other routes, policy routes"
	}
	d.Note = strings.Join(slices.Concat(first, assumed, []string{d.says(len(doubts) > 0)}, doubts, notes, []string{
		"This is what the rules say, not what the FortiGate did. The relay does not see " + unseen + ", central NAT or DoS rules, and a security profile can still stop what a rule allows. It takes the schedule always as FortiOS brings it along.",
	}), " ")
	c.mu.Lock()
	d.VersionNote = VersionNote(c.version)
	c.mu.Unlock()
	return d, nil
}

// walk looks at the rules in the order of the FortiGate. doubts are why the action of one that fits doesn't say what
// happens.
func (c *Client) walk(d *Decision, all []Policy, ask []question, tcp bool) (doubts []string) {
	var later, near []nearRule   // a rule that would fit if it came first says more than one for something else
	actions := map[string]bool{} // what can happen to the traffic
	may := func(p *Policy) {
		doubt := ""
		switch {
		case p.toProxy && tcp:
			doubt = "A rule that can fit hands web traffic to the web proxy of the FortiGate, and the proxy has rules of its own."
		case p.Action == "ipsec" && !p.outbound:
			doubt = "A rule that can fit has the action ipsec, but lets nothing into its VPN from this side."
		}
		if doubt != "" && !slices.Contains(doubts, doubt) {
			doubts = append(doubts, doubt)
		}
		actions[p.does()] = true
		d.can = append(d.can, p.ID)
	}
	for i := range all {
		p := all[i]
		if !p.Enabled {
			continue
		}
		d.Checked++
		var misses, unsure []string
		for _, q := range ask {
			switch q.fits(&p) {
			case no:
				misses = append(misses, q.name)
			case cantTell:
				unsure = append(unsure, q.name)
			}
		}
		r := nearRule{ID: known(p.ID, "policyid", p.NotSent), Name: p.Name, Place: i + 1, Action: p.does(), Unsure: unsure}
		switch {
		case len(misses) == 1 && len(unsure) == 0:
			r.Why = "everything fits but " + misses[0]
			near = append(near, r)
		case len(misses) > 0:
		case d.Rule != nil:
			if len(unsure) == 0 && r.Action != d.Rule.does() {
				r.Why = "it fits, but stands further down"
				later = append(later, r)
			}
		case len(unsure) > 0:
			may(&p)
			if len(d.Before) < shownBefore {
				d.Before = append(d.Before, r)
			} else {
				d.MoreBefore++
			}
		default:
			may(&p)
			d.Rule, d.Place = &p, i+1
		}
	}
	d.Near = append(later, near...)
	d.Near = d.Near[:min(len(d.Near), shownNear)]
	if d.Rule == nil {
		actions["deny"] = true // what no rule allows, the FortiGate blocks
	}
	d.Result = notKnown
	for action := range actions {
		if len(actions) == 1 && action != unknownAction {
			d.Result = action
		}
	}
	return doubts
}

// does is the action of the rule, or unknownAction.
func (p *Policy) does() string {
	if p.missing([]string{"action"}) {
		return unknownAction
	}
	return actionName(p.Action)
}

// says is what the rules say, in a few words. doubt means that something besides the rules can decide. Then it doesn't say
// what happens to the traffic, not even when no rule fits. The reasons have to follow.
func (d *Decision) says(doubt bool) string {
	const unsure = " unsure says what nobody can tell from here."
	var says string
	switch {
	case d.Rule == nil && d.Before == nil && !doubt:
		return "No rule fits, and what no rule allows, the FortiGate blocks."
	case d.Rule == nil && d.Before == nil:
		says = "No rule in the list fits what was asked."
	case d.Rule == nil:
		says = "No rule in the list fits for sure. One in may_come_first can fit:" + unsure
	case doubt:
		says = "By its settings, rule is the first enabled one that fits."
	case d.Before == nil:
		says = "This is the first enabled rule that fits in everything."
	default:
		says = "This is the first enabled rule that fits for sure."
	}
	if d.Rule != nil && d.Rule.does() == unknownAction {
		says += " What its action does is not known."
	}
	if d.Rule != nil && d.Before != nil {
		says += " One in may_come_first can fit too, and then that one comes first:" + unsure
	}
	switch {
	case doubt:
		says += " But the rules alone don't decide here."
	case d.Before != nil && d.Result != notKnown:
		says += " The result is the same either way."
	case d.Rule == nil:
		says += " If none does, the FortiGate blocks the traffic."
	}
	return says
}

// conditions are what else has to be true for a rule to apply.
func conditions(now time.Time) []question {
	return []question{
		{"status", func(p *Policy) answer {
			if p.missing([]string{"status"}) {
				return cantTell
			}
			return yes
		}},
		{"schedule", func(p *Policy) answer {
			if p.missing([]string{"schedule"}) || p.Schedule != "always" {
				return cantTell
			}
			return yes
		}},
		{"expires", func(p *Policy) answer {
			switch {
			case p.Expires == "" && !p.missing([]string{"policy-expiry"}):
				return yes
			case p.ends.IsZero():
				return cantTell
			case now.Before(p.ends):
				return yes
			}
			return no
		}},
		{"users", func(p *Policy) answer {
			if len(p.Users) > 0 || p.missing([]string{"users", "groups", "fsso-groups"}) {
				return cantTell
			}
			return yes
		}},
		{"other_limits", func(p *Policy) answer {
			for _, limit := range p.OtherLimits {
				field, _, _ := strings.Cut(limit, ":")
				if field != "internet-service6" && field != "internet-service6-src" { // those are a question of the address
					return cantTell
				}
			}
			for _, field := range p.NotSent { // of the lists, the other questions say it
				if slices.Contains(neededFor[rules.WhatComesFirst], field) && !slices.Contains(asked, field) {
					return cantTell
				}
			}
			return yes
		}},
	}
}

// asked are the fields that the other questions look at.
var asked = append(slices.Clone(policyLists), append(slices.Clone(matchFields), "schedule", "srcaddr6-negate", "dstaddr6-negate", "internet-service6", "internet-service6-src")...)

// opens asks whether the services of a rule have the port, or ping. six is for IPv6. read is false when some could not be read.
func opens(list []Service, a TrafficArgs, six, read bool) question {
	services := map[string]Service{}
	if read {
		services["ALL"] = Service{Name: "ALL", Protocol: "IP", Number: new(int64)} // FortiOS has it itself
	}
	for _, s := range list {
		services[s.Name] = s
	}
	found := map[string]answer{} // many rules name the same service
	return question{"service", func(p *Policy) answer {
		if len(p.Services) == 0 || len(p.InternetServices) > 0 || len(p.to6) > 0 || p.missing([]string{"service", "service-negate", "internet-service"}) {
			return cantTell // an internet service brings its own ports
		}
		result := no
		for _, name := range p.Services {
			one, ok := found[name]
			if !ok {
				one = carries(services, name, a, six, map[string]bool{})
				found[name] = one
			}
			result = max(result, one)
		}
		if p.negates("service") {
			result = -result // yes and no change places
		}
		return result
	}}
}

// carries says whether a service has the port, or ping, also through the groups in it. seen are those it already looked at.
func carries(services map[string]Service, name string, a TrafficArgs, six bool, seen map[string]bool) answer {
	if seen[name] {
		return no
	}
	seen[name] = true
	s, there := services[name]
	switch {
	case !there, s.ByApp:
		return cantTell
	}
	result, protocol, port := no, a.protocol(), a.Port
	if len(s.NotSent) > 0 {
		result = cantTell
	}
	number, echo, icmp := map[string]int64{"tcp": 6, "udp": 17, ping: 1}[protocol], int64(8), "ICMP"
	if six {
		echo, icmp = 128, "ICMP6"
		if protocol == ping {
			number = 58
		}
	}
	switch {
	case s.Kind == "group":
		for _, m := range s.Members {
			result = max(result, carries(services, m, a, six, seen))
		}
	case s.Protocol == "IP" && s.Number != nil:
		if n := *s.Number; n == 0 || n == number {
			result = yes
		}
	case strings.HasPrefix(s.Protocol, "ICMP"):
		switch {
		case protocol != ping, s.Protocol != icmp, s.ICMPType != nil && *s.ICMPType != echo, s.ICMPCode != nil && *s.ICMPCode != 0:
			return no
		case len(s.NotSent) == 0: // without a type, it is for all of them
			result = yes
		}
	case strings.HasPrefix(s.Protocol, "TCP") && protocol == ping:
		return no
	case strings.HasPrefix(s.Protocol, "TCP"):
		for _, part := range strings.Fields(map[string]string{"tcp": s.TCP, "udp": s.UDP}[protocol]) {
			from, to, ok := ports(part)
			_, source, limited := strings.Cut(part, ":")
			switch {
			case !ok:
				result = max(result, cantTell)
			case port < from || to < port:
			case limited && source != "1-65535" && source != "0-65535": // nobody asked for the port of the sender
				result = max(result, cantTell)
			default:
				result = yes
			}
		}
	default: // for the web proxy
		return cantTell
	}
	if len(s.OnlyTo) > 0 {
		result = min(result, cantTell)
	}
	return result
}

// networksOf are the IPv4 networks of an interface.
func (i Interface) networksOf() (all []netip.Prefix) {
	for _, text := range append([]string{i.Address}, secondOf(i)...) {
		if p, err := netip.ParsePrefix(text); err == nil {
			all = append(all, p)
		}
	}
	return all
}

func secondOf(i Interface) (all []string) {
	for _, s := range i.SecondAddresses {
		all = append(all, s.Address)
	}
	return all
}

// errBehindNone is when the address is somewhere behind a route.
var errBehindNone = errors.New("the address is in no network of an interface")

// behind is the interface in whose network an address is. With several, the smallest network counts, as in the routes.
func (n network) behind(ip netip.Addr) (string, error) {
	names := n.around(ip)
	switch {
	case ip.Is6():
		return "", errors.New("the relay does not read the IPv6 networks of the interfaces")
	case len(names) == 0:
		return "", errBehindNone
	case len(names) > 1:
		return "", errors.New("the address is in the network of more than one interface")
	}
	return names[0], nil
}

// around are the interfaces with the smallest network that has this address.
func (n network) around(ip netip.Addr) (names []string) {
	smallest := -1
	for name, i := range n.ports {
		if name == "" || n.elsewhere(name) || i.Status == "down" {
			continue
		}
		for _, p := range i.networksOf() {
			if !p.Contains(ip) || p.Bits() < smallest {
				continue
			}
			if p.Bits() > smallest {
				names, smallest = nil, p.Bits()
			}
			if !slices.Contains(names, name) {
				names = append(names, name)
			}
		}
	}
	return names
}

// wayBack is the interface of the FortiGate's own route back to an address that is in no network of a single interface. why says
// what is in the way. When the route doesn't name exactly one interface, the error lists those that can be meant, with their role.
// The relay never goes by the role: that is only a label.
func (c *Client) wayBack(ctx context.Context, ip netip.Addr, n network, why error) (string, error) {
	can := n.around(ip)
	if errors.Is(why, errBehindNone) && hasRoute(ip) {
		var name string
		name, why = c.route(ctx, ip, n)
		switch {
		case ctx.Err() != nil:
			return "", ctx.Err()
		case why == nil && !n.otherZone(name):
			return name, nil
		case why == nil:
			why = errors.New("the route back leads into SD-WAN, and more than one zone of it has members")
			for _, members := range n.sdwan {
				can = append(can, members...)
			}
		case errors.Is(why, errRouteAnswer): // what is behind it can quote the FortiGate
			why = errRouteAnswer
		}
	}
	if len(can) == 0 {
		can = slices.Collect(maps.Keys(n.ports))
	}
	slices.Sort(can)
	var list []string
	for _, name := range slices.Compact(can) {
		i, there := n.ports[name]
		if !there || name == "" || n.elsewhere(name) || i.Status == "down" {
			continue
		}
		role := "no role"
		if i.Role != "" {
			role = "role " + guard.Cut(i.Role, 20)
		}
		// Hidden before it is cut: what is left of an address after a cut doesn't look like one any more.
		list = append(list, nextcall.Quote(c.shown(ctx).Text(name))+" ("+role+")")
	}
	return "", &sdk.ArgError{Err: &nextcall.Error{
		Why:      fmt.Sprintf("from_interface is needed: %v. Name the interface or zone on which it comes in", why),
		Call:     nextcall.Call("list_interfaces", map[string]any{"device": c.name}),
		OnDevice: list,
	}}
}

// hasRoute reports whether an address is one that a routing table can lead to.
func hasRoute(ip netip.Addr) bool {
	first := ip.AsSlice()[0]
	return ip.Is4() && ip.IsGlobalUnicast() && first != 0 && first < 240
}

// otherZone reports whether an interface is in a zone of SD-WAN while another one has members too.
func (n network) otherZone(name string) bool {
	in, other := false, false
	for _, members := range n.sdwan {
		if slices.Contains(members, name) {
			in = true
		} else if len(members) > 0 {
			other = true
		}
	}
	return in && other
}

// routeHas reports whether an address is in the network of a route, which can also be missing.
func routeHas(network string, ip netip.Addr) bool {
	p, err := netip.ParsePrefix(network)
	return network == "" || err == nil && p.Contains(ip)
}

var errRouteAnswer = errors.New("the FortiGate gave no answer about its route that the relay can use")

// route asks the FortiGate for the interface that its routing table takes for ip. It only calculates, and sends nothing
// there. The error says why there is no answer to go on with.
func (c *Client) route(ctx context.Context, ip netip.Addr, net network) (string, error) {
	var r struct {
		Success   *bool  `json:"success"`
		Interface string `json:"interface"`
		Network   string `json:"network"` // the one of the route
	}
	env, err := c.getAbout(ctx, PathRoute, ip.String(), &r)
	port, known := net.ports[r.Interface]
	switch {
	case noRight(err):
		return "", errors.New("the key may not ask the FortiGate for its route")
	case err != nil:
		return "", fmt.Errorf("%w: %w", errRouteAnswer, err)
	case r.Success != nil && !*r.Success, r.Interface == "":
		return "", errors.New("the FortiGate names no route to it")
	case !routeHas(r.Network, ip), net.vdom != "" && env.VDOM != "" && env.VDOM != net.vdom:
		return "", errors.New("the FortiGate answered about another network or VDOM")
	case !known, net.elsewhere(r.Interface), port.Status == "down":
		return "", errors.New("the route of the FortiGate leads to an interface that the relay can't take, because it is down, in another VDOM or not in list_interfaces")
	}
	return r.Interface, nil
}

// anyPublic is an address of the internet that is in no network of a company, so its route is the default route.
var anyPublic = netip.AddrFrom4([4]byte{8, 8, 8, 8})

// defaultRoute is the interface that the default route leads out of. It only asks the FortiGate to calculate a route.
// Nothing is sent to the address. The error says why no interface counts as the internet because of it.
func (c *Client) defaultRoute(ctx context.Context, interfaces []Interface, vdom string) (string, error) {
	var r struct {
		Success   *bool  `json:"success"`
		Interface string `json:"interface"`
		Network   string `json:"network"`
	}
	env, err := c.getAbout(ctx, PathRoute, anyPublic.String(), &r)
	switch {
	case err != nil:
		return "", err
	case vdom != "" && env.VDOM != "" && env.VDOM != vdom:
		return "", errors.New("the FortiGate answered about another VDOM")
	case r.Success != nil && !*r.Success, r.Interface == "":
		return "", errors.New("the FortiGate names no route to the internet")
	case r.Network == "":
		return "", errors.New("the FortiGate didn't say whether its route to the internet is the default route")
	case r.Network != "0.0.0.0/0":
		return "", errors.New("the FortiGate answered with another route than the default one")
	}
	// Behind a tunnel, such as to a head office, is not the internet itself. Without the type or the status, nobody knows.
	if !slices.ContainsFunc(interfaces, func(i Interface) bool {
		return i.Name == r.Interface && i.Status == "up" && (vdom == "" || i.VDOM == "" || i.VDOM == vdom) && !slices.Contains([]string{"", "tunnel", "loopback", "vdom-link"}, i.Type)
	}) {
		return "", errors.New("it leads to an interface that the relay doesn't count as the internet, because it is a tunnel, a loopback or a link between VDOMs, is not up, is in another VDOM, or is not clear from the list of interfaces")
	}
	return r.Interface, nil
}

// named is the real name of an interface or a zone that somebody gives as an answer showed it. When that isn't clear,
// the questions about the rules say so.
func (n network) named(h *guard.Hide, asked string) string {
	if name, err := asShown(h, asked, func(yield func(string) bool) {
		for name := range n.ports {
			if !yield(name) {
				return
			}
		}
		for name := range n.zones {
			if !yield(name) {
				return
			}
		}
	}); err == nil {
		return name
	}
	return asked
}

// owns reports whether this is an address of the FortiGate itself.
func (n network) owns(ip netip.Addr) bool {
	for _, i := range n.ports {
		if slices.Contains(i.own, ip) || slices.ContainsFunc(i.networksOf(), func(p netip.Prefix) bool { return p.Addr() == ip }) {
			return true
		}
	}
	return false
}

func (n network) broadcast(ip netip.Addr) bool {
	if ip == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return true
	}
	for _, i := range n.ports {
		for _, p := range i.networksOf() {
			if p.Bits() < 31 && p.Contains(ip) && !p.Contains(ip.Next()) {
				return true
			}
		}
	}
	return false
}

// together reports whether two names stand for the same interface or zone, or for two sides of one zone.
func (n network) together(a, b string) bool {
	if rules.Shared(n.with(a), n.with(b)) || slices.Contains(n.zones[a], b) || slices.Contains(n.zones[b], a) {
		return true
	}
	for _, members := range n.zones {
		if slices.Contains(members, a) && slices.Contains(members, b) {
			return true
		}
	}
	return false
}

// outside says why the rules don't decide about an address that a virtual IP leads on, or that may be one. from is
// where the traffic comes in. virtual are the virtual IPs that have the address, or that take the one of the interface
// when it belongs to the FortiGate, and all are the others too.
func (c *Client) outside(ctx context.Context, n network, from string, ip netip.Addr) (why string, virtual, all []NATRule, _ error) {
	const sure = "destination_ip is the outside address of a virtual IP. A rule for all destinations doesn't have to count for it: look at the rules that name the virtual IP, and see list_nat_rules for the address and the port inside."
	all, err := c.forwards(ctx, ip.Is6())
	if err != nil {
		return "The relay could not read the virtual IPs, so destination_ip can be the outside address of one.", nil, nil, ctx.Err()
	}
	for _, v := range all {
		if v.Kind != "forward" || v.Enabled != nil && !*v.Enabled {
			continue
		}
		unclear, has := len(v.Outside) == 0, false
		for _, text := range v.Outside {
			low, high, ranged := strings.Cut(text, "-")
			from, err := netip.ParseAddr(low)
			to := from
			if ranged && err == nil {
				to, err = netip.ParseAddr(high)
			}
			if err != nil || slices.Contains(v.objects, text) || from == to && from.IsUnspecified() { // an object, or the address that the interface has at the moment
				unclear = true
			} else if from.Compare(ip) <= 0 && ip.Compare(to) <= 0 {
				has = true
			}
		}
		if has {
			// The rules that can use it come from the interface that it is set for. One for IPv6 has none.
			v.odd = v.odd || len(v.Interfaces) > 0 && !slices.ContainsFunc(v.Interfaces, func(in string) bool { return in == "any" || n.together(in, from) })
			why, virtual = sure, append(virtual, v)
		} else if unclear && (len(v.Interfaces) == 0 || slices.ContainsFunc(v.Interfaces, func(in string) bool { return !certain(in) || n.together(in, from) })) {
			why = cmp.Or(why, "The outside address of a virtual IP is not known, and destination_ip can be that one.")
			if n.owns(ip) {
				v.odd = true // so that it counts as unsure
				virtual = append(virtual, v)
			}
		}
	}
	return why, virtual, all, ctx.Err()
}

// through adds the enabled rules that name the virtual IP v, or a group with it, and can fit. The FortiGate compares a
// rule with the address and the port inside, and with the interface that leads there.
func (d *Decision) through(v NATRule, n network, forwards []NATRule, all []Policy, ask []question, a TrafficArgs, to netip.Addr, services []Service) {
	from, last, forwarded := ports(v.OutsidePorts)
	if forwarded && (a.Port < from || last < a.Port || a.protocol() == ping) || v.Protocol != a.protocol() && slices.Contains([]string{"tcp", "udp", "sctp", "icmp"}, v.Protocol) {
		return // it is for other traffic
	}
	sure := len(v.NotSent) == 0 // whether the port inside is known
	if v.InsidePorts != "" || v.OutsidePorts != "" {
		inside, end, ok := ports(v.InsidePorts)
		sure = sure && ok && forwarded && end-inside == last-from && (from == last || v.inOrder)
		a.Port += inside - from
	}
	names := []string{v.Name}
	for _, g := range forwards {
		if g.Kind == "group" && slices.Contains(g.Members, v.Name) {
			names = append(names, g.Name)
		}
	}
	inside := slices.Concat(v.Inside, v.InsideIPv6, v.InsideIPv4)
	for _, s := range v.Servers {
		inside = append(inside, s.Address)
	}
	port := n.port(inside)
	more := max(len(inside)-shownInside, 0)
	inside = inside[:len(inside)-more]
	if !sure {
		services = nil // then nobody can tell whether a rule has the port
	}
	service := opens(services, a, to.Is6(), services != nil)
	var found []virtualRule
	for i := range all {
		p := &all[i]
		list, field := p.Destinations, "dstaddr"
		if to.Is6() {
			list, field = p.Destinations6, "dstaddr6"
		}
		if !p.Enabled || p.negates(field) || !rules.Shared(list, names) {
			continue
		}
		var unsure []string
		if v.odd || len(v.NotSent)+len(v.OnlyFrom)+len(v.OnlyVia)+len(v.Services) > 0 {
			unsure = []string{"virtual_ip"}
		}
		// The usual mistake is a rule that leads to another interface. The relay doesn't read routes, so it is named.
		if !slices.Contains(p.To, "any") && (port == "" || n.leads(p.To, n.with(port), false) != yes) {
			unsure = append(unsure, "to_interface")
		}
		fits := yes
		for _, q := range ask {
			switch q.name {
			case "to_interface", "destination_ip": // these are about the address outside
				continue
			case "service":
				q = service
			}
			one := q.fits(p)
			if fits = min(fits, one); one == cantTell {
				unsure = append(unsure, q.name)
			}
		}
		if fits == no {
			continue
		}
		if len(found) == shownBefore {
			d.MoreVirtual++
			continue
		}
		found = append(found, virtualRule{nearRule{ID: known(p.ID, "policyid", p.NotSent), Name: p.Name, Place: i + 1, Action: p.does(), Unsure: unsure}, v.Name, inside, more, v.InsidePorts})
	}
	// Those of all virtual IPs in the order of the rules, and then the first ones.
	d.Virtual = append(d.Virtual, found...)
	slices.SortStableFunc(d.Virtual, func(a, b virtualRule) int { return a.Place - b.Place })
	if left := len(d.Virtual) - shownBefore; left > 0 {
		d.Virtual, d.MoreVirtual = d.Virtual[:shownBefore], d.MoreVirtual+left
	}
}

// port is the interface that has all of these addresses in its networks, or "" when nobody can tell.
func (n network) port(addresses []string) (name string) {
	for _, text := range addresses {
		low, high, ranged := strings.Cut(text, "-")
		if !ranged {
			high = low
		}
		for _, one := range []string{low, high} {
			ip, err := netip.ParseAddr(one)
			if err != nil {
				return ""
			}
			at, err := n.behind(ip)
			if err != nil || name != "" && name != at {
				return ""
			}
			name = at
		}
	}
	return name
}

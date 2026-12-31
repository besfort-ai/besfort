// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/besfort-ai/besfort/internal/checks"
	"github.com/besfort-ai/besfort/internal/guard"
	"github.com/besfort-ai/besfort/internal/nextcall"
	"github.com/besfort-ai/besfort/internal/rules"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

// TrafficArgs is the traffic that somebody asks about. A FortiGate has the same.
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
	To          string `json:"to_interface,omitempty"`
	// Result is what happens to the traffic by the rules: pass, block, reject or "not known".
	Result string `json:"result"`
	// Forward is the port forward that gives the traffic another destination before the rules look at it.
	Forward *NATRule `json:"port_forward,omitempty"`
	// Rule is the one that decides, when none of Before fits. nil means that none fits for sure.
	Rule *Rule `json:"rule,omitempty"`
	// Before are the rules that may fit, and that decide before Rule if they do.
	Before     []nearRule `json:"may_come_first,omitempty"`
	MoreBefore int        `json:"more_may_come_first,omitempty"`
	Near       []nearRule `json:"nearly,omitempty"`
	Checked    int        `json:"rules_checked"`
	Note       string     `json:"decision_note"`
	guessed    bool       // From is only where the firewall's own route back to the source leads
}

// nearRule is another rule that somebody should know about, and why.
type nearRule struct {
	Place       int    `json:"place"`
	ID          string `json:"id,omitempty"`
	Description string `json:"description,omitempty"`
	Action      string `json:"action"`
	Quick       bool   `json:"quick"`
	// Unsure is what nobody can tell from here.
	Unsure []string `json:"unsure,omitempty"`
	Why    string   `json:"why,omitempty"`
}

const (
	shownBefore = 20
	shownNear   = 5
)

// packet is the first packet of the traffic, at one interface.
type packet struct {
	from, to netip.Addr
	port     int
	protocol string // TCP, UDP, or ICMP for ping
	at       *Network
	out      bool // it leaves there
}

// ping says whether it is an ICMP echo request, which has no port.
func (p packet) ping() bool { return p.protocol == "ICMP" }

// question asks one thing about a rule.
type question struct {
	name string
	fits rules.Answer
}

func (a TrafficArgs) packet() (p packet, err error) {
	bad := func(text string) (packet, error) { return p, &sdk.ArgError{Err: errors.New(text)} }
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
	switch err := errors.Join(errs[:]...); {
	case err != nil:
		return p, &sdk.ArgError{Err: err}
	case p.from.Is4() != p.to.Is4():
		return bad("source_ip and destination_ip must both be IPv4 or both be IPv6")
	case p.protocol != "TCP" && p.protocol != "UDP" && !p.ping():
		return bad("protocol must be tcp or udp, or icmp for ping")
	case p.ping() && a.Port != 0:
		return bad("ping has no port, so leave out port with the protocol icmp")
	case !p.ping() && (a.Port < 1 || a.Port > 65535):
		return bad("port must be a number from 1 to 65535")
	}
	return p, nil
}

// Decide says which rule decides about some traffic, as far as the relay can know it.
//
// OPNsense changes the destination by its port forwards first. Then the first rule with quick that fits decides, and when
// there is none, the last one without. The rules for traffic that comes in look at it where it comes in.
// https://docs.opnsense.org/manual/firewall.html (26 December 2026)
func (c *Client) Decide(ctx context.Context, a TrafficArgs) (*Decision, error) {
	p, err := a.packet()
	if err != nil {
		return nil, err
	}
	st, err := c.version(ctx)
	if err != nil {
		return nil, err
	}
	all, err := c.rules(ctx)
	if err != nil {
		return nil, err
	}
	networks, err := c.networks(ctx)
	if err != nil {
		return nil, err
	}
	var doubts, notes []string // why the rules alone don't say what happens, and what else is good to know
	aliases, err := c.aliases(ctx)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		notes = append(notes, "The relay could not read the aliases, so more rules than usual can be unsure.")
	}
	t := &traffic{device: c.name, translator: newTranslator(networks, aliases), known: map[string]rules.Answer{}, holds: map[string]held{}, gateways: func() map[string]Gateway { return c.gatewaysNow(ctx) }}
	for i := range networks { // one that nobody assigned has an address too, such as that of a VPN
		n := &networks[i]
		for _, own := range n.prefixes() {
			if t.self = append(t.self, own.Addr()); n.NotAssigned && n.Status != "down" {
				t.loose = append(t.loose, own.Masked())
			}
		}
	}

	if p.at, err = t.interfaceFor(ctx, "from_interface", a.From, p.from); ctx.Err() != nil {
		return nil, ctx.Err() // without time, no name of an interface is found
	}
	if err != nil {
		return nil, &sdk.ArgError{Err: err}
	}
	switch {
	case t.byRoute:
		notes = append(notes, "from_interface was not given, and no interface has source_ip in its network. So the relay took the interface of the firewall's own route back to source_ip. Traffic can come in on another interface than that, for example out of a VPN: if you know of one, ask again with the right one.")
		if t.byDefault {
			family := "IPv4"
			if p.from.Is6() {
				family = "IPv6"
			}
			notes = append(notes, "This is the default route, and the relay can't see whether that one is for "+family+".")
		}
	case a.From == "":
		notes = append(notes, "from_interface was not given, so the relay took the interface that has source_ip in its network. If a route leads another way, ask again with the right one.")
	}
	notes = append(notes, p.at.asked("from_interface", a.From)...)
	d := &Decision{Device: c.name, VersionNote: st.VersionNote, From: p.at.Name, guessed: t.byRoute}
	if t.owns(p.from) {
		doubts = append(doubts, "source_ip is an address of the firewall itself. The rules for traffic that comes in don't look at what it sends itself.")
	}

	forwards, err := c.forwards(ctx)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		doubts = append(doubts, "The relay could not read the port forwards, and one can give the traffic another destination before the rules look at it.")
	}
	passes, asked := false, p.to // passes is for a port forward that needs no rule
	if f, doubt := t.forward(ctx, &p, forwards); f != nil {
		d.Forward, passes = f, doubt == "" && f.LetsIn == byItself
		if doubt != "" {
			doubts = append(doubts, doubt)
		} else if !passes {
			inside := p.to.String()
			if !p.ping() {
				inside = fmt.Sprintf("%s, port %d,", p.to, p.port)
			}
			notes = append(notes, "The port forward in port_forward sends this traffic to "+inside+" before the rules look at it. So the relay asked the rules about that destination.")
		}
	}

	leaves := packet{from: p.from, to: p.to, port: p.port, protocol: p.protocol, out: true}
	if leaves.at, err = t.interfaceFor(ctx, "to_interface", a.To, p.to); ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil && a.To != "" {
		return nil, &sdk.ArgError{Err: err}
	}
	if leaves.at != nil {
		d.To = leaves.at.Name
		notes = append(notes, leaves.at.asked("to_interface", a.To)...)
	}
	bridged := t.bridged(p.at, leaves.at)
	if t.sameNetwork(p.from, asked) {
		doubts = append(doubts, "Both addresses are in the network of one interface. Such traffic usually goes from one computer to the other and never reaches the firewall.")
	} else if d.Forward != nil && t.sameNetwork(p.from, p.to) {
		notes = append(notes, "The port forward leads back into the network of source_ip. The connection only works when OPNsense also changes the address of the sender there (automatic outbound NAT for reflection), and the relay does not see that.")
	}

	before := t.empty
	decides, pass := t.walk(ctx, d, all, p)
	if passes {
		t.empty = before
		d.Rule, d.Before, d.MoreBefore, d.Near, d.Result = nil, nil, 0, nil, "pass"
		decides = "The port forward in port_forward lets this traffic in by itself, and no rule is asked."
	}
	if d.Result == "pass" || d.Result == notKnown {
		if passes {
			pass = nil
		}
		var ways []*Network // where the traffic can leave. To an address of the firewall itself it leaves only through a gateway
		byRoute, gateway := len(pass) == 0, false
		for _, r := range pass {
			if r.Gateway == "" {
				byRoute = true
			} else {
				ways, gateway = append(ways, t.behind(r.Gateway)), true
			}
		}
		if byRoute && !t.owns(p.to) {
			ways = append(ways, leaves.at)
		}
		if gateway {
			which := "A rule that may decide has a gateway. If it decides, the traffic goes there"
			if pass[0] == d.Rule && d.Before == nil {
				which = "The rule that decides has a gateway, and the traffic goes there"
			}
			if t.owns(p.to) {
				which += " and never reaches the firewall itself, although the address is one of its own. A rule above it without a gateway would let it through"
			}
			notes = append(notes, which+", whatever the routes say.")
			d.To = ""
			if at := ways[0]; at != nil && (!byRoute || !t.owns(p.to)) && !slices.ContainsFunc(ways, func(n *Network) bool { return n != at }) {
				d.To = at.Name
			}
		}
		bridged = bridged || slices.ContainsFunc(ways, func(n *Network) bool { return t.bridged(p.at, n) })
		for _, at := range ways {
			leaves.at = at
			if stops := t.stopsLeaving(ctx, all, leaves); stops != "" {
				doubts = append(doubts, stops)
				break
			}
		}
	}
	if bridged {
		doubts = append(doubts, "A bridge is involved. "+bridgeRules)
	} else {
		notes = append(notes, p.at.settings()...)
	}
	if len(doubts) > 0 {
		d.Result = notKnown
	}
	if p.ping() {
		notes = append(notes, "This is about ping, an ICMP echo request. Whether the other end answers is not in the rules.")
	}
	if len(t.empty) > 0 {
		notes = append(notes, "Empty right now, so nobody is in it: "+strings.Join(checks.Names(t.empty), ", ")+". OPNsense or another program fills such a list, for example with a computer after failed sign-ins, and then the answer can be another one.")
	}
	unseen := "routes"
	if t.byRoute {
		unseen = "other routes, policy routes"
	}
	d.Note = checks.Sentence(ctx, strings.Join(slices.Concat([]string{decides}, doubts, notes, []string{
		"This is what the saved rules say, not what OPNsense did. A change that nobody has applied yet counts here already, and a connection from before a change can go on. " +
			"The relay does not see " + unseen + ", one-to-one NAT, or what Suricata and other programs on the firewall stop.",
	}), " "))
	return d, ctx.Err()
}

// traffic answers questions about one packet. It takes the names in a rule apart as the review does.
type traffic struct {
	*translator
	device    string
	byRoute   bool                      // nobody named the interface of the source, and the firewall's own route back says which it is
	byDefault bool                      // and that is the default route, which OPNsense calls the same for IPv4 and IPv6
	gateways  func() map[string]Gateway // read only when a rule has one
	states    map[string]Gateway
	self      []netip.Addr            // every address of the firewall
	loose     []netip.Prefix          // the networks of interfaces that nobody assigned, so no rule names them
	known     map[string]rules.Answer // by the name of an alias and an address: a large one is looked through once
	holds     map[string]held         // what port forwards lead to, by the name of the alias
	// Lists of other programs without an address now, that can get one at any time: those of the rule in question, and those
	// that could change the answer.
	seen, empty []string
}

// remember keeps the empty lists of the rule in question, when only they can keep it from fitting.
func (t *traffic) remember(misses []string) {
	if len(misses) > 1 || len(misses) == 1 && misses[0] != "sources" && misses[0] != "destinations" {
		return
	}
	for _, name := range t.seen {
		if !slices.Contains(t.empty, name) {
			t.empty = append(t.empty, name)
		}
	}
}

// walk looks at the rules in the order in which they decide, and says in one sentence what came out. pass are the rules
// that let the traffic in, if they decide.
func (t *traffic) walk(ctx context.Context, d *Decision, all []Rule, p packet) (sentence string, pass []*Rule) {
	var later, near []nearRule
	actions := map[string]bool{} // what can happen to the traffic
	first := func(n nearRule) {
		if actions[n.Action] = true; len(d.Before) < shownBefore {
			d.Before = append(d.Before, n)
		} else {
			d.MoreBefore++
		}
	}
	var matched []string            // rules that fit or may fit, and that never decide
	mayEnd, foreign := false, false // one with quick among them may fit, and a rule with an action that the relay doesn't know
	end, ending := -1, ""           // the place and the name of one with quick among them that surely fits
	for _, i := range inOrder(all) {
		r := &all[i]
		if ctx.Err() != nil {
			break
		}
		if r.NotApplied {
			continue
		}
		if r.Enabled {
			d.Checked++
		}
		var misses, unsure []string
		t.seen = nil
		for _, q := range t.ask(r, p) {
			switch q.fits {
			case rules.No:
				misses = append(misses, q.name)
			case rules.CantTell:
				unsure = append(unsure, q.name)
			}
		}
		if d.Rule == nil {
			t.remember(misses)
		}
		n := nearRule{Place: r.Place, ID: r.ID, Description: r.Description, Action: r.Action, Quick: r.Quick, Unsure: unsure}
		switch {
		case len(misses) == 1 && len(unsure) == 0:
			if n.Why = "everything fits but " + misses[0]; !r.Automatic {
				near = append(near, n)
			}
		case len(misses) > 0:
		case end >= 0 && (r.Quick || i > end):
			if len(unsure) == 0 && r.Action != onlyMatches && !r.Automatic {
				n.Why = "it fits, but OPNsense ends its search before it, at a rule with the action match and quick"
				later = append(later, n)
			}
		case r.Action == onlyMatches && !r.Quick:
			matched = append(matched, ruleLabel(r))
		case d.Rule != nil:
			if len(unsure) == 0 && r.Action != d.Rule.Action && !r.Automatic {
				n.Why = "it fits, but the rule that decides comes before it"
				later = append(later, n)
			}
		case r.Action == onlyMatches && len(unsure) == 0:
			end, ending = i, ruleLabel(r)
		case r.Action == onlyMatches:
			mayEnd = true
			first(n)
		case !knownAction(r):
			n.Unsure, foreign = append(unsure, "action"), true
			first(n)
		case len(unsure) > 0:
			if first(n); r.Action == "pass" {
				pass = append(pass, r)
			}
		default:
			if actions[r.Action] = true; r.Action == "pass" {
				pass = append(pass, r)
			}
			d.Rule = r
		}
	}
	d.Near = append(later, near...)
	d.Near = d.Near[:min(len(d.Near), shownNear)]
	if d.Rule == nil {
		actions["block"] = true // what no rule allows, OPNsense blocks
	}
	d.Result = notKnown
	for action := range actions {
		if len(actions) == 1 && slices.Contains([]string{"pass", "block", "reject"}, action) {
			d.Result = action
		}
	}
	last := "This rule fits in everything, and it is the one that decides."
	switch {
	case d.Rule == nil:
		last = "No rule fits for sure. What no rule allows, OPNsense blocks."
	case d.Rule.Automatic && !d.Rule.Quick && d.Rule.Action == "block":
		last = "No rule that somebody made fits for sure, so the rule of OPNsense that blocks all the rest is left."
	case !d.Rule.Quick && end >= 0:
		last = "This rule is the last one without quick before it that fits in everything, so it decides."
	case !d.Rule.Quick:
		last = "No rule with quick fits for sure, and this is the last one without quick that fits in everything, so it decides."
	}
	if end >= 0 {
		last = "Rule " + ending + " has the action match and quick. It neither lets through nor blocks, but OPNsense looks at no rule below it. " + last
	}
	if d.Before != nil {
		last += " But if one in may_come_first fits, that one decides: unsure says what nobody can tell from here."
	}
	if mayEnd {
		last += " One there with the action match doesn't decide itself. If it fits, OPNsense looks at no rule below it."
	}
	if foreign {
		last += " The relay doesn't know what the action of one of them does."
	}
	if len(matched) != 0 {
		last += " The action match neither lets through nor blocks, so this never decides, whether it fits or not: " + these(matched) + "."
	}
	return last, pass
}

// ask has every question about a rule.
func (t *traffic) ask(r *Rule, p packet) []question {
	direction := "in"
	if p.out {
		direction = "out"
	}
	return []question{
		{"enabled", answer(r.Enabled)},
		{"interfaces", t.on(r.Interfaces, r.ids, r.AllBut, p.at)},
		{"direction", answer(r.Direction == direction || r.Direction == "any")},
		{"ip_version", answer(r.IPVersion == "4 and 6" || (r.IPVersion == "4") == p.to.Is4())},
		{"protocol", isFor(r.Protocol, p)},
		{"sources", t.anyOf(r.Sources, r.NotSources, p.from)},
		{"source_port", ofSender(r.SourcePort)},
		{"destinations", t.anyOf(r.Destinations, r.NotDestinations, p.to)},
		{"destination_port", t.opens(r.Protocol, r.DestinationPort, p)},
		{"schedule", unlimited(r.Schedule)},
		{"gateway", t.gatewayFor(r, p.to)},
		{"divert_to", unlimited(r.DivertTo)}, // the program decides, and without it the packets are lost
		{"other_limits", withinLimits(r.OtherLimits, p)},
	}
}

// unlimited is for a setting that limits the rule in a way that nobody can tell from here.
func unlimited(setting string) rules.Answer {
	if setting == "" || strings.EqualFold(setting, "any") {
		return rules.Yes
	}
	return rules.CantTell
}

// ofSender is for the port of the sender, that nobody asked about. A connection never comes from port 0, and OPNsense has a
// rule of its own for that.
func ofSender(ports string) rules.Answer {
	if ports == "0" {
		return rules.No
	}
	return unlimited(ports)
}

func isFor(protocol string, p packet) rules.Answer {
	protocol = strings.ToUpper(protocol)
	switch {
	case protocol == "ANY":
		return rules.Yes
	case !p.ping():
		return answer(protocol == p.protocol || protocol == "TCP/UDP")
	case p.to.Is4():
		return answer(protocol == "ICMP")
	case protocol == "ICMP": // IPv6 has a protocol of its own for ping, and the rule doesn't say that it is for that one too
		return rules.CantTell
	}
	return answer(protocol == "IPV6-ICMP" || protocol == "ICMPV6")
}

const icmpType, icmp6Type = "ICMP type ", "ICMPv6 type " // how these two begin among the other limits of a rule

// withinLimits says whether a packet is within the other limits of a rule. Only the type of ICMP can be told, for ping.
func withinLimits(limits []string, p packet) rules.Answer {
	own, other, echo, types := icmpType, icmp6Type, "8", types4
	if p.to.Is6() {
		own, other, echo, types = icmp6Type, icmpType, "128", types6
	}
	typed, result := slices.ContainsFunc(limits, func(l string) bool { return strings.HasPrefix(l, own) }), rules.Yes
	for _, limit := range limits {
		list, isType := strings.CutPrefix(limit, own)
		switch {
		case p.ping() && isType:
			result = min(result, hasEcho(list, echo, types))
		case p.ping() && typed && strings.HasPrefix(limit, other): // that one is for the other version of IP
		default:
			result = rules.CantTell
		}
	}
	return result
}

// The words of OPNsense for the types of ICMP that are not an echo request.
// https://man.freebsd.org/cgi/man.cgi?query=icmp and query=icmp6
var (
	types4 = strings.Fields("echorep unreach squench redir althost routeradv routersol timex paramprob timereq timerep inforeq inforep maskreq maskrep")
	types6 = strings.Fields("echorep unreach toobig timex paramprob groupqry listqry grouprep listenrep groupterm listendone routersol routeradv neighbrsol neighbradv redir routrrenum")
)

// hasEcho says whether an echo request is among these types.
func hasEcho(list, echo string, others []string) rules.Answer {
	result := rules.No
	for one := range strings.SplitSeq(list, ",") {
		one = strings.ToLower(strings.TrimSpace(one))
		if one == "echoreq" || one == echo {
			return rules.Yes
		}
		if _, err := strconv.ParseUint(one, 10, 8); err != nil && !slices.Contains(others, one) {
			result = rules.CantTell
		}
	}
	return result
}

// on says whether a rule is for this interface. at is nil when nobody knows which one it is. A group can have the name of an
// interface, so the ids count when OPNsense sends them.
func (t *translator) on(names, ids []string, not bool, at *Network) rules.Answer {
	if len(names) == 0 {
		return rules.Yes
	}
	if at == nil {
		return rules.CantTell
	}
	result := rules.No
	find := t.network
	if ids != nil {
		names, find = ids, func(id string) *Network { return t.byID[strings.ToLower(id)] }
	}
	for _, name := range names {
		n := find(name)
		var kind *vpnKind
		if n != nil {
			kind = n.vpn
		} else if ids != nil { // by its text alone, it could also be a group that somebody made
			kind = vpnBy(func(k *vpnKind) bool { return k.id == name })
		}
		result = max(result, meets(n, kind, at))
	}
	switch {
	case !not:
		return result
	case len(names) > 1: // OPNsense makes a rule for all but the first, and one for all but the second
		return rules.CantTell
	}
	return -result // yes and no change places
}

// meets says whether a rule for n, or for all of a kind of VPN, looks at traffic at this interface. n is nil for a group.
func meets(n *Network, kind *vpnKind, at *Network) rules.Answer {
	switch {
	case n == at && at.tunnel():
		return rules.CantTell // a setting says whether its own rules count, or those for IPsec
	case n == at, kind != nil && kind == at.vpn:
		return rules.Yes
	case kind != nil: // it has only connections of its kind in it
		return min(answer(kind.has(at)), rules.CantTell)
	case n == nil, at.vpn != nil && (at.vpn.has(n) || at.vpn.isIn(n)), slices.Contains(n.members, at.Device):
		return rules.CantTell // OPNsense doesn't say here which interfaces are in a group
	}
	return rules.No
}

// anyOf says whether an address is in one of these, or in none of them with not.
func (t *traffic) anyOf(names []string, not bool, ip netip.Addr) rules.Answer {
	most, least := rules.No, rules.Yes
	for _, name := range names {
		one := t.has(name, ip)
		most, least = max(most, one), min(least, one)
	}
	switch {
	case !not:
		return most
	case most != least: // OPNsense could mean "not one of them" or "not the first, or not the second"
		return rules.CantTell
	}
	return -most
}

// has says whether an address is in what this name of a rule stands for. The names are looked up as in hold.
func (t *traffic) has(name string, ip netip.Addr) rules.Answer {
	_, plain := literal(name)
	alias := t.aliases[name]
	switch {
	case name == "any":
		return rules.Yes
	case plain:
	case alias != nil && alias.Enabled && alias.Now == "0" && (alias.Type == "internal" || alias.Type == "external"):
		t.seen = append(t.seen, name) // such as the computers that OPNsense shut out after failed sign-ins
		return rules.No
	case alias != nil && alias.Type != "port":
	case name == "(self)":
		return answer(t.owns(ip) || ip.IsLoopback())
	case t.byID[name] != nil:
		return t.byID[name].has(ip, func(p netip.Prefix) bool { return p.Contains(ip) })
	case t.byID[strings.TrimSuffix(name, "ip")] != nil:
		return t.byID[strings.TrimSuffix(name, "ip")].has(ip, func(p netip.Prefix) bool { return p.Addr() == ip })
	}
	key := name + " " + ip.String()
	if one, been := t.known[key]; been {
		return one
	}
	s := t.hold(name)
	v := 0
	if ip.Is6() {
		v = 1
	}
	switch {
	case slices.ContainsFunc(s.ranges[v], func(r rules.Range) bool { return r.From.Compare(ip) <= 0 && ip.Compare(r.To) <= 0 }):
		t.known[key] = rules.Yes
	case s.exact:
		t.known[key] = rules.No
	default:
		t.known[key] = rules.CantTell
	}
	return t.known[key]
}

// has asks about each address that an interface has now, also the virtual ones. An interface without an address of this
// kind can get one, and one with IPv6 has more than OPNsense lists.
func (n *Network) has(ip netip.Addr, fits func(netip.Prefix) bool) rules.Answer {
	some := false
	for _, p := range n.prefixes() {
		if fits(p) {
			return rules.Yes
		}
		some = some || p.Addr().Is4() && ip.Is4()
	}
	if some {
		return rules.No
	}
	return rules.CantTell
}

// prefixes are the addresses of an interface, each with its network.
func (n *Network) prefixes() (all []netip.Prefix) {
	for _, text := range append([]string{n.Address, n.Address6}, n.Others...) {
		if p, err := netip.ParsePrefix(text); err == nil {
			all = append(all, p)
		}
	}
	return all
}

// owns reports whether this is an address of the firewall itself.
func (t *traffic) owns(ip netip.Addr) bool {
	return slices.Contains(t.self, ip)
}

// sameNetwork reports whether two addresses of others are in one network, so that they don't need the firewall.
func (t *traffic) sameNetwork(a, b netip.Addr) bool {
	return !t.owns(a) && !t.owns(b) && slices.ContainsFunc(t.networks, func(n Network) bool {
		return slices.ContainsFunc(n.prefixes(), func(p netip.Prefix) bool { return p.Contains(a) && p.Contains(b) })
	})
}

// opens says whether a rule for these ports is for the port of the packet.
func (t *traffic) opens(protocol, ports string, p packet) rules.Answer {
	if ports == "" || strings.EqualFold(ports, "any") || strings.EqualFold(protocol, "any") {
		return rules.Yes
	}
	if p.ping() { // it has no port. For a rule about TCP or UDP, the protocol says no
		return max(-isFor(protocol, p), rules.CantTell)
	}
	result := rules.No
	for port := range strings.SplitSeq(ports, ",") {
		s := t.holdPorts(p.protocol + " " + strings.TrimSpace(port))
		switch {
		case slices.ContainsFunc(s.ranges, func(r [2]int) bool { return r[0] <= p.port && p.port <= r[1] }):
			return rules.Yes
		case !s.exact:
			result = rules.CantTell
		}
	}
	return result
}

// gatewayFor says whether a rule with a gateway counts now for this version of IP. OPNsense leaves the rule out for the
// version that the gateway doesn't have, and it can be set to leave it out while the gateway is down.
// https://docs.opnsense.org/manual/firewall_settings.html
// https://github.com/opnsense/core/blob/stable/26.7/src/opnsense/mvc/app/library/OPNsense/Firewall/FilterRule.php
func (t *traffic) gatewayFor(r *Rule, to netip.Addr) rules.Answer {
	if r.Gateway == "" {
		return rules.Yes
	}
	g := t.gateway(r.Gateway)
	switch at, err := netip.ParseAddr(g.Address); {
	case err == nil && at.Is4() != to.Is4():
		if r.Action != "pass" { // OPNsense takes the gateway away from such a rule
			return rules.CantTell
		}
		return rules.No
	case err != nil && r.IPVersion == "4 and 6":
		return rules.CantTell
	case g.Status == "online" || g.Status == "not watched":
		return rules.Yes
	}
	return rules.CantTell // it is down, or a group of gateways
}

func (t *traffic) gateway(name string) Gateway {
	if t.states == nil {
		t.states = t.gateways()
	}
	return t.states[name]
}

// behind is the interface that has a gateway in its network, and nil when that isn't clear.
func (t *traffic) behind(name string) (found *Network) {
	ip, err := netip.ParseAddr(t.gateway(name).Address)
	if err != nil {
		return nil
	}
	for i := range t.networks {
		if slices.ContainsFunc(t.networks[i].prefixes(), func(p netip.Prefix) bool { return p.Contains(ip.WithZone("")) }) {
			if found != nil {
				return nil
			}
			found = &t.networks[i]
		}
	}
	return found
}

// gatewaysNow are the gateways by their names, and none when they can't be read.
func (c *Client) gatewaysNow(ctx context.Context) map[string]Gateway {
	all := map[string]Gateway{}
	if st, err := c.status(ctx); err == nil {
		for _, g := range st.Gateways {
			all[g.Name] = g
		}
	}
	return all
}

// forward finds the first port forward that fits, and gives the packet its new destination. doubt says why nobody knows
// here what it does.
func (t *traffic) forward(ctx context.Context, p *packet, all []NATRule) (f *NATRule, doubt string) {
	for i := range all {
		f := &all[i]
		if ctx.Err() != nil {
			return nil, ""
		}
		if !f.Enabled || f.NotApplied {
			continue
		}
		on := t.on(f.Interfaces, f.ids, false, p.at)
		reflected := rules.No
		if on == rules.No {
			reflected = f.reflectsTo(p)
			on = reflected
		}
		fits := min(on, isFor(f.Protocol, *p), ofSender(f.SourcePort), t.opens(f.Protocol, f.OutsidePorts, *p), unlimited(f.Tagged))
		if fits != rules.No { // it takes the longest
			fits = min(fits, t.version(f, p.to))
		}
		if fits != rules.No { // so does this
			t.seen = nil
			fits = min(fits, t.anyOf(f.Sources, f.NotSources, p.from), t.anyOf(f.Outside, f.NotOutside, p.to))
			t.remember(nil)
		}
		switch {
		case fits == rules.No:
		case fits == rules.CantTell && reflected != rules.No && f.reflects == "":
			return f, "The port forward in port_forward is for another interface. With NAT reflection it counts here too, and the relay can't see whether that is on for the whole firewall. Then the traffic gets another destination before the rules look at it."
		case fits == rules.CantTell && reflected != rules.No:
			return f, "The port forward in port_forward is for another interface. NAT reflection is on for it, so it may count here too, but the relay can't tell whether it does. Then the traffic gets another destination before the rules look at it."
		case fits == rules.CantTell:
			return f, "The port forward in port_forward may fit. If it does, the traffic gets another destination before the rules look at it, or an exception keeps it from one further down."
		case f.Kind == "exception":
			return nil, ""
		case f.LetsIn == notKnown:
			return f, "The port forward in port_forward fits, and OPNsense doesn't say whether it lets the traffic in without a rule."
		default:
			to, port, ok := t.inside(f, p.port)
			if !ok {
				return f, "The port forward in port_forward fits, but the relay can't tell to which address and port inside it sends the traffic."
			}
			p.to, p.port = to, port
			return f, ""
		}
	}
	return nil, ""
}

// version says whether a port forward is for this kind of address.
func (t *traffic) version(f *NATRule, to netip.Addr) rules.Answer {
	if f.IPVersion != "" && f.IPVersion != "4 and 6" && (f.IPVersion == "4") != to.Is4() {
		return rules.No
	}
	if f.Kind == "exception" || f.IPVersion == "4" || f.IPVersion == "6" { // an exception has no address inside
		return rules.Yes
	}
	v := 0
	if to.Is6() {
		v = 1
	}
	inside, been := t.holds[f.Inside]
	if !been {
		inside = t.hold(f.Inside)
		t.holds[f.Inside] = inside
	}
	switch {
	case len(inside.ranges[v]) > 0:
		return rules.Yes
	case inside.exact && f.IPVersion == "":
		return rules.No
	}
	return rules.CantTell
}

// reflectsTo says whether a port forward for other interfaces counts here too, with NAT reflection. That goes for each
// interface without a gateway that has an address of this kind. Without a value, a setting of the whole firewall decides,
// which the relay doesn't see.
// https://github.com/opnsense/core/blob/stable/26.7/src/opnsense/mvc/app/library/OPNsense/Firewall/ForwardRule.php
func (r *NATRule) reflectsTo(p *packet) rules.Answer {
	if r.Kind == "exception" || !slices.Contains([]string{"", "purenat", "enable"}, r.reflects) {
		return rules.No
	}
	if p.at.vpn != nil {
		return rules.CantTell // it has an address for each connection or none, and OPNsense doesn't say here which
	}
	if !slices.ContainsFunc(p.at.prefixes(), func(own netip.Prefix) bool { return own.Addr().Is4() == p.to.Is4() }) {
		return rules.No
	}
	if len(p.at.Gateways) > 0 {
		// Only a gateway that somebody chose for the interface counts, or one that came with its address. The list of
		// interfaces names each one in the network, also a second router, and doesn't say which it is.
		return rules.CantTell
	}
	if _, plain := literal(r.Inside); !plain && r.IPVersion == "" {
		return rules.CantTell // OPNsense looks for the kind of the address, and a name has none
	}
	if r.reflects == "" {
		return rules.CantTell
	}
	return rules.Yes
}

// inside is where a port forward sends traffic to this port.
func (t *traffic) inside(f *NATRule, asked int) (to netip.Addr, port int, ok bool) {
	s := t.hold(f.Inside)
	both := slices.Concat(s.ranges[0], s.ranges[1])
	if !s.exact || len(both) != 1 || both[0].From != both[0].To {
		return to, 0, false // several computers, and one of them gets it
	}
	to, port = both[0].From, asked
	if f.InsidePorts != "" && f.InsidePorts != "any" && f.InsidePorts != f.OutsidePorts {
		first := t.holdPorts("TCP " + f.InsidePorts)
		if !first.exact || len(first.ranges) != 1 || first.ranges[0][0] != first.ranges[0][1] {
			return to, 0, false
		}
		port = first.ranges[0][0]
		if _, err := strconv.Atoi(f.InsidePorts); err == nil && strings.ContainsAny(f.OutsidePorts, ":-") { // of a range, it is only the first one, see reached
			from, _, known := portRange(f.OutsidePorts)
			port, ok = port+asked-from, known
			return to, port, ok && port <= 65535
		}
	}
	return to, port, true
}

// stopsLeaving says that a rule for traffic that leaves the firewall can stop it. OPNsense lets all of it out by itself,
// with a rule without quick. Its own rules are not named here. The rules see the sender after the translation of its address,
// which is mostly that of the firewall, so nothing about the sender keeps a rule from fitting.
func (t *traffic) stopsLeaving(ctx context.Context, all []Rule, p packet) string {
	for i := range all {
		r := &all[i]
		if ctx.Err() != nil {
			return ""
		}
		if r.Automatic || r.NotApplied || r.Action == "pass" || r.Action == onlyMatches {
			continue
		}
		fits, misses := rules.Yes, []string(nil)
		t.seen = nil
		for _, q := range t.ask(r, p) {
			if q.name == "sources" || q.name == "source_port" {
				q.fits = max(q.fits, rules.CantTell)
			}
			if fits = min(fits, q.fits); q.fits == rules.No {
				misses = append(misses, q.name)
			}
		}
		t.remember(misses)
		if fits != rules.No {
			return "Rule " + ruleLabel(r) + " is also for traffic that leaves the firewall, and it can stop this one there."
		}
	}
	return ""
}

// vpnKind is one kind of VPN. OPNsense has rules for all connections of a kind together, whether somebody assigned an
// interface to one of them or not. The ids are fixed in its code.
// https://github.com/opnsense/core/tree/stable/26.7/src/etc/inc/plugins.inc.d (26 December 2026)
type vpnKind struct {
	id, name string
	names    []string // for a question
	devices  []string // how the devices of its connections begin
}

var vpnKinds = []vpnKind{
	{encID, "IPsec", []string{"ipsec", "enc0", "ipsec encapsulation", "all ipsec"}, []string{"enc", "ipsec"}},
	{"openvpn", "OpenVPN", []string{"openvpn", "openvpn (group)", "all openvpn"}, []string{"ovpn"}},
	{"wireguard", "WireGuard", []string{"wireguard", "wireguard (group)", "all wireguard"}, []string{"wg"}},
}

const (
	encID = "enc0" // OPNsense lists it as an interface as soon as IPsec is on, and the two others never
	// https://docs.opnsense.org/manual/vpnet.html#route-based-vti (26 December 2026)
	tunnelRules = "This interface belongs to an IPsec connection with routes. By itself, OPNsense looks at what comes in there with the rules for IPsec, and not with those for the interface. A setting can change that, and the relay does not see it."
	// https://man.freebsd.org/cgi/man.cgi?query=if_bridge (27 December 2026)
	bridgeRules = "Settings that the relay does not see say whether the rules for the bridge or those for the interfaces in it count."
)

// bridged reports whether traffic can stay inside a bridge, or come from one of the interfaces in it. to is nil when nobody knows it.
// What the firewall routes from a bridge to another interface is neither.
func (t *traffic) bridged(from, to *Network) bool {
	inOne := func(n *Network) bool {
		return n != nil && (n.inBridge || slices.Contains(t.tapped, n.vpn))
	}
	return inOne(from) || inOne(to) || to != nil && len(from.members) > 0 && len(to.members) > 0
}

const forVPN = "for a VPN without an interface of its own, name IPsec, OpenVPN or WireGuard"

func vpnBy(is func(*vpnKind) bool) *vpnKind {
	for i := range vpnKinds {
		if is(&vpnKinds[i]) {
			return &vpnKinds[i]
		}
	}
	return nil
}

// vpnNamed is the kind that somebody named in a question.
func vpnNamed(name string) *vpnKind {
	return vpnBy(func(k *vpnKind) bool { return slices.Contains(k.names, strings.ToLower(name)) })
}

// has reports whether an interface belongs to a connection of this kind.
func (k *vpnKind) has(n *Network) bool { return k.made(n.Device) }

// isIn reports whether an interface is a bridge with a connection of this kind in it.
func (k *vpnKind) isIn(n *Network) bool { return slices.ContainsFunc(n.members, k.made) }

func (k *vpnKind) made(device string) bool {
	return slices.ContainsFunc(k.devices, func(d string) bool { return strings.HasPrefix(device, d) })
}

// all stands for every connection of this kind.
func (k *vpnKind) all() *Network { return &Network{Name: k.name, ID: k.id, Device: k.id, vpn: k} }

// setting names what the relay can't see and what can make an answer about this kind wrong.
func (k *vpnKind) setting(field string) string {
	if k.id != encID {
		return ""
	}
	which := "net.enc.in.ipsec_filter_mask"
	if field == "to_interface" {
		which = "net.enc.out.ipsec_filter_mask"
	}
	return " The relay takes it that OPNsense looks at IPsec with these rules, as it does by itself. The tunable " + which + " can change that, and the relay does not see it."
}

// tunnel reports whether it is the interface of one IPsec connection with routes.
func (n *Network) tunnel() bool { return n.vpn == nil && strings.HasPrefix(n.Device, "ipsec") }

// settings says which rules OPNsense takes for this interface by itself, when a setting that the relay doesn't see can change it.
func (n *Network) settings() []string {
	switch {
	case n.tunnel():
		return []string{tunnelRules}
	case n.inBridge:
		return []string{"This interface is in a bridge. " + bridgeRules}
	case len(n.members) > 0:
		return []string{"This interface is a bridge. The relay takes it that OPNsense looks at what it routes from there only with the rules for the bridge, as it does by itself. With the tunable net.link.bridge.pfil_local_phys, those for the interfaces in it count too, and the relay does not see that."}
	}
	return nil
}

// asked says what the relay took for a name in a question that can stand for one connection or for all of a kind.
func (n *Network) asked(field, name string) []string {
	kind := vpnNamed(name)
	switch {
	case kind == nil:
		return nil
	case n.vpn != nil:
		return []string{field + " stands for every " + kind.name + " connection. If the one that is meant has an interface of its own in OPNsense, ask with that one." + kind.setting(field)}
	}
	return []string{field + " is only the interface that somebody gave this name. For every " + kind.name + " connection, ask with all " + kind.name + "."}
}

// interfaceFor is the interface that somebody named, or the one in whose network the address is.
func (t *traffic) interfaceFor(ctx context.Context, field, name string, ip netip.Addr) (*Network, error) {
	var found []*Network
	smallest := -1
	for i := range t.networks {
		n := &t.networks[i]
		if name != "" && (strings.EqualFold(n.Name, name) || strings.EqualFold(n.ID, name)) && n.vpn == nil {
			// One with a hidden name can't be asked for: the answer would tell whether a guess is right.
			if _, hidden := guard.Text(ctx, n.Name); hidden == "" {
				return n, nil
			}
		}
		if n.Enabled != nil && !bool(*n.Enabled) || n.Status == "down" {
			continue
		}
		for _, p := range n.prefixes() {
			if !p.Contains(ip) || p.Bits() < smallest {
				continue
			}
			if p.Bits() > smallest { // the smallest network counts, as in the routes
				found, smallest = nil, p.Bits()
			}
			if !slices.Contains(found, n) {
				found = append(found, n)
			}
		}
	}
	switch {
	case name != "":
		if kind := vpnNamed(name); kind != nil {
			return kind.all(), nil
		}
		return nil, t.askFor(ctx, field+": no interface has this name; "+forVPN, nil)
	case slices.ContainsFunc(t.loose, func(p netip.Prefix) bool { return p.Contains(ip) && p.Bits() >= smallest }):
		return nil, t.askFor(ctx, field+": the address is in the network of an interface that nobody assigned in OPNsense, such as that of a VPN, and the relay can't say which rules count there; "+forVPN, nil)
	case len(found) == 1:
		return found[0], nil
	case len(found) > 1:
		return nil, t.askFor(ctx, field+" is needed: the address is in the network of more than one interface. Name the right one; "+forVPN, found)
	}
	if field == "from_interface" {
		back, why := t.wayBack(ip)
		if t.byRoute = len(back) == 1 && !back[0].NotAssigned && back[0].vpn == nil; t.byRoute {
			return back[0], nil
		}
		return nil, t.askFor(ctx, "from_interface is needed: "+why+". Name the interface on which it comes in; "+forVPN, back)
	}
	return nil, t.askFor(ctx, field+" is needed: the address is in no network of an interface. For the internet, take the one with the default route; "+forVPN, nil)
}

// wayBack are the interfaces of the firewall's own route back to an address: those with the smallest network in the routing table
// that has it. The default route only counts for a public address, because a private one can also be behind a VPN without a route.
// why is for when it isn't exactly one.
func (t *traffic) wayBack(ip netip.Addr) (back []*Network, why string) {
	smallest := -1
	for i := range t.networks {
		n := &t.networks[i]
		if n.Enabled != nil && !bool(*n.Enabled) || n.Status == "down" {
			if slices.ContainsFunc(n.prefixes(), func(p netip.Prefix) bool { return p.Contains(ip) }) {
				return nil, "the address is in no network of an interface that is on"
			}
			continue
		}
		for _, route := range n.routes {
			p, err := netip.ParsePrefix(route)
			if one, err2 := netip.ParseAddr(route); err2 == nil {
				p, err = netip.PrefixFrom(one, one.BitLen()), nil
			}
			bits := p.Bits()
			switch {
			case route == "default" && guard.HasPublicAddress(ip.String()):
				bits = 0
			case route == "default" || err != nil && strings.Contains(route, ":"): // such as fe80::%igb0/64, which leads to no other network
				continue
			case err != nil:
				return nil, "the firewall has a route that the relay can't read"
			case !p.Contains(ip):
				continue
			}
			if bits > smallest {
				back, smallest = nil, bits
			}
			if bits == smallest && !slices.Contains(back, n) {
				back = append(back, n)
			}
		}
	}
	switch {
	case len(back) == 0:
		return nil, "the address is in no network of an interface, and no route back to it says more"
	case len(back) > 1:
		return back, "more than one interface has a route back to the address"
	}
	t.byDefault = smallest == 0 && slices.Contains(back[0].routes, "default")
	return back, "the route back leads to an interface that no rule names"
}

// askFor says why somebody has to name another interface, and lists those that can be meant. Without any, that is all of them.
func (t *traffic) askFor(ctx context.Context, why string, can []*Network) error {
	var list []string
	for i := range t.networks {
		n := &t.networks[i]
		// One with a hidden name can't be asked for.
		if _, hidden := guard.Text(ctx, n.Name); hidden != "" || n.NotAssigned || len(can) != 0 && !slices.Contains(can, n) {
			continue
		}
		says := nextcall.Quote(n.Name)
		if n.DefaultWay {
			says += " (default route)"
		}
		list = append(list, says)
	}
	return &nextcall.Error{Why: why, Call: nextcall.Call("list_interfaces", map[string]any{"device": t.device}), OnDevice: list}
}

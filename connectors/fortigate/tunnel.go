// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/besfort-ai/besfort/pkg/sdk"
)

// The settings of a VPN hold its key, so the relay always names the fields that it wants.
const (
	phase1Fields = "name|type|interface|ike-version|mode|authmethod|ip-version|remote-gw|remotegw-ddns|proposal|dhgrp|aggregate-member"
	phase2Fields = "name|phase1name|proposal|pfs|dhgrp|src-addr-type|src-subnet|src-name|src-start-ip|src-end-ip|dst-addr-type|dst-subnet|dst-name|dst-start-ip|dst-end-ip"
)

// onlyFields are the fields that the relay asks for at an address with secrets behind it.
var onlyFields = map[string]string{PathVPNPhase1: phase1Fields, PathVPNPhase2: phase2Fields}

// TunnelArgs names one tunnel.
type TunnelArgs struct {
	Device string `json:"device,omitempty" jsonschema:"Name of the device, as list_devices gives it. Leave out when there is only one."`
	Tunnel string `json:"tunnel" jsonschema:"The whole name of the tunnel, as list_vpn_tunnels gives it."`
}

// TunnelReport is what the FortiGate says about one tunnel, step by step.
type TunnelReport struct {
	VersionNote string          `json:"version_note,omitempty"`
	Device      string          `json:"device"`
	Tunnel      string          `json:"tunnel"`
	Status      string          `json:"status"` // as in list_vpn_tunnels
	Steps       []TunnelStep    `json:"steps"`
	Settings    *TunnelSettings `json:"settings_to_compare,omitempty"`
	Networks    []TunnelNetwork `json:"networks"` // at most maxNetworks, those that are down first
	Total       int             `json:"networks_total"`
	Next        string          `json:"next"`
	Note        string          `json:"note"`
}

// TunnelStep is one thing that has to be right.
type TunnelStep struct {
	Step   string `json:"step"`
	Result string `json:"result"` // fine, problem or not known
	Detail string `json:"detail"`
}

// TunnelSettings are those that have to be the same on the other side, or fit to it.
// Encryption and Groups can be several, with a space between them. They stay one text, so that the guard sees all of it.
type TunnelSettings struct {
	RemoteGateway string   `json:"remote_gateway,omitempty"`
	IKEVersion    string   `json:"ike_version,omitempty"`
	Mode          string   `json:"mode,omitempty"`
	SignIn        string   `json:"authentication,omitempty"`
	Encryption    string   `json:"phase1_encryption,omitempty"`
	Groups        string   `json:"phase1_dh_groups,omitempty"`
	NotSent       []string `json:"not_sent,omitempty"`
}

// TunnelNetwork is one phase 2: a network here and one on the other side.
type TunnelNetwork struct {
	Name       string   `json:"name"`
	Status     string   `json:"status"` // up, down or unknown
	Own        string   `json:"own_network,omitempty"`
	Far        string   `json:"far_network,omitempty"`
	Encryption string   `json:"phase2_encryption,omitempty"`
	Groups     string   `json:"phase2_dh_groups,omitempty"` // only with PFS
	PFS        string   `json:"pfs,omitempty"`
	NotSent    []string `json:"not_sent,omitempty"`
}

const (
	stepFine    = "fine"
	stepProblem = "problem"

	maxNetworks = 50
)

type phase1 struct {
	Name      string `json:"name"`
	Type      string `json:"type"`
	Interface string `json:"interface"`
	IKE       string `json:"ike-version"`
	Mode      string `json:"mode"`
	Auth      string `json:"authmethod"`
	Gateway   string `json:"remote-gw"`
	DDNS      string `json:"remotegw-ddns"`
	IPVersion string `json:"ip-version"`
	Aggregate string `json:"aggregate-member"`
	Proposal  string `json:"proposal"`
	Groups    string `json:"dhgrp"`
}

type phase2 struct {
	Name     string `json:"name"`
	Phase1   string `json:"phase1name"`
	Proposal string `json:"proposal"`
	PFS      string `json:"pfs"`
	Groups   string `json:"dhgrp"`
	SrcType  string `json:"src-addr-type"`
	Src      string `json:"src-subnet"`
	SrcName  string `json:"src-name"`
	SrcFrom  string `json:"src-start-ip"`
	SrcTo    string `json:"src-end-ip"`
	DstType  string `json:"dst-addr-type"`
	Dst      string `json:"dst-subnet"`
	DstName  string `json:"dst-name"`
	DstFrom  string `json:"dst-start-ip"`
	DstTo    string `json:"dst-end-ip"`
}

// gateway is the address of the other side, in words.
func (p *phase1) gateway() string {
	switch {
	case p.Type == "dynamic":
		return "no fixed one: the other sides dial in"
	case p.Type == "ddns":
		return p.DDNS
	case p.IPVersion == "6":
		return "an IPv6 address, which the relay does not read"
	case p.Gateway == "0.0.0.0":
		return ""
	}
	return p.Gateway
}

// side is the network on one side of a phase 2, in words. "" when the FortiGate didn't send its kind.
func side(kind, subnet, name, from, to string) string {
	switch kind {
	case "subnet":
		return ipMaskToPrefix(subnet)
	case "ip":
		return from
	case "range":
		return from + " to " + to
	case "name":
		return "the address object " + name
	case "":
		return ""
	}
	return "of a kind that the relay does not read, such as IPv6"
}

var errNoTunnel = errors.New("there is no IPsec tunnel with this name; list_vpn_tunnels shows the names, and upper and lower case count")

// ExplainTunnel says what is right and what isn't for one tunnel, as far as this side can know it.
func (c *Client) ExplainTunnel(ctx context.Context, a TunnelArgs) (*TunnelReport, error) {
	if a.Tunnel == "" {
		return nil, &sdk.ArgError{Err: errors.New("tunnel is needed: the whole name, as list_vpn_tunnels gives it")}
	}
	tunnels, err := c.VPNTunnels(ctx)
	if err != nil {
		return nil, err
	}
	var first []entry[phase1]
	var second []entry[phase2]
	_, err1 := c.get(ctx, PathVPNPhase1, &first)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	_, err2 := c.get(ctx, PathVPNPhase2, &second)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	asked, err := asShown(c.shown(ctx), a.Tunnel, func(yield func(string) bool) {
		for _, e := range first {
			if !yield(e.raw.Name) {
				return
			}
		}
		for _, t := range tunnels {
			if !yield(t.Name) {
				return
			}
		}
	})
	if err != nil {
		return nil, &sdk.ArgError{Err: err}
	}
	at := slices.IndexFunc(first, func(e entry[phase1]) bool { return e.raw.Name == asked })
	if at < 0 { // list_vpn_tunnels shows each one that dialed in, with the name of the tunnel and a number
		if at = slices.IndexFunc(first, func(e entry[phase1]) bool { return e.raw.Type == "dynamic" && isCopy(asked, e.raw.Name) }); at >= 0 {
			asked = first[at].raw.Name
		}
	}
	r := &TunnelReport{Device: c.name, Tunnel: asked, Status: "unknown", Steps: []TunnelStep{}, Networks: []TunnelNetwork{},
		Note: "This is what this FortiGate says about its own side. The relay never asks for the key of a tunnel and never passes it on, and it sees no routes, no log and nothing of the other side."}
	step := func(name, result, format string, args ...any) {
		r.Steps = append(r.Steps, TunnelStep{name, result, fmt.Sprintf(format, args...)})
	}
	dialUp := at >= 0 && first[at].raw.Type == "dynamic"
	other := func(name string) bool { // a tunnel with settings of its own
		return slices.ContainsFunc(first, func(e entry[phase1]) bool { return e.raw.Name == name })
	}
	state, seen := Tunnel{}, false
	dialedIn, unclear := 0, false // of those that dialed in, only one with a network that is up counts
	for _, t := range tunnels {
		switch {
		case !dialUp && t.Name == asked:
			state, seen = t, true
		case dialUp && isCopy(t.Name, asked) && !other(t.Name):
			if t.Status == "up" || t.Status == "partly up" {
				dialedIn++
			}
			unclear = unclear || t.Status == "unknown"
		}
	}
	if at < 0 && !seen && err1 == nil {
		return nil, &sdk.ArgError{Err: errNoTunnel}
	}
	if seen {
		r.Status = state.Status
	}

	// 1. The settings.
	var one phase1
	switch {
	case err1 != nil:
		step("settings", notKnown, "The relay could not read them: %v.", err1)
	case at < 0:
		step("settings", notKnown, "The FortiGate lists this tunnel, but not among the VPNs with an interface of their own. The relay reads only those.")
	default:
		one = first[at].raw
		r.Settings = &TunnelSettings{RemoteGateway: one.gateway(), IKEVersion: one.IKE, Mode: one.Mode, SignIn: signIn(one.Auth), Encryption: one.Proposal, Groups: one.Groups,
			NotSent: first[at].notSent("type", "interface", "ike-version", "authmethod", "proposal", "dhgrp")}
		if one.IKE == "2" {
			r.Settings.Mode = "" // only version 1 has two
		}
	}
	states := map[string]string{}
	for _, s := range state.Selectors {
		states[s.Name] = s.Status
	}
	noOwner := false // a network of which the FortiGate didn't say to which tunnel it belongs
	for _, e := range second {
		noOwner = noOwner || e.notSent("phase1name") != nil
		if p := e.raw; p.Phase1 == asked {
			n := TunnelNetwork{Name: p.Name, Status: "unknown", Encryption: p.Proposal, PFS: p.PFS, NotSent: e.notSent("proposal", "pfs", "src-addr-type", "dst-addr-type"),
				Own: side(p.SrcType, p.Src, p.SrcName, p.SrcFrom, p.SrcTo), Far: side(p.DstType, p.Dst, p.DstName, p.DstFrom, p.DstTo)}
			if p.PFS == "enable" {
				n.Groups = p.Groups
			}
			if s := states[p.Name]; s == "up" || s == "down" {
				n.Status = s
			}
			r.Networks = append(r.Networks, n)
		}
	}
	if at >= 0 {
		switch {
		case err2 != nil:
			step("settings", notKnown, "The relay could not read the networks that go into the tunnel (phase 2): %v.", err2)
		case len(r.Networks) == 0 && (noOwner || len(state.Selectors) > 0 || dialedIn > 0):
			step("settings", notKnown, "The FortiGate does not say which networks (phase 2) belong to this tunnel.")
		case len(r.Networks) == 0:
			step("settings", stepProblem, "The tunnel has no phase 2, so nothing says which networks go into it. Add one.")
		default:
			step("settings", stepFine, "The tunnel is set up, with the networks that go into it: %d (phase 2).", len(r.Networks))
		}
	}

	r.Total = len(r.Networks)
	slices.SortStableFunc(r.Networks, func(a, b TunnelNetwork) int {
		order := map[string]int{"down": 0, "unknown": 1, "up": 2}
		return order[a.Status] - order[b.Status]
	})
	r.Networks = r.Networks[:min(len(r.Networks), maxNetworks)]

	// 2. The interfaces.
	var noZones, noPorts error
	n, err := c.network(ctx, func(what string, err error) error {
		if what == "the zones" {
			noZones = errors.Join(noZones, err)
		} else {
			noPorts = err
		}
		return ctx.Err()
	})
	if err != nil {
		return nil, err
	}
	find := func(name string) *Interface {
		if i, ok := n.ports[name]; ok && name != "" {
			return &i
		}
		return nil
	}
	if noPorts != nil {
		step("interfaces", notKnown, "The relay could not read them: %v.", noPorts)
	} else {
		if own := find(asked); own != nil && own.Status == "down" {
			step("interfaces", stepProblem, "The interface of the tunnel is switched off. Switch it on.")
		}
		switch out := find(one.Interface); {
		case out == nil:
			step("interfaces", notKnown, "The relay can't tell which interface the tunnel goes out on.")
		case out.Status == "down":
			step("interfaces", stepProblem, "The tunnel goes out on %s, and this interface is switched off.", out.Name)
		case out.Address == "" && out.Mode == "static" && out.own == nil && !slices.Contains(out.NotSent, "ip"):
			step("interfaces", stepProblem, "The tunnel goes out on %s, and this interface has no address.", out.Name)
		case out.Status != "up":
			step("interfaces", notKnown, "The tunnel goes out on %s. The FortiGate doesn't say whether this interface is switched on.", out.Name)
		default:
			step("interfaces", stepFine, "The tunnel goes out on %s, and this interface is switched on. The relay does not see whether its cable or its line works.", out.Name)
		}
	}

	// 3. The rules.
	// Without an interface of its own, or as a part of an aggregate, no rule has to name this tunnel.
	byName := at >= 0 && one.Aggregate == "disable"
	noRule, err := c.tunnelRules(ctx, asked, n, noZones != nil || !byName, step)
	if err != nil {
		return nil, err
	}

	// 4. The connection.
	up, down := 0, 0
	for _, s := range state.Selectors {
		switch s.Status {
		case "up":
			up++
		case "down":
			down++
		}
	}
	nothingBack := up > 0 && state.BytesIn != nil && *state.BytesIn == 0 && state.BytesOut != nil && *state.BytesOut > 0
	switch {
	case dialedIn > 0:
		step("connection", stepFine, "The other sides dial in to this tunnel, and right now %d of them are connected.", dialedIn)
	case unclear:
		step("connection", notKnown, "The other sides dial in to this tunnel. The FortiGate does not say whether one of them is connected.")
	case dialUp:
		step("connection", notKnown, "Nobody is connected right now. The other side has to begin: this FortiGate only waits for it.")
	case !seen:
		step("connection", notKnown, "The FortiGate has the settings of this tunnel, but does not list it among those that run.")
	case r.Status == "unknown":
		step("connection", notKnown, "The FortiGate does not say how the connection is.")
	case nothingBack:
		step("connection", notKnown, "The tunnel is up and this side sends, but nothing has come in, as far as the FortiGate counts. It does not say since when, so that is normal for a new tunnel, and also when only this side has something to send. Otherwise something is wrong.")
	case up > 0 && down == 0:
		step("connection", stepFine, "The tunnel is up for all networks that the FortiGate lists for it.")
	case up > 0:
		step("connection", notKnown, "The tunnel is up for %d of its networks and down for %d. So both sides reach each other, and the sign-in works. A network can be down only because nobody sends anything there.", up, down)
	default:
		step("connection", notKnown, "The tunnel is down. That can be normal while nobody sends anything through it. The FortiGate does not say here how far the two sides came.")
	}
	c.mu.Lock()
	r.VersionNote = VersionNote(c.version)
	c.mu.Unlock()
	r.Next = next(r, dialUp, dialedIn > 0, noRule, up, down, nothingBack)
	return r, ctx.Err()
}

// isCopy reports whether the FortiGate made this name for somebody who dialed in: the name of the tunnel, _ and a number.
func isCopy(name, tunnel string) bool {
	number, ok := strings.CutPrefix(name, tunnel+"_")
	return ok && number != "" && strings.Trim(number, "0123456789") == ""
}

func signIn(method string) string {
	switch method {
	case "psk":
		return "a key that both sides have (pre-shared key)"
	case "signature":
		return "a certificate"
	}
	return method
}

// tunnelRules looks whether a rule lets traffic into the tunnel, and out of it. none says it when there is surely
// no such rule: "no rule", or "no active rule" when one names the tunnel but is switched off or denies.
func (c *Client) tunnelRules(ctx context.Context, tunnel string, n network, unread bool, step func(name, result, format string, args ...any)) (none string, err error) {
	all, err := c.Policies(ctx)
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	if err != nil {
		step("rules", notKnown, "The relay could not read them: %v.", err)
		return "", nil
	}
	in := []string{tunnel, "any"}
	for zone, members := range n.zones {
		unread = unread || zone == "" || slices.Contains(members, "") // a name that the FortiGate left out
		if slices.Contains(members, tunnel) {
			in = append(in, zone)
		}
	}
	var into, out []string
	named := false
	for _, p := range all {
		names := func(list []string) bool {
			return slices.ContainsFunc(list, func(n string) bool { return slices.Contains(in, n) })
		}
		unread = unread || len(p.From) == 0 || len(p.To) == 0 || slices.ContainsFunc(p.NotSent, func(f string) bool { return slices.Contains([]string{"status", "action", "srcintf", "dstintf"}, f) })
		named = named || slices.ContainsFunc(slices.Concat(p.From, p.To), func(n string) bool { return n != "any" && slices.Contains(in, n) })
		if !p.Enabled || p.Action != "accept" {
			continue
		}
		if names(p.To) {
			into = append(into, fmt.Sprint(p.ID))
		}
		if names(p.From) {
			out = append(out, fmt.Sprint(p.ID))
		}
	}
	for _, way := range []struct {
		what  string
		rules []string
	}{{"into the tunnel", into}, {"out of the tunnel", out}} {
		switch {
		case len(way.rules) > 0:
			few := way.rules[:min(len(way.rules), 10)]
			more := ""
			if len(few) < len(way.rules) {
				more = fmt.Sprintf(" and %d more", len(way.rules)-len(few))
			}
			step("rules", stepFine, "Rules that are switched on and let traffic %s: %s%s. For one computer and one port, ask find_deciding_rule.", way.what, strings.Join(few, ", "), more)
		case unread:
			step("rules", notKnown, "The relay found no rule that lets traffic %s, but it can not see everything that belongs to this.", way.what)
		default:
			step("rules", stepProblem, "No rule that is switched on lets traffic %s. That is fine only when nothing has to go this way.", way.what)
		}
	}
	switch {
	case unread || into != nil || out != nil:
		return "", nil
	case named:
		return "no active rule", nil
	}
	return "no rule", nil
}

// next says what somebody can do now, the likely thing first.
func next(r *TunnelReport, dialUp, connected bool, noRule string, up, down int, nothingBack bool) string {
	problem := func(name string) bool {
		return slices.ContainsFunc(r.Steps, func(s TunnelStep) bool { return s.Step == name && s.Result == stepProblem })
	}
	const routes = " The FortiGate also needs a route into the tunnel to the networks on the other side, and the relay doesn't see routes."
	const traffic = "First send something through the tunnel, such as a ping to a computer on the other side, and ask again: a FortiGate usually builds it up only then. "
	const compare = " Read settings_to_compare and networks to whoever looks after the other side: IKE version, encryption, groups and PFS have to fit there, and the two networks have to be the other way round."
	switch {
	case problem("settings") || problem("interfaces"):
		return "Repair what steps calls a problem first."
	// https://community.fortinet.com/t5/FortiGate/Troubleshooting-Tip-IKE-error-no-policy-configured/ta-p/293044 (27 December 2026)
	case noRule == "no rule" && up == 0 && !connected:
		return "Make the rules for this tunnel first. As long as no rule names its interface, a FortiGate doesn't build up the tunnel at all." + routes
	case noRule != "" && up == 0 && !connected:
		return "Look at the rules for this tunnel first: those that name it are switched off or deny, so nothing gets through." + routes
	case nothingBack:
		return "Ask again in some minutes. If still nothing has come in, and something should: ask the other side whether its rules let the answers back into the tunnel, and whether it has a route to the networks here."
	case up > 0 && down > 0:
		return traffic + "Only some networks are down, so look at those in networks with the status down: their addresses, the encryption and PFS of phase 2." + compare
	case up > 0 || connected:
		return "The VPN itself stands. If something behind it can't be reached, look at one computer and one port with find_deciding_rule, and at the routes on both sides."
	case dialUp:
		return "Look at the other side, which has to begin: whether it reaches this FortiGate at UDP ports 500 and 4500." + compare
	case down > 0:
		return traffic + "Nothing on this side explains it for sure. Ask whether the other side is on and has a new address, and whether UDP ports 500 and 4500 are open between the two." + compare +
			" The keys can't be compared here: when in doubt, set a new one on both sides. The VPN events in the log of the FortiGate name the step at which it stops."
	}
	return "The relay can't say more. Look at the tunnel on the FortiGate itself, and at the VPN events in its log."
}

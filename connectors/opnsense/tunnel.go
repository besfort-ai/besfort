// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/besfort-ai/besfort/internal/guard"
	"github.com/besfort-ai/besfort/internal/rules"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

// TunnelArgs names one tunnel.
type TunnelArgs struct {
	Device string `json:"device,omitempty" jsonschema:"Name of the device, as list_devices gives it. Leave out when there is only one."`
	Tunnel string `json:"tunnel" jsonschema:"The whole name of the tunnel, as list_vpn_tunnels gives it."`
}

// TunnelReport is what the firewall says about one IPsec connection, step by step.
type TunnelReport struct {
	VersionNote string          `json:"version_note,omitempty"`
	Device      string          `json:"device"`
	Tunnel      string          `json:"tunnel"`
	Status      string          `json:"status"` // as in list_vpn_tunnels
	Steps       []TunnelStep    `json:"steps"`
	Settings    *TunnelSettings `json:"settings_to_compare"`
	Next        string          `json:"next"`
	Note        string          `json:"note"`
}

// TunnelStep is one thing that has to be right.
type TunnelStep struct {
	Step   string `json:"step"`
	Result string `json:"result"` // fine, problem or not known
	Detail string `json:"detail"`
}

// TunnelSettings are those that have to fit to the other side.
type TunnelSettings struct {
	Own         string   `json:"own_address,omitempty"`
	Remote      string   `json:"remote_gateway,omitempty"`
	OwnID       string   `json:"own_id,omitempty"`
	RemoteID    string   `json:"remote_id,omitempty"`
	Version     string   `json:"ike_version,omitempty"`
	OwnProof    string   `json:"own_authentication,omitempty"`
	RemoteProof string   `json:"remote_authentication,omitempty"`
	NotSent     []string `json:"not_sent,omitempty"`
}

const (
	stepFine    = "fine"
	stepProblem = "problem"
	stepUnknown = "not known"
)

// ofOPNsense is the name of a connection that somebody made in OPNsense. For any other, it always says that it isn't connected.
// https://github.com/opnsense/core/blob/stable/26.7/src/opnsense/mvc/app/controllers/OPNsense/IPsec/Api/SessionsController.php (26 December 2026)
var ofOPNsense = regexp.MustCompile(`^(con.*|[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})$`)

// ExplainTunnel says what is right and what isn't for one IPsec connection, as far as this side can know it.
func (c *Client) ExplainTunnel(ctx context.Context, a TunnelArgs) (*TunnelReport, error) {
	bad := func(text string) (*TunnelReport, error) { return nil, &sdk.ArgError{Err: errors.New(text)} }
	if a.Tunnel == "" {
		return bad("tunnel is needed: the whole name, as list_vpn_tunnels gives it")
	}
	st, err := c.version(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := list[connection](ctx, c, ipsecPath)
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return bad("OPNsense lists no IPsec connection. It lists them only while the service runs, so look whether IPsec is switched on there")
	}
	// One with a hidden name can't be asked for: the answer would tell whether a guess is right.
	_, hidden := guard.Text(ctx, a.Tunnel)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	rows = slices.DeleteFunc(rows, func(r connection) bool { return hidden != "" || r.tunnel().Name != a.Tunnel })
	switch len(rows) {
	case 0:
		return bad("there is no IPsec connection with this name; list_vpn_tunnels shows the names, and upper and lower case count. One that is switched off is not in that list, and this tool knows only the kind ipsec")
	case 1:
	default:
		return bad(fmt.Sprintf("%d IPsec connections have this name, so the relay can't tell which one is meant. Give each a description of its own in OPNsense. An older tunnel with several networks can have several lines with one name, and the relay can't tell those apart", len(rows)))
	}
	one := &rows[0]
	t := one.tunnel()
	r := &TunnelReport{VersionNote: st.VersionNote, Device: c.name, Tunnel: a.Tunnel, Status: t.Status, Settings: one.settings(),
		Note: "This is what this OPNsense says about its own side. The relay does not see the networks of the tunnel, its encryption, its key, the routes or the log, and nothing of the other side."}
	step := func(name, result, format string, args ...any) {
		r.Steps = append(r.Steps, TunnelStep{name, result, fmt.Sprintf(format, args...)})
	}

	// 1. The settings.
	switch {
	case one.Loaded == nil:
		step("settings", stepUnknown, "OPNsense does not say whether IPsec runs with the settings of this connection.")
	case !bool(*one.Loaded):
		step("settings", stepProblem, "OPNsense still lists this connection, but IPsec runs without settings for it. Somebody switched it off or deleted it.")
	default:
		step("settings", stepFine, "IPsec runs with the settings of this connection.")
	}

	// 2. The address that it goes out from.
	networks, noNetworks := c.networks(ctx)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if noNetworks != nil {
		step("interfaces", stepUnknown, "The relay could not read them: %v.", noNetworks)
	} else {
		goesOut(string(one.Own), networks, step)
	}

	// 3. The rules.
	all, err := c.rules(ctx)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	noRule := false
	if err != nil {
		step("rules", stepUnknown, "The relay could not read them: %v.", err)
	} else {
		noRule = outOfTunnel(all, networks, noNetworks != nil, step)
	}

	// 4. The connection.
	up := t.Status == "up"
	nothingBack := up && one.In != nil && *one.In == 0 && one.Out != nil && *one.Out > 0
	begun := bool(one.Connected)
	switch {
	case nothingBack:
		step("connection", stepUnknown, "The tunnel is up and this side sends, but nothing has come in since it was built or last renewed. That is normal just after that, and when only this side has something to send. Otherwise something is wrong.")
	case up:
		step("connection", stepFine, "At least one tunnel for traffic is up. OPNsense does not say here whether others of this connection are missing.")
	case begun:
		step("connection", stepProblem, "The two sides have begun or try to, but no tunnel for traffic is there. OPNsense does not say here how far they came.")
	case !ofOPNsense.MatchString(string(one.Name)):
		step("connection", stepUnknown, "No tunnel for traffic is there. That can be normal while nobody sends anything through it. This connection comes from a file of its own, and for those OPNsense does not say whether it tries.")
	default:
		step("connection", stepUnknown, "No tunnel is there, and OPNsense isn't trying to build one right now. That can be normal while nobody sends anything through it.")
	}
	r.Next = r.next(up, begun, noRule, nothingBack)
	return r, ctx.Err()
}

func (r *connection) settings() *TunnelSettings {
	s := &TunnelSettings{Own: string(r.Own), Remote: string(r.Remote), OwnID: string(r.OwnID), RemoteID: string(r.RemoteID), Version: string(r.Version), OwnProof: string(r.OwnProof), RemoteProof: string(r.RemoteProof)}
	for _, f := range []struct{ name, value string }{{"own_address", s.Own}, {"remote_gateway", s.Remote}, {"own_id", s.OwnID}, {"remote_id", s.RemoteID}, {"ike_version", s.Version}, {"own_authentication", s.OwnProof}, {"remote_authentication", s.RemoteProof}} {
		if f.value == "" {
			s.NotSent = append(s.NotSent, f.name)
		}
	}
	return s
}

// goesOut looks whether the firewall has the address that a connection goes out from.
func goesOut(own string, networks []Network, step func(name, result, format string, args ...any)) {
	ip, err := netip.ParseAddr(strings.TrimSpace(own))
	if err != nil || ip.IsUnspecified() { // any address, a name, or more than one
		step("interfaces", stepUnknown, "The connection isn't bound to one address of this firewall, so the relay can't tell which interface it goes out on.")
		return
	}
	var off, unsure *Network
	for i := range networks {
		n := &networks[i]
		if !slices.ContainsFunc(n.prefixes(), func(p netip.Prefix) bool { return p.Addr().Unmap() == ip.Unmap() }) {
			continue
		}
		// OPNsense passes on what the system says about the link.
		// https://github.com/opnsense/core/blob/stable/26.7/src/opnsense/mvc/app/controllers/OPNsense/Interfaces/Api/OverviewController.php (27 December 2026)
		switch {
		case n.Enabled != nil && !bool(*n.Enabled) || slices.Contains([]string{"down", "no carrier", "no ring"}, n.Status):
			off = n
		case n.Status == "up" || n.Status == "associated":
			step("interfaces", stepFine, "The connection goes out from %s, the address of %s. The relay does not see whether the line behind it works.", ip, n.Name)
			return
		default:
			unsure = n
		}
	}
	switch {
	case unsure != nil:
		step("interfaces", stepUnknown, "The connection goes out from %s, the address of %s. The relay does not know what the state of this interface means: %q.", ip, unsure.Name, unsure.Status)
		return
	case off != nil:
		step("interfaces", stepProblem, "The connection goes out from %s, the address of %s, and this interface is switched off, down or without a link. A cable that is out looks like that, too.", ip, off.Name)
		return
	}
	step("interfaces", stepProblem, "The connection goes out from %s, and no interface of this firewall has this address now.", ip)
}

// outOfTunnel looks whether a rule lets in what comes out of IPsec. none is true when there is surely no such rule.
func outOfTunnel(all []Rule, networks []Network, unread bool, step func(name, result, format string, args ...any)) (none bool) {
	t := newTranslator(networks, nil)
	at := vpnNamed("ipsec").all()
	var pass []string
	for i := range all {
		r := &all[i]
		if !r.Enabled || r.NotApplied || r.Automatic || r.Action != "pass" || r.Direction == "out" {
			continue
		}
		switch t.on(r.Interfaces, r.ids, r.AllBut, at) {
		case rules.Yes:
			pass = append(pass, ruleLabel(r))
		case rules.CantTell:
			unread = true
		}
	}
	// Such a connection can have rules of its own, after a change of a setting.
	unread = unread || slices.ContainsFunc(networks, func(n Network) bool { return n.tunnel() })
	switch {
	case len(pass) > 0:
		few, more := pass[:min(len(pass), 10)], ""
		if len(few) < len(pass) {
			more = fmt.Sprintf(" and %d more", len(pass)-len(few))
		}
		step("rules", stepFine, "Rules that are switched on and let something in from IPsec: %s%s. They count for all IPsec connections together.", strings.Join(few, ", "), more)
	case unread:
		step("rules", stepUnknown, "The relay found no rule that surely lets something in from IPsec, but it can't tell that for every rule.")
	default:
		step("rules", stepProblem, "No rule that is switched on lets anything in from IPsec. That is fine only when the other side never has to begin."+vpnNamed("ipsec").setting("from_interface"))
		return true
	}
	return false
}

// next says what somebody can do now, the likely thing first.
func (r *TunnelReport) next(up, begun, noRule, nothingBack bool) string {
	const (
		compare = " Read settings_to_compare to whoever looks after the other side: the addresses and the ids have to be the other way round there, and the IKE version has to fit. Then compare the networks, the encryption and PFS by eye: they stand in OPNsense under VPN > IPsec > Connections, or, for an older one, under its tunnel settings."
		log     = " The log under VPN > IPsec > Log File names the step at which it stops."
		inside  = "find_deciding_rule answers for one computer and one port: with from_interface IPsec for what comes out of the tunnel, and with to_interface IPsec for what goes in."
	)
	problem := func(name string) bool {
		return slices.ContainsFunc(r.Steps, func(s TunnelStep) bool { return s.Step == name && s.Result == stepProblem })
	}
	switch {
	case problem("settings") || !up && problem("interfaces"):
		return "Repair what steps calls a problem first."
	case nothingBack:
		return "Ask again in some minutes. If still nothing has come in, and something should: ask the other side whether its rules let the answers back into the tunnel, and whether it has a route to the networks here."
	case up && noRule:
		return "The VPN itself stands. When the other side has to reach something here, make a rule for the interface IPsec. " + inside
	case up:
		return "The VPN itself stands. If something behind it can't be reached: " + inside + " Then look at the routes on both sides."
	case begun:
		return "Nothing on this side explains it for sure. Ask whether the other side is on and has a new address, and whether UDP ports 500 and 4500 are open between the two." + compare + log
	}
	return "A connection can wait until traffic wants to go through it, or until the other side begins. So ping a computer on the other side, and ask again. If nothing changes, look at the log." + log + compare
}

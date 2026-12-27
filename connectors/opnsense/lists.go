// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense

import (
	"context"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// Alias is a named list of addresses, networks or ports.
type Alias struct {
	Name        string   `json:"name"`
	Type        string   `json:"type"`
	Enabled     bool     `json:"enabled"`
	Description string   `json:"description,omitempty"`
	Content     []string `json:"content"`
	More        int      `json:"more_content,omitempty"` // entries that are not shown
	// Now is how many addresses are in it now, for one that is filled from a name or a web address.
	Now     text   `json:"addresses_now,omitempty"`
	Updated string `json:"updated,omitempty"`

	all    []string // the content, also what is not shown
	silent bool     // OPNsense didn't say what the content is
}

// shownContent is how many entries of an alias one answer has. A list from the internet can be long.
const shownContent = 200

// aliases reads the lists. One that is fetched from a web page can come with a name and a password.
// Those two fields are not read at all.
func (c *Client) aliases(ctx context.Context) ([]Alias, error) {
	rows, err := list[struct {
		Name        string `json:"name"`
		Type        string `json:"type"`
		Enabled     *flag  `json:"enabled"`
		Description text   `json:"description"`
		Content     *text  `json:"content"`
		Now         text   `json:"current_items"`
		Updated     text   `json:"last_updated"`
	}](ctx, c, aliasesPath)
	if err != nil {
		return nil, err
	}
	all := []Alias{}
	for _, r := range rows {
		if r.Name == "" || r.Type == "" || r.Enabled == nil {
			return nil, c.failed(aliasesPath, fmt.Errorf("%w: an entry has no name or no type, or does not say whether it is on", ErrIncomplete))
		}
		a := Alias{Name: r.Name, Type: r.Type, Enabled: bool(*r.Enabled), Description: string(r.Description), Content: []string{}, Now: r.Now, Updated: string(r.Updated)}
		signs := "\r\n"
		if r.Type == "authgroup" {
			signs = "," // here OPNsense writes the names of the groups in one line
		}
		if r.Content == nil {
			a.silent, r.Content = true, new(text)
		}
		content := entries(*r.Content, signs)
		a.all = content
		a.Content = append(a.Content, shownEntries(r.Type, content)...)
		a.More = len(content) - len(a.Content)
		if a.silent {
			a.Content = []string{notSaid}
		}
		all = append(all, a)
	}
	return all, nil
}

// notSaid stands in place of the content, so that nobody takes the alias for an empty one.
const notSaid = "(not known: OPNsense did not say what is in it)"

// shownEntries is what the answer has of an alias. It looks at all entries, also at those after the last one
// that is shown: with one that is neither harmless nor a clean web address, no web address in this alias
// is shown.
func shownEntries(kind string, content []string) []string {
	checked := checkedTypes[kind] && !slices.ContainsFunc(content, func(one string) bool {
		return !isNetwork(one) && (strings.ContainsAny(one, "?#@%=&") || strings.Contains(one, "/") && strings.ContainsFunc(one, unicode.IsLetter))
	})
	harmless := func(one string) bool { return isNetwork(one) || checked && isPlain.MatchString(one) }
	clean := !slices.ContainsFunc(content, func(one string) bool { return !harmless(one) && webServer(one) == hidden })
	out := slices.Clone(content[:min(len(content), shownContent)])
	for i, one := range out {
		switch {
		case harmless(one):
		case clean:
			out[i] = webServer(one)
		default:
			out[i] = hidden
		}
	}
	return out
}

// hidden stands in place of an entry that can hold a password.
const hidden = "(an entry that is not shown, because it can hold a password)"

// checkedTypes are the kinds of aliases whose content OPNsense checks when somebody saves it. In all others
// anything can stand, also a web address.
var checkedTypes = map[string]bool{
	"host": true, "network": true, "port": true, "geoip": true, "networkgroup": true, "mac": true, "asn": true, "dynipv6host": true, "authgroup": true,
}

// isPlain is a name, a number, a port or a range. No web address looks like this.
var isPlain = regexp.MustCompile(`^!?[\p{L}\p{N}_.: -]+$`)

// isNetwork says whether this is only an IP address or a network, also one with a mask in place of the bits.
func isNetwork(s string) bool {
	addr, rest, network := strings.Cut(strings.TrimPrefix(s, "!"), "/")
	if !isAddress(addr) {
		return false
	}
	_, err := netip.ParsePrefix(addr + "/" + rest)
	return !network || err == nil || isAddress(rest)
}

func isAddress(s string) bool {
	a, err := netip.ParseAddr(s)
	return err == nil && a.Zone() == ""
}

// webServer is a web address without all that can be a password or a key: only the server is left.
func webServer(s string) string {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "http" && u.Scheme != "https" || !isServer.MatchString(u.Host) {
		return hidden
	}
	// With an @ further back, what looks like the server can be a part of the sign-in.
	if _, rest, _ := strings.Cut(s, u.Host); strings.Contains(rest, "@") || strings.Contains(rest, "%40") {
		return hidden
	}
	out := u.Scheme + "://" + u.Host
	if s != out && s != out+"/" {
		out += "/ (the rest is not shown)"
	}
	return out
}

// isServer is the name or the address of a computer, with or without a port.
var isServer = regexp.MustCompile(`^([A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*\.?|\[[0-9A-Fa-f:.]+\])(:[0-9]{1,5})?$`)

// Tunnel is one VPN connection.
type Tunnel struct {
	Name     string `json:"name"`
	Kind     string `json:"kind"` // ipsec, openvpn or wireguard
	Status   string `json:"status"`
	Remote   string `json:"remote,omitempty"`
	Detail   string `json:"detail,omitempty"`
	Received *int64 `json:"received_bytes,omitempty"`
	Sent     *int64 `json:"sent_bytes,omitempty"`
}

// tunnels reads the three kinds of VPN. When one can't be read, the others still are, and the second
// result says what is missing.
func (c *Client) tunnels(ctx context.Context) ([]Tunnel, []string, error) {
	all := []Tunnel{}
	var last error
	var notes, silent []string
	for _, vpn := range []struct {
		read   func(context.Context) ([]Tunnel, error)
		silent string // the kind, if OPNsense leaves out connections that are stopped
	}{{c.ipsec, "IPsec"}, {c.openvpn, ""}, {c.wireguard, "WireGuard"}} {
		part, err := vpn.read(ctx)
		switch {
		case err != nil:
			last, notes = err, append(notes, err.Error())
		case len(part) == 0 && vpn.silent != "":
			silent = append(silent, vpn.silent)
		}
		all = append(all, part...)
	}
	if len(notes) == 3 {
		return nil, nil, last
	}
	if len(silent) > 0 {
		notes = append(notes, "OPNsense lists no connection for "+strings.Join(silent, " and ")+". It lists them only while the service runs, so there may be some that are stopped.")
	}
	return all, notes, nil
}

// connection is one IPsec connection, as OPNsense lists it.
type connection struct {
	Name        text   `json:"name"`
	Description text   `json:"phase1desc"`
	Loaded      *flag  `json:"routed"` // false when only the connection is left, and its settings are gone
	Connected   flag   `json:"connected"`
	Version     text   `json:"version"`
	Own         text   `json:"local-addrs"`
	Remote      text   `json:"remote-addrs"`
	OwnID       text   `json:"local-id"`
	RemoteID    text   `json:"remote-id"`
	OwnProof    text   `json:"local-class"`
	RemoteProof text   `json:"remote-class"`
	Installed   text   `json:"install-time"`
	In          *int64 `json:"bytes-in"`
	Out         *int64 `json:"bytes-out"`
}

// lacks: only the values can be null, for a connection that isn't up.
func (*connection) lacks(has sent) string {
	return has.without("name", "phase1desc", "connected", "install-time", "remote-addrs", "bytes-in", "bytes-out")
}

func (r *connection) tunnel() Tunnel {
	t := Tunnel{Name: string(r.Description), Kind: "ipsec", Status: "down", Remote: string(r.Remote), Received: r.In, Sent: r.Out}
	if t.Name == "" {
		t.Name = string(r.Name)
	}
	switch {
	case r.Installed != "": // OPNsense doesn't call it connected when it comes from a file of an administrator
		t.Status = "up"
	case bool(r.Connected): // also when the other end doesn't exist
		t.Detail = "OPNsense tries to connect, but no tunnel for traffic is there."
	}
	return t
}

func (c *Client) ipsec(ctx context.Context) ([]Tunnel, error) {
	rows, err := list[connection](ctx, c, ipsecPath)
	var all []Tunnel
	for i := range rows {
		all = append(all, rows[i].tunnel())
	}
	return all, err
}

// session is a server or a client of OpenVPN, or somebody who is connected to a server.
type session struct {
	ID          text   `json:"id"`
	Type        string `json:"type"`
	Description text   `json:"description"`
	Status      text   `json:"status"`
	Inside      text   `json:"virtual_address"`
	Inside6     text   `json:"virtual_ipv6_address"`
	IsClient    flag   `json:"is_client"`
	CommonName  text   `json:"common_name"`
	Remote      text   `json:"real_address"`
	Since       text   `json:"connected_since"`
	In          text   `json:"bytes_received"`
	Out         text   `json:"bytes_sent"`
}

// lacks: OPNsense gives all entries the same fields and writes null where one has no value. A field that no entry
// has a value for is missing in all of them: without anybody connected there is no is_client, and when nothing
// runs, there is no status.
func (r *session) lacks(has sent) string {
	always := []string{"id", "type", "description"}
	for name := range has {
		if !slices.Contains([]string{"id", "type", "description", "service_id"}, name) {
			always = append(always, "status")
			break
		}
	}
	if has.empty("common_name") == "" || has.empty("is_client") == "" {
		always = append(always, "is_client", "common_name", "virtual_address", "real_address", "connected_since", "bytes_received", "bytes_sent")
	}
	return has.without(always...)
}

// onTheWay are OpenVPN's words for a client that isn't connected.
var onTheWay = []text{"initial", "connecting", "wait", "auth", "get_config", "assign_ip", "add_routes", "reconnecting", "exiting", "resolve", "tcp_connect", "auth_pending"}

func (c *Client) openvpn(ctx context.Context) ([]Tunnel, error) {
	rows, err := list[session](ctx, c, openvpnPath)
	var all []Tunnel
	for _, r := range rows {
		t := Tunnel{Name: string(r.Description), Kind: "openvpn", Remote: string(r.Remote), Received: number(r.In), Sent: number(r.Out)}
		if t.Name == "" {
			t.Name = "OpenVPN " + string(r.ID)
		}
		switch {
		case r.Type == "server" && bool(r.IsClient) && r.Inside == "" && r.Inside6 == "":
			// OpenVPN lists everybody who begins to connect, before anybody checked the password.
			t.Status, t.Detail = "unknown", "Somebody is connecting and may not be signed in, or is connected without an address in the VPN."
		case r.Type == "server" && bool(r.IsClient):
			t.Status, t.Detail = "up", strings.TrimSpace(string(r.CommonName)+" is connected since "+string(r.Since))
		case r.Type == "server" && r.Status == "ok":
			t.Status, t.Detail = "waiting", "The server runs, and nobody is connected."
		case r.Status == "connected":
			t.Status = "up"
		case r.Status == "" || r.Status == "failed":
			t.Status, t.Detail = "down", "It is switched on, but doesn't run."
		case slices.Contains(onTheWay, r.Status):
			t.Status, t.Detail = "down", "State: "+string(r.Status)
		default:
			t.Status, t.Detail = "unknown", "State: "+string(r.Status)
		}
		all = append(all, t)
	}
	return all, err
}

// peer is one of WireGuard, or an instance that has them.
type peer struct {
	Type     string `json:"type"`
	Name     text   `json:"name"`
	Instance text   `json:"ifname"`
	State    text   `json:"status"`      // of an instance
	Status   text   `json:"peer-status"` // of a peer
	Remote   text   `json:"endpoint"`
	Last     text   `json:"latest-handshake-epoch"`
	In       text   `json:"transfer-rx"`
	Out      text   `json:"transfer-tx"`
}

// lacks: the time of the last contact is null when there was none.
func (r *peer) lacks(has sent) string {
	always := []string{"type", "name", "ifname"}
	switch r.Type {
	case "peer":
		always = append(always, "peer-status", "latest-handshake-epoch", "endpoint", "transfer-rx", "transfer-tx")
	case "interface":
		always = append(always, "status")
	}
	return has.without(always...)
}

func (c *Client) wireguard(ctx context.Context) ([]Tunnel, error) {
	rows, err := list[peer](ctx, c, wireguardPath)
	var all []Tunnel
	peers := map[text]bool{} // instances with a peer in the answer
	for _, r := range rows {
		peers[r.Instance] = peers[r.Instance] || r.Type == "peer"
	}
	for _, r := range rows {
		if r.Type != "peer" {
			switch t := (Tunnel{Name: string(r.Instance), Kind: "wireguard"}); {
			case r.Type != "interface":
				t.Name, t.Status, t.Detail = strings.TrimPrefix(t.Name+" / "+string(r.Name), " / "), "unknown", "OPNsense lists it as "+r.Type+", and the relay doesn't know that."
				all = append(all, t)
			case r.State == "down":
				t.Status, t.Detail = "down", "This instance is switched on, but its interface is down."
				all = append(all, t)
			case r.State != "up":
				t.Status, t.Detail = "unknown", "State of this instance: "+string(r.State)
				all = append(all, t)
			case !peers[r.Instance]:
				t.Status, t.Detail = "waiting", "This instance runs, and has no peer."
				all = append(all, t)
			}
			continue
		}
		if r.Remote == "(none)" {
			r.Remote = ""
		}
		t := Tunnel{Name: strings.TrimPrefix(string(r.Instance)+" / "+string(r.Name), " / "), Kind: "wireguard", Remote: string(r.Remote), Received: number(r.In), Sent: number(r.Out)}
		switch r.Status {
		case "online":
			t.Status = "up"
		case "stale":
			t.Status, t.Detail = "quiet", "Last contact "+string(r.Last)+". WireGuard only connects when there is traffic."
		case "offline":
			t.Status, t.Detail = "down", "No contact since the service was started."
		default:
			t.Status, t.Detail = "unknown", "State: "+string(r.Status)
		}
		all = append(all, t)
	}
	return all, err
}

// number is nil for what is not a whole number.
func number(t text) *int64 {
	var n int64
	if _, err := fmt.Sscanf(string(t)+"\n", "%d\n", &n); err != nil {
		return nil
	}
	return &n
}

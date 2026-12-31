// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/besfort-ai/besfort/internal/devicetls"
	"github.com/besfort-ai/besfort/internal/versions"
)

// Status is the firewall and its ways out.
type Status struct {
	Device      string `json:"device"`
	Name        string `json:"name"`
	Version     string `json:"version"`
	VersionNote string `json:"version_note,omitempty"` // the relay is made for another version
	Note        string `json:"note,omitempty"`
	devicetls.Certificate
	Gateways []Gateway `json:"gateways"` // nil when they could not be read
	release  [3]int    // the version in numbers, as far as the relay can read them
	unread   bool      // the relay doesn't know this version
}

// Gateway is one way out.
type Gateway struct {
	Name    string `json:"name"`
	Address string `json:"address,omitempty"`
	Status  string `json:"status"`
	Loss    string `json:"loss,omitempty"`
	Delay   string `json:"delay,omitempty"`
}

// versionRE also takes the number of a patch, as in 26.7.11p3, and a version before its release, as in 27.1.b_317 and 27.1.r1.
var versionRE = regexp.MustCompile(`^OPNsense (([0-9]{2})\.([0-9]{1,2})(\.[0-9]+|\.(?:a|b|rc?)[0-9]*)?([p_][0-9]+)?)-`)

// likeVersion finds the numbers in a version of another form, such as one of a build of one's own.
var likeVersion = regexp.MustCompile(`^OPNsense ([0-9]{2})\.([0-9]{1,2})(?:\.([0-9]{1,3}))?(?:[^0-9]|$)`)

// ErrTooOld means that the relay doesn't know what this version answers.
var ErrTooOld = errors.New("the relay reads OPNsense from version 26.7 on; update the firewall under System: Firmware on its own page")

// version reads the name and the version. The error is ErrTooOld for one that is too old. With one that the
// relay doesn't know, reading goes on, and a note says so.
func (c *Client) version(ctx context.Context) (*Status, error) {
	var answer struct {
		Name     string        `json:"name"`
		Versions versions.Text `json:"versions"`
	}
	ctx, shown := devicetls.Look(ctx)
	if err := c.get(ctx, systemPath, &answer); err != nil {
		return nil, err
	}
	st := &Status{Device: c.name, Name: answer.Name, Version: versions.Unknown, Certificate: shown.Certificate(time.Now(), c.pinned)}
	numbers := []string{"", "", ""}
	if m := versionRE.FindStringSubmatch(string(answer.Versions)); m != nil {
		st.Version, numbers = m[1], []string{m[2], m[3], strings.TrimPrefix(m[4], ".")}
	} else {
		st.unread, st.VersionNote = true, versions.Note("OPNsense 26.7")
		if m := likeVersion.FindStringSubmatch(string(answer.Versions)); m != nil {
			numbers = m[1:]
		}
	}
	for i, n := range numbers {
		st.release[i], _ = strconv.Atoi(n)
	}
	switch year, part := st.release[0], st.release[1]; {
	case year != 0 && (year < 26 || year == 26 && part < 7):
		if st.unread {
			st.Version = numbers[0] + "." + numbers[1]
		}
		return nil, fmt.Errorf("OPNsense %s: this is version %s: %w", c.name, st.Version, ErrTooOld)
	case st.unread:
	case year != 26 || part != 7:
		st.VersionNote = "This relay is made for OPNsense 26.7. This one has " + st.Version + ". A value can be missing or wrong, so compare important ones with the firewall."
	}
	return st, nil
}

// since is the first version that sends a field.
var since = map[string][3]int{"received-on": {26, 7, 3}, "max-pkt-rate-number": {26, 7, 2}, "link_typev6": {26, 7, 2}}

// shouldSend reads the version only when one of these fields is missing, and says which one it should have sent.
func (c *Client) shouldSend(ctx context.Context, path string, missing []string) error {
	if len(missing) == 0 {
		return nil
	}
	st, err := c.version(ctx)
	if err != nil {
		return err
	}
	for _, field := range missing {
		if first := since[field]; slices.Compare(st.release[:], first[:]) >= 0 {
			return c.failed(path, fmt.Errorf("%w: it comes without %q, so this OPNsense writes the list in another way than the relay knows", ErrIncomplete, field))
		}
	}
	return nil
}

// gateway is a way to other networks, as OPNsense lists it. It writes "~" for what it doesn't know.
type gateway struct{ Name, Address, Status, Loss, Delay string }

func (*gateway) lacks(has sent) string {
	return has.empty("name", "address", "status", "loss", "delay")
}

func (c *Client) status(ctx context.Context) (*Status, error) {
	st, err := c.version(ctx)
	if err != nil {
		return nil, err
	}
	var answer struct {
		Items *[]entry[gateway] `json:"items"`
	}
	err = c.get(ctx, gatewaysPath, &answer)
	if err == nil && answer.Items == nil {
		err = c.failed(gatewaysPath, fmt.Errorf("%w: it has no list", ErrIncomplete))
	}
	if err == nil {
		for i, g := range *answer.Items {
			if g.missing != "" && err == nil {
				err = c.failed(gatewaysPath, fmt.Errorf("%w: gateway %d comes without %q", ErrIncomplete, i+1, g.missing))
			}
		}
	}
	if err != nil { // the version is still an answer
		st.Note = "The gateways could not be read: " + err.Error() + "."
		return st, nil
	}
	if st.Gateways = []Gateway{}; len(*answer.Items) == 0 {
		st.Note = "OPNsense sent no gateway. It does so when there is none, and also when it can't read them."
	}
	for _, e := range *answer.Items {
		g := e.row
		out := Gateway{Name: g.Name, Address: known(g.Address), Status: g.Status, Loss: known(g.Loss), Delay: known(g.Delay)}
		switch {
		case g.Status == "none" && out.Loss == "": // OPNsense calls it online as well
			out.Status = "not watched"
		case g.Status == "none":
			out.Status = "online"
		}
		st.Gateways = append(st.Gateways, out)
	}
	return st, nil
}

// known leaves out what OPNsense writes for "not known".
func known(s string) string {
	if s == "~" {
		return ""
	}
	return s
}

// members are the devices in a bridge. They are the keys of an object, and an empty one can come as a list.
type members []string

func (m *members) UnmarshalJSON(b []byte) error {
	var all map[string]json.RawMessage
	if json.Unmarshal(b, &all) == nil {
		*m = slices.Sorted(maps.Keys(all))
	}
	return nil
}

// Network is one interface.
type Network struct {
	Name        string   `json:"name"`
	ID          string   `json:"id,omitempty"`
	Device      string   `json:"device"`
	Enabled     *flag    `json:"enabled,omitempty"` // missing for one that is not assigned
	Status      string   `json:"status"`
	Address     string   `json:"address,omitempty"`
	Address6    string   `json:"address6,omitempty"`
	Others      []string `json:"more_addresses,omitempty"` // such as virtual ones that two firewalls share
	VLAN        text     `json:"vlan,omitempty"`
	Gateways    []string `json:"gateways,omitempty"`
	DefaultWay  bool     `json:"default_route"`
	NotAssigned bool     `json:"not_assigned,omitempty"`
	outside     bool     // it gets its address from another network, such as that of a provider, or has none, as in a bridge
	vpn         *vpnKind // it stands for every connection of this kind
	members     []string // the devices in a bridge
	inBridge    bool     // it is one of them
	routes      []string // the networks behind it in the routing table of the firewall, and default
	links       [2]text  // how it gets its address, for IPv4 and IPv6
}

// own reports whether an interface has a fixed address, one it made itself or none, or a part of the network of another one.
func own(link text) bool {
	return slices.Contains([]text{"", "none", "static", "linklocal", "track6", "idassoc6"}, link)
}

func none(link text) bool { return link == "" || link == "none" }

type ownAddresses []struct {
	Address text `json:"ipaddr"`
	Bits    text `json:"subnetbits"` // only for one that is not assigned. Otherwise the address has them
}

// device is an interface, as OPNsense lists it.
type device struct {
	Identifier  string       `json:"identifier"`
	Description string       `json:"description"`
	Device      string       `json:"device"`
	Enabled     *flag        `json:"enabled"`
	Status      string       `json:"status"`
	Address     text         `json:"addr4"`
	Address6    text         `json:"addr6"`
	All4        ownAddresses `json:"ipv4"`
	All6        ownAddresses `json:"ipv6"`
	VLAN        text         `json:"vlan_tag"`
	Gateways    []string     `json:"gateways"`
	Routes      []string     `json:"routes"`
	Link        text         `json:"link_type"`
	Link6       text         `json:"link_typev6"`
	Members     members      `json:"members"`
	younger     []string     // fields that aren't there and that only a newer OPNsense sends
}

// lacks: gateways, routes, the VLAN and the lists of addresses only come with an interface that has some.
func (r *device) lacks(has sent) string {
	always := []string{"identifier", "description", "status"}
	if r.Identifier != "" {
		always = append(always, "enabled", "addr4", "addr6", "link_type")
		if has.empty("link_typev6") != "" {
			r.younger = []string{"link_typev6"}
		}
	}
	return has.empty(always...)
}

// networks reads the interfaces. The answer also holds every setting of an interface, which can be a
// secret for the internet line. Only the fields named here are taken out of it.
func (c *Client) networks(ctx context.Context) ([]Network, error) {
	rows, err := list[device](ctx, c, networksPath)
	if err != nil {
		return nil, err
	}
	// Every network of its own is a route, so without any, OPNsense couldn't read them or calls them something else.
	if len(rows) > 0 && !slices.ContainsFunc(rows, func(r device) bool { return len(r.Routes) > 0 }) {
		return nil, c.failed(networksPath, fmt.Errorf("%w: no interface has a route, so nothing says which one leads to the internet", ErrIncomplete))
	}
	all, younger := []Network{}, []string(nil)
	for _, r := range rows {
		younger = append(younger, r.younger...)
		if r.Device == "" {
			return nil, c.failed(networksPath, fmt.Errorf("%w: an entry has no device", ErrIncomplete))
		}
		n := Network{
			Name: r.Description, ID: r.Identifier, Device: r.Device, Enabled: r.Enabled, Status: r.Status,
			Address: string(r.Address), Address6: string(r.Address6), VLAN: r.VLAN, Gateways: r.Gateways,
			DefaultWay: slices.Contains(r.Routes, "default"), NotAssigned: r.Identifier == "", routes: r.Routes,
			outside: !own(r.Link) || !own(r.Link6), links: [2]text{r.Link, r.Link6},
			members: r.Members,
		}
		if n.ID == encID && n.Device == encID {
			n.vpn = vpnNamed(encID)
		}
		for _, a := range slices.Concat(r.All4, r.All6) {
			if a.Address == "" {
				return nil, c.failed(networksPath, fmt.Errorf("%w: an address of %s comes without %q", ErrIncomplete, r.Device, "ipaddr"))
			}
			one := string(a.Address)
			if a.Bits != "" {
				one += "/" + string(a.Bits)
			}
			if one != n.Address && one != n.Address6 {
				n.Others = append(n.Others, one)
			}
		}
		// The sides of a bridge have no address, and one of them can be the internet.
		if !n.NotAssigned && n.Address == "" && n.Address6 == "" && len(n.Others) == 0 && none(r.Link) && none(r.Link6) {
			n.outside = true
		}
		all = append(all, n)
	}
	if err := c.shouldSend(ctx, networksPath, younger); err != nil {
		return nil, err
	}
	for i := range all { // https://man.freebsd.org/cgi/man.cgi?query=if_bridge (27 December 2026) says which rules count there
		all[i].inBridge = slices.ContainsFunc(all, func(n Network) bool { return slices.Contains(n.members, all[i].Device) })
	}
	return all, nil
}

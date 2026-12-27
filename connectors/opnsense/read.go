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
	"time"

	"github.com/besfort-ai/relay/internal/devicetls"
)

// Status is the firewall and its ways out.
type Status struct {
	Device      string `json:"device"`
	Name        string `json:"name"`
	Version     string `json:"version"`
	VersionNote string `json:"version_note,omitempty"` // nobody tried this version
	Note        string `json:"note,omitempty"`
	devicetls.Certificate
	Gateways []Gateway `json:"gateways"` // nil when they could not be read
}

// Gateway is one way out.
type Gateway struct {
	Name    string `json:"name"`
	Address string `json:"address,omitempty"`
	Status  string `json:"status"`
	Loss    string `json:"loss,omitempty"`
	Delay   string `json:"delay,omitempty"`
}

// versionRE also takes the number of a patch, as in 26.7.11p3.
var versionRE = regexp.MustCompile(`^OPNsense (([0-9]{2})\.([0-9]{1,2})(\.[0-9]+)?([p_][0-9]+)?)-`)

// ErrTooOld means that the relay doesn't know what this version answers.
var ErrTooOld = errors.New("the relay reads OPNsense from version 26.7 on")

// version reads the name and the version. The error is ErrTooOld for one that the relay can't read.
func (c *Client) version(ctx context.Context) (*Status, error) {
	var answer struct {
		Name     string   `json:"name"`
		Versions []string `json:"versions"`
	}
	ctx, shown := devicetls.Look(ctx)
	if err := c.get(ctx, systemPath, &answer); err != nil {
		return nil, err
	}
	var m []string
	if len(answer.Versions) > 0 {
		m = versionRE.FindStringSubmatch(answer.Versions[0])
	}
	if m == nil {
		return nil, c.failed(systemPath, fmt.Errorf("%w: it has no version", ErrIncomplete))
	}
	st := &Status{Device: c.name, Name: answer.Name, Version: m[1], Certificate: shown.Certificate(time.Now(), c.pinned)}
	year, _ := strconv.Atoi(m[2])
	part, _ := strconv.Atoi(m[3])
	switch {
	case year < 26 || year == 26 && part < 7:
		return nil, fmt.Errorf("OPNsense %s: this is version %s: %w", c.name, st.Version, ErrTooOld)
	case year != 26 || part != 7:
		st.VersionNote = "Made for OPNsense 26.7. Version " + st.Version + " is untested."
	}
	return st, nil
}

func (c *Client) status(ctx context.Context) (*Status, error) {
	st, err := c.version(ctx)
	if err != nil {
		return nil, err
	}
	var answer struct {
		Items *[]struct {
			Name, Address, Status, Loss, Delay string
		} `json:"items"`
	}
	err = c.get(ctx, gatewaysPath, &answer)
	if err == nil && answer.Items == nil {
		err = c.failed(gatewaysPath, fmt.Errorf("%w: it has no list", ErrIncomplete))
	}
	if err != nil { // the version is still an answer
		st.Note = "The gateways could not be read: " + err.Error() + "."
		return st, nil
	}
	if st.Gateways = []Gateway{}; len(*answer.Items) == 0 {
		st.Note = "OPNsense sent no gateway. It does so when there is none, and also when it can't read them."
	}
	for _, g := range *answer.Items {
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
	links       [2]text  // how it gets its address, for IPv4 and IPv6
}

// own reports whether an interface has a fixed address, one it made itself or none, or a part of the network of another one.
func own(link text) bool {
	return slices.Contains([]text{"", "none", "static", "linklocal", "track6", "idassoc6"}, link)
}

func none(link text) bool { return link == "" || link == "none" }

// networks reads the interfaces. The answer also holds every setting of an interface, which can be a
// secret for the internet line. Only the fields named here are taken out of it.
func (c *Client) networks(ctx context.Context) ([]Network, error) {
	type addresses []struct {
		Address text `json:"ipaddr"`
		Bits    text `json:"subnetbits"` // only for one that is not assigned. Otherwise the address has them
	}
	rows, err := list[struct {
		Identifier  string    `json:"identifier"`
		Description string    `json:"description"`
		Device      string    `json:"device"`
		Enabled     *flag     `json:"enabled"`
		Status      string    `json:"status"`
		Address     text      `json:"addr4"`
		Address6    text      `json:"addr6"`
		All4        addresses `json:"ipv4"`
		All6        addresses `json:"ipv6"`
		VLAN        text      `json:"vlan_tag"`
		Gateways    []string  `json:"gateways"`
		Routes      []string  `json:"routes"`
		Link        text      `json:"link_type"`
		Link6       text      `json:"link_typev6"`
		Members     members   `json:"members"`
	}](ctx, c, networksPath)
	if err != nil {
		return nil, err
	}
	all := []Network{}
	for _, r := range rows {
		if r.Device == "" {
			return nil, c.failed(networksPath, fmt.Errorf("%w: an entry has no device", ErrIncomplete))
		}
		n := Network{
			Name: r.Description, ID: r.Identifier, Device: r.Device, Enabled: r.Enabled, Status: r.Status,
			Address: string(r.Address), Address6: string(r.Address6), VLAN: r.VLAN, Gateways: r.Gateways,
			DefaultWay: slices.Contains(r.Routes, "default"), NotAssigned: r.Identifier == "",
			outside: !own(r.Link) || !own(r.Link6), links: [2]text{r.Link, r.Link6},
			members: r.Members,
		}
		if n.ID == encID && n.Device == encID {
			n.vpn = vpnNamed(encID)
		}
		for _, a := range slices.Concat(r.All4, r.All6) {
			one := string(a.Address)
			if a.Bits != "" {
				one += "/" + string(a.Bits)
			}
			if one != "" && one != n.Address && one != n.Address6 {
				n.Others = append(n.Others, one)
			}
		}
		// The sides of a bridge have no address, and one of them can be the internet.
		if !n.NotAssigned && n.Address == "" && n.Address6 == "" && len(n.Others) == 0 && none(r.Link) && none(r.Link6) {
			n.outside = true
		}
		all = append(all, n)
	}
	for i := range all { // https://man.freebsd.org/cgi/man.cgi?query=if_bridge (27 December 2026) says which rules count there
		all[i].inBridge = slices.ContainsFunc(all, func(n Network) bool { return slices.Contains(n.members, all[i].Device) })
	}
	return all, nil
}

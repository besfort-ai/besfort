// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/besfort-ai/besfort/internal/guard"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

// HardwareArgs asks for one computer.
type HardwareArgs struct {
	Device string `json:"device,omitempty" jsonschema:"Name of the device, as list_devices gives it. Leave out when there is only one."`
	IP     string `json:"ip_address,omitempty" jsonschema:"The IPv4 address of the computer. Pass this or computer_name."`
	Name   string `json:"computer_name,omitempty" jsonschema:"The whole name of the computer as the FortiGate has it, with the domain when it has one there. A part of it finds nothing. Only for computers that get their IP address from the FortiGate."`
}

// HardwareAnswer says which hardware address belongs to an IP address or a name.
type HardwareAnswer struct {
	VersionNote string     `json:"version_note,omitempty"`
	Device      string     `json:"device"`
	Answer      string     `json:"answer"` // found, several or not found
	Found       []Computer `json:"found"`
	More        int        `json:"more_found,omitempty"`
	NotRead     []string   `json:"not_read,omitempty"`
	Note        string     `json:"address_note"`
}

// Computer is one IP address with its hardware address.
type Computer struct {
	IP        string     `json:"ip"`
	MAC       string     `json:"hardware_address"`
	Interface string     `json:"interface,omitempty"`
	Name      string     `json:"name,omitempty"`
	SeenIn    []string   `json:"seen_in"`
	LeaseEnds *time.Time `json:"lease_ends,omitempty"`
	LeaseOver bool       `json:"lease_is_over,omitempty"`
	// OtherIPs counts the other IP addresses with the same hardware address in the ARP table.
	OtherIPs int `json:"other_ip_addresses,omitempty"`
	// Replaced means that the ARP table has another hardware address for the IP address of this lease.
	Replaced bool `json:"ip_now_at_another_address,omitempty"`
	// Shared means that the ARP table has a second hardware address for the IP address of this lease.
	Shared bool `json:"ip_also_at_another_address,omitempty"`
}

const (
	inARP         = "ARP table"
	inLeases      = "DHCP lease"
	maxComputers  = 20
	notFoundNote  = "The hardware address is not known, so nothing here can say on which switch port this computer is or was. Tell the user that, and name no port, also not as a guess or a possible place: a port that went up or down, an uplink or a port with many devices is no hint to this computer. Not found does not mean that the computer is not there. The FortiGate only knows the hardware addresses in networks that are connected to it directly, and of computers that sent something through it in the last minutes. When it has VDOMs, the computer can be in another one. It has names only of computers that get their IP address from it, and finds only a whole name, with the domain when there is one. Its own addresses are not in these lists."
	foundNote     = "The ARP table has who uses an IP address now, and a DHCP lease who got it. The name in a lease is what the computer says about itself."
	routerNote    = "other_ip_addresses: the ARP table has this hardware address with so many other IP addresses. The computer can have a newer one or several. Or it is a router or a server with other computers behind it, and then its switch port is not the one of the computer."
	replacedNote  = "ip_now_at_another_address: another computer uses the IP address of this lease now, or the computer has a new network card."
	sharedNote    = "ip_also_at_another_address: a second computer uses the same IP address."
	moreNote      = "more_found says how many more fit and are not listed."
	firstNote     = "The ones that are there now come first."
	unclearNote   = "Some entries came without an IP address or without a hardware address, so the answer can be incomplete."
	severalNote   = "There are several. Name them all, and do not pick one."
	leaseOverNote = "lease_is_over: this lease says only who had the IP address until then."
)

// neighbor is an entry of the ARP table or a lease.
type neighbor struct {
	ip   netip.Addr
	mac  string // empty when the FortiGate sent none that is one
	port string
	name string
	ends *time.Time
}

// oneMAC returns a hardware address in the usual form, and nothing for a text that is none, and for those that no
// single computer has.
func oneMAC(s string) string {
	mac, err := net.ParseMAC(strings.TrimSpace(s))
	if err != nil || len(mac) != 6 || mac[0]&1 != 0 || slices.Max(mac) == 0 {
		return ""
	}
	return mac.String()
}

// neighbors reads the ARP table or the leases. unclear says that something in an entry is missing.
func (c *Client) neighbors(ctx context.Context, path string) (out []neighbor, unclear bool, err error) {
	var raw []struct {
		IP        string  `json:"ip"`
		MAC       string  `json:"mac"`
		Interface string  `json:"interface"`
		Hostname  string  `json:"hostname"`
		Ends      flexInt `json:"expire_time"`
	}
	if _, err := c.get(ctx, path, &raw); err != nil {
		return nil, false, err
	}
	for _, r := range raw {
		ip, err := netip.ParseAddr(r.IP)
		n := neighbor{ip: ip.Unmap(), mac: oneMAC(r.MAC), port: r.Interface, name: computerName(r.Hostname)}
		if r.Ends <= lastTime {
			n.ends = unixPtr(int64(r.Ends))
		}
		unclear = unclear || err != nil || n.mac == ""
		if err == nil {
			out = append(out, n)
		}
	}
	return out, unclear, nil
}

// computerName is a name as an answer shows it, so that somebody can ask for it.
func computerName(s string) string {
	return strings.TrimSuffix(strings.TrimSpace(guard.Visible(s)), ".")
}

var onlyNumbers = regexp.MustCompile(`^[0-9]+(\.[0-9]+)+(/[0-9]+)?$`)

// notAName says why a text is no name of a computer.
func notAName(s string) error {
	if _, err := net.ParseMAC(s); err == nil {
		return errors.New("computer_name must be a name, and this is a hardware address already")
	}
	inside, _, _ := strings.Cut(strings.Trim(s, "[]"), "/")
	if _, err := netip.ParseAddr(inside); err == nil || onlyNumbers.MatchString(s) {
		return errors.New("computer_name must be a name. Pass an IP address as ip_address")
	}
	return nil
}

// laterLease says whether the first lease counts and not the second: the one that ends later, and nobody knows
// whether one without an end is over.
func laterLease(a, b *time.Time, now time.Time) bool {
	rank := func(t *time.Time) int64 {
		if t == nil {
			return now.Unix()
		}
		return t.Unix()
	}
	return rank(a) > rank(b)
}

// HardwareAddress finds the hardware address of one computer. It never answers with the whole list.
func (c *Client) HardwareAddress(ctx context.Context, a HardwareArgs) (*HardwareAnswer, error) {
	h, name := c.shown(ctx), computerName(a.Name)
	ip, err := oneAddress("ip_address", strings.TrimSpace(a.IP), h)
	switch {
	case err != nil:
		return nil, err
	case ip.IsValid() == (name != ""):
		return nil, &sdk.ArgError{Err: errors.New("pass either ip_address or computer_name")}
	case ip.Is6():
		return nil, &sdk.ArgError{Err: errors.New("ip_address must be IPv4. The relay does not read the hardware addresses for IPv6")}
	}
	if err := notAName(name); err != nil {
		return nil, &sdk.ArgError{Err: err}
	}
	out := &HardwareAnswer{Device: c.name, Answer: "not found", Found: []Computer{}}
	leases, unclearLeases, leasesErr := c.neighbors(ctx, PathDHCP)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if leasesErr != nil {
		if name != "" { // only the leases have names
			return nil, fmt.Errorf("the relay can't look for a name without the DHCP leases, so ask with ip_address: %w", leasesErr)
		}
		out.NotRead = append(out.NotRead, "DHCP leases: "+leasesErr.Error())
	}
	if name != "" {
		if name, err = asShown(h, name, func(yield func(string) bool) {
			for _, l := range leases {
				if !yield(l.name) {
					return
				}
			}
		}); err != nil {
			return nil, &sdk.ArgError{Err: err}
		}
	}
	leases = slices.DeleteFunc(leases, func(l neighbor) bool {
		return ip.IsValid() && l.ip != ip || name != "" && !strings.EqualFold(l.name, name)
	})
	table, unclearTable, tableErr := c.neighbors(ctx, PathARP)
	switch {
	case ctx.Err() != nil:
		return nil, ctx.Err()
	case tableErr != nil && leasesErr != nil:
		return nil, tableErr
	case tableErr != nil:
		out.NotRead = append(out.NotRead, "ARP table: "+tableErr.Error())
	}

	var found []Computer
	ips := map[string]map[netip.Addr]bool{} // by hardware address
	uses := map[netip.Addr][]string{}       // the hardware addresses that use an IP address
	for _, n := range table {
		if n.mac == "" {
			continue
		}
		if ips[n.mac] == nil {
			ips[n.mac] = map[netip.Addr]bool{}
		}
		ips[n.mac][n.ip] = true
		uses[n.ip] = append(uses[n.ip], n.mac)
		if n.ip == ip && !slices.ContainsFunc(found, func(f Computer) bool { return f.MAC == n.mac && f.Interface == n.port }) {
			found = append(found, Computer{IP: n.ip.String(), MAC: n.mac, Interface: n.port, SeenIn: []string{inARP}})
		}
	}
	for _, l := range leases {
		if l.mac == "" {
			continue
		}
		used := uses[l.ip]
		if i := slices.IndexFunc(found, func(f Computer) bool { return f.MAC == l.mac && f.IP == l.ip.String() }); i >= 0 {
			first := !slices.Contains(found[i].SeenIn, inLeases)
			if first {
				found[i].SeenIn = append(found[i].SeenIn, inLeases)
			}
			if first || laterLease(l.ends, found[i].LeaseEnds, c.now()) {
				found[i].Name, found[i].LeaseEnds = cmp.Or(l.name, found[i].Name), l.ends
			}
			continue
		}
		f := Computer{IP: l.ip.String(), MAC: l.mac, Interface: l.port, Name: l.name, LeaseEnds: l.ends, SeenIn: []string{inLeases}}
		if slices.Contains(used, l.mac) {
			f.SeenIn = []string{inARP, inLeases}
		}
		f.Replaced = len(used) > 0 && !slices.Contains(used, l.mac)
		f.Shared = !f.Replaced && slices.ContainsFunc(used, func(mac string) bool { return mac != l.mac })
		found = append(found, f)
	}
	notes := []string{foundNote}
	add := func(when bool, note string) {
		if when && !slices.Contains(notes, note) {
			notes = append(notes, note)
		}
	}
	macs := map[string]bool{}
	for i := range found {
		f := &found[i]
		macs[f.MAC] = true
		for other := range ips[f.MAC] {
			if other.String() != f.IP {
				f.OtherIPs++
			}
		}
		add(f.OtherIPs > 0, routerNote)
		add(f.Replaced, replacedNote)
		add(f.Shared, sharedNote)
		f.LeaseOver = f.LeaseEnds != nil && f.LeaseEnds.Before(c.now())
		add(f.LeaseOver, leaseOverNote)
	}
	// Whom the ARP table has comes first. Only when there are more of them than fit, one of them is left out.
	rank := func(f Computer) int {
		switch {
		case slices.Contains(f.SeenIn, inARP):
			return 0
		case f.OtherIPs > 0: // there with another address
			return 1
		case !f.LeaseOver && !f.Replaced:
			return 2
		}
		return 3
	}
	slices.SortStableFunc(found, func(a, b Computer) int { return rank(a) - rank(b) })
	add(len(found) > maxComputers, moreNote)
	add(len(found) > maxComputers && rank(found[0]) < 2, firstNote) // the ARP table can also have none of them
	switch {
	case len(found) == 0:
		notes = []string{notFoundNote}
		add(h.Unknown(a.Name), unknownNote)
	case len(macs) > 1:
		out.Answer = "several"
		add(true, severalNote)
	default:
		out.Answer = "found"
	}
	add(unclearTable || unclearLeases, unclearNote)
	out.Found, out.More = append(out.Found, found[:min(len(found), maxComputers)]...), max(len(found)-maxComputers, 0)
	out.Note = strings.Join(notes, " ")
	c.mu.Lock()
	defer c.mu.Unlock()
	out.VersionNote = VersionNote(c.version)
	return out, nil
}

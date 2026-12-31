// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package switches

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/besfort-ai/besfort/internal/guard"
	"github.com/besfort-ai/besfort/internal/snmp"
)

var oid = snmp.MustOID

// What the relay reads. Nothing here holds a password or a community.
var (
	// SNMPv2-MIB, RFC 3418
	sysDescr    = oid("1.3.6.1.2.1.1.1.0")
	sysUpTime   = oid("1.3.6.1.2.1.1.3.0")
	sysName     = oid("1.3.6.1.2.1.1.5.0")
	sysLocation = oid("1.3.6.1.2.1.1.6.0")

	// ENTITY-MIB, RFC 6933
	entClass    = oid("1.3.6.1.2.1.47.1.1.1.1.5")
	entSoftware = oid("1.3.6.1.2.1.47.1.1.1.1.10")
	entSerial   = oid("1.3.6.1.2.1.47.1.1.1.1.11")
	entModel    = oid("1.3.6.1.2.1.47.1.1.1.1.13")

	// IF-MIB, RFC 2863
	ifDescr       = oid("1.3.6.1.2.1.2.2.1.2")
	ifType        = oid("1.3.6.1.2.1.2.2.1.3")
	ifAdminStatus = oid("1.3.6.1.2.1.2.2.1.7")
	ifOperStatus  = oid("1.3.6.1.2.1.2.2.1.8")
	ifLastChange  = oid("1.3.6.1.2.1.2.2.1.9")
	ifInDiscards  = oid("1.3.6.1.2.1.2.2.1.13")
	ifInErrors    = oid("1.3.6.1.2.1.2.2.1.14")
	ifOutDiscards = oid("1.3.6.1.2.1.2.2.1.19")
	ifOutErrors   = oid("1.3.6.1.2.1.2.2.1.20")
	ifName        = oid("1.3.6.1.2.1.31.1.1.1.1")
	ifInOctets    = oid("1.3.6.1.2.1.31.1.1.1.6")
	ifOutOctets   = oid("1.3.6.1.2.1.31.1.1.1.10")
	ifHighSpeed   = oid("1.3.6.1.2.1.31.1.1.1.15")
	ifAlias       = oid("1.3.6.1.2.1.31.1.1.1.18")
	duplexStatus  = oid("1.3.6.1.2.1.10.7.2.1.19") // EtherLike-MIB, RFC 3635

	// MAU-MIB, RFC 4836; only for the review
	mauAuto     = oid("1.3.6.1.2.1.26.5.1.1.1")
	mauCan      = oid("1.3.6.1.2.1.26.5.1.1.9")
	mauOffers   = oid("1.3.6.1.2.1.26.5.1.1.10")
	mauReceived = oid("1.3.6.1.2.1.26.5.1.1.11")

	// BRIDGE-MIB, RFC 4188
	bridgePortInterface = oid("1.3.6.1.2.1.17.1.4.1.2")
	bridgeAgingTime     = oid("1.3.6.1.2.1.17.4.2.0")
	bridgeAddressPort   = oid("1.3.6.1.2.1.17.4.3.1.2")
	bridgeAddressStatus = oid("1.3.6.1.2.1.17.4.3.1.3")

	// Q-BRIDGE-MIB, RFC 4363
	vlanAddressPort     = oid("1.3.6.1.2.1.17.7.1.2.2.1.2")
	vlanAddressStatus   = oid("1.3.6.1.2.1.17.7.1.2.2.1.3")
	vlanDatabase        = oid("1.3.6.1.2.1.17.7.1.4.2.1.3")
	vlanCurrentPorts    = oid("1.3.6.1.2.1.17.7.1.4.2.1.4")
	vlanCurrentUntagged = oid("1.3.6.1.2.1.17.7.1.4.2.1.5")
	vlanName            = oid("1.3.6.1.2.1.17.7.1.4.3.1.1")
	vlanStaticPorts     = oid("1.3.6.1.2.1.17.7.1.4.3.1.2")
	vlanStaticUntagged  = oid("1.3.6.1.2.1.17.7.1.4.3.1.4")
	portVLAN            = oid("1.3.6.1.2.1.17.7.1.4.5.1.1")
)

// Status says what the switch is. In all answers a field that isn't there is not known. One that is
// there and empty is empty on the switch.
type Status struct {
	Device        string   `json:"device"`
	Support       string   `json:"support,omitempty"`
	Connection    string   `json:"connection_note,omitempty"`
	Name          *string  `json:"name,omitempty"`
	Description   *string  `json:"description,omitempty"`
	Location      *string  `json:"location,omitempty"`
	UptimeSeconds *uint64  `json:"uptime_seconds,omitempty"`
	Units         []Unit   `json:"units,omitempty"`
	NotOffered    []string `json:"not_offered,omitempty"`
}

// Unit is one switch of a stack, or the only one.
type Unit struct {
	Model    *string `json:"model,omitempty"`
	Software *string `json:"software,omitempty"`
	Serial   *string `json:"serial,omitempty"`
}

// unencryptedNote is what the relay says everywhere about a device that it reads over SNMPv2c.
const unencryptedNote = "SNMP v2c isn't encrypted: its community and all answers are readable on the network. Version 3 is, if the device has it."

const oldSignInNote = "The relay signs in to this %[1]s with SHA-1, an old method. SHA-256 is better, if the %[1]s has it."

// Status reads what the switch says about itself.
func (c *Client) Status(ctx context.Context) (*Status, error) {
	st := &Status{Device: c.name, Support: c.support()}
	if c.readable {
		st.Connection = unencryptedNote
	}
	if c.oldSignIn {
		st.Connection = fmt.Sprintf(oldSignInNote, c.what())
	}
	missing, err := c.read(ctx, func(r *reading) error {
		rows, err := r.system()
		if err != nil {
			return err
		}
		for i, f := range []struct {
			to   **string
			what string
		}{{&st.Description, "description"}, {&st.Name, "name"}, {&st.Location, "location"}} {
			if v := rows[i].Value; v.Kind == snmp.Octets {
				*f.to = textOf(v.Bytes)
			} else {
				r.lacks(f.what)
			}
		}
		if n, ok := number(rows[3].Value); ok {
			n /= 100
			st.UptimeSeconds = &n
		} else {
			r.lacks("uptime_seconds")
		}
		return r.units(st)
	})
	st.NotOffered = missing
	return st, err
}

// system reads what each switch says about itself.
func (r *reading) system() ([]snmp.Row, error) {
	rows, err := r.Get(sysDescr, sysName, sysLocation, sysUpTime)
	if err != nil {
		return nil, err
	}
	if !rows[0].Value.Exists() && !rows[1].Value.Exists() {
		return nil, errors.New("it answers, but it does not even tell its name: the user or community may read nothing, or only a part")
	}
	return rows, nil
}

const wholeSwitch = 3 // the class of a unit

// software is the version of the first unit, as Status has it, and empty when the switch doesn't tell it. With a Besfort
// server the relay asks for it once a minute, so it reads no more than it needs.
func (c *Client) software(ctx context.Context) (version string, err error) {
	_, err = c.read(ctx, func(r *reading) error {
		if _, err := r.system(); err != nil {
			return err
		}
		var first snmp.OID
		if err := r.Walk(entClass, func(i snmp.OID, v snmp.Value) error {
			if n, ok := number(v); ok && n == wholeSwitch {
				first = i
				return snmp.Stop
			}
			return nil
		}); err != nil || first == nil {
			return err
		}
		rows, err := r.Get(append(slices.Clone(entSoftware), first...))
		if err == nil && rows[0].Value.Kind == snmp.Octets {
			version = *textOf(rows[0].Value.Bytes)
		}
		return err
	})
	return version, err
}

func (r *reading) units(st *Status) error {
	const most = 1000
	var order []uint32
	units := map[uint32]*Unit{}
	set := func(to func(*Unit) **string) func(snmp.OID, []byte) {
		return func(i snmp.OID, b []byte) {
			if u := units[one(i)]; u != nil {
				*to(u) = textOf(b)
			}
		}
	}
	err := r.columns(
		column{oid: entClass, number: func(i snmp.OID, class uint64) {
			if n := one(i); class == wholeSwitch {
				units[n] = &Unit{}
				order = append(order, n)
			}
		}},
		column{oid: entModel, octets: set(func(u *Unit) **string { return &u.Model })},
		column{oid: entSoftware, octets: set(func(u *Unit) **string { return &u.Software })},
		column{oid: entSerial, octets: set(func(u *Unit) **string { return &u.Serial })},
	)
	if len(order) > most {
		return fmt.Errorf("%w: it says that it has more than %d units", snmp.ErrIncomplete, most)
	}
	for _, n := range order {
		st.Units = append(st.Units, *units[n])
	}
	if len(order) == 0 {
		r.lacks("units")
		return err
	}
	noted(r, st.Units, []field[Unit]{
		{"model", func(u Unit) bool { return u.Model != nil }},
		{"software", func(u Unit) bool { return u.Software != nil }},
		{"serial", func(u Unit) bool { return u.Serial != nil }},
	})
	return err
}

// Interface is a port of the switch, or another interface such as a VLAN or a group of ports.
type Interface struct {
	Index       uint32  `json:"index"`
	Name        string  `json:"name"`
	Description *string `json:"description,omitempty"`
	Type        string  `json:"type,omitempty"`
	Enabled     *bool   `json:"enabled,omitempty"`
	State       string  `json:"state,omitempty"`
	// StateFor is for how long at least the state is the same.
	StateFor     *uint64  `json:"state_for_seconds,omitempty"`
	SpeedMbps    *uint64  `json:"speed_mbps,omitempty"`
	Duplex       string   `json:"duplex,omitempty"`
	InBytes      *uint64  `json:"in_bytes,omitempty"`
	OutBytes     *uint64  `json:"out_bytes,omitempty"`
	InErrors     *uint64  `json:"in_errors,omitempty"`
	OutErrors    *uint64  `json:"out_errors,omitempty"`
	InDiscards   *uint64  `json:"in_discards,omitempty"`
	OutDiscards  *uint64  `json:"out_discards,omitempty"`
	PortVLAN     *uint64  `json:"port_vlan,omitempty"`
	UntaggedVLAN []uint32 `json:"untagged_vlans,omitzero"`
	TaggedVLAN   []uint32 `json:"tagged_vlans,omitzero"`
	VLANs        []uint32 `json:"vlans,omitzero"` // when the switch doesn't say which ones are tagged

	unnamed bool       // the switch has no name for it, only the number, which can be another one after a restart
	changed *uint64    // the time of the last change of the state, on the clock of the switch
	in, out [3]*uint64 // whole packets to one, to a group and to all; only for the review
	ends    *ends      // what both ends of the cable can do; only for the review
}

// interfaceFields are the fields that a switch may not offer, in the order of the answer.
var interfaceFields = []field[*Interface]{
	{"type", func(f *Interface) bool { return f.Type != "" }},
	{"enabled", func(f *Interface) bool { return f.Enabled != nil }},
	{"state", func(f *Interface) bool { return f.State != "" }},
	{"state_for_seconds", func(f *Interface) bool { return f.StateFor != nil }},
	{"speed_mbps", func(f *Interface) bool { return f.SpeedMbps != nil }},
	{"duplex", func(f *Interface) bool { return f.Duplex != "" }},
	{"in_bytes", func(f *Interface) bool { return f.InBytes != nil }},
	{"out_bytes", func(f *Interface) bool { return f.OutBytes != nil }},
	{"in_errors", func(f *Interface) bool { return f.InErrors != nil }},
	{"out_errors", func(f *Interface) bool { return f.OutErrors != nil }},
	{"in_discards", func(f *Interface) bool { return f.InDiscards != nil }},
	{"out_discards", func(f *Interface) bool { return f.OutDiscards != nil }},
	{"description", func(f *Interface) bool { return f.Description != nil }},
}

var (
	states   = []string{1: "up", 2: "down", 3: "testing", 4: "unknown", 5: "dormant", 6: "not present", 7: "lower layer down"}
	duplexes = []string{1: "unknown", 2: "half", 3: "full"}
	// Ethernet has old numbers, too (RFC 3635).
	interfaces = map[uint64]string{6: "ethernet", 7: "ethernet", 11: "ethernet", 62: "ethernet", 69: "ethernet", 117: "ethernet", 24: "loopback", 53: "virtual", 131: "tunnel", 135: "vlan", 136: "vlan", 161: "port group", 209: "bridge"}
)

func nameOf(names []string, n uint64) string {
	if n < uint64(len(names)) && names[n] != "" {
		return names[n]
	}
	return fmt.Sprintf("other (%d)", n)
}

// names reads which interfaces there are and how they are called.
func (r *reading) names() ([]*Interface, error) {
	if r.interfaceNames != nil {
		return r.interfaceNames, nil
	}
	var all []*Interface
	byIndex := map[uint32]*Interface{}
	// Each column can name an interface. When a switch leaves one out, the interface is still there.
	is := func(i snmp.OID) *Interface {
		at := one(i)
		if at != 0 && byIndex[at] == nil {
			byIndex[at] = &Interface{Index: at}
			all = append(all, byIndex[at])
		}
		return byIndex[at]
	}
	name := func(i snmp.OID, b []byte) {
		if f := is(i); f != nil && f.Name == "" {
			f.Name = text(b)
		}
	}
	if err := r.columns(
		column{oid: ifOperStatus, number: func(i snmp.OID, n uint64) {
			if f := is(i); f != nil {
				f.State = nameOf(states, n)
			}
		}},
		column{oid: ifName, octets: name},
		column{oid: ifDescr, octets: name},
	); err != nil {
		return nil, err
	}
	if len(all) == 0 {
		return nil, errors.New("it does not tell its interfaces: it does not offer them, or the user or community may not read them")
	}
	for _, f := range all {
		if f.Name == "" {
			f.Name, f.unnamed = fmt.Sprintf("interface %d", f.Index), true
		}
	}
	slices.SortFunc(all, func(a, b *Interface) int { return cmp.Compare(a.Index, b.Index) })
	r.interfaceNames = all
	return all, nil
}

// pick returns the interface with this name. One whose name the relay hides can't be asked for.
func pick(ctx context.Context, all []*Interface, port string) (*Interface, error) {
	var found []*Interface
	for _, f := range all {
		if !strings.EqualFold(f.Name, strings.TrimSpace(port)) {
			continue
		}
		if _, hidden := guard.Text(ctx, f.Name); hidden == "" {
			found = append(found, f)
		}
	}
	switch len(found) {
	case 1:
		return found[0], nil
	case 0:
		return nil, errors.New("it has no interface with this name; list_interfaces shows all names")
	}
	return nil, fmt.Errorf("%d of its interfaces have this name, so it is not clear which one is meant", len(found))
}

// Interfaces reads the interfaces with their VLANs, or only one.
func (c *Client) Interfaces(ctx context.Context, port string, offset, limit int) (*Page[*Interface], error) {
	p := &Page[*Interface]{Device: c.name, Support: c.support()}
	missing, err := c.read(ctx, func(r *reading) error {
		all, err := r.interfaces(false)
		if err != nil {
			return err
		}
		byIndex := map[uint32]*Interface{}
		for _, f := range all {
			byIndex[f.Index] = f
		}
		noted(r, all, interfaceFields)
		if port != "" {
			f, err := pick(ctx, all, port)
			if err != nil {
				return err
			}
			all = []*Interface{f}
		}
		p.take(all, offset, limit)
		return r.interfaceVLANs(byIndex, p.Items)
	})
	if err != nil {
		return nil, err
	}
	p.NotOffered = missing
	return p, nil
}

// interfaces reads all of them without their VLANs. forReview also counts what went through, and reads what both ends can do.
func (r *reading) interfaces(forReview bool) ([]*Interface, error) {
	all, err := r.names()
	if err != nil {
		return nil, err
	}
	byIndex := map[uint32]*Interface{}
	for _, f := range all {
		byIndex[f.Index] = f
	}
	var columns []column
	add := func(o snmp.OID, set func(f *Interface, n uint64)) {
		columns = append(columns, column{oid: o, number: func(i snmp.OID, n uint64) {
			if f := byIndex[one(i)]; f != nil {
				set(f, n)
			}
		}})
	}
	add(ifType, func(f *Interface, n uint64) {
		if f.Type = interfaces[n]; f.Type == "" {
			f.Type = fmt.Sprintf("other (%d)", n)
		}
	})
	add(ifAdminStatus, func(f *Interface, n uint64) { on := n == 1; f.Enabled = &on })
	add(ifLastChange, func(f *Interface, n uint64) { f.changed = &n })
	add(ifHighSpeed, func(f *Interface, n uint64) {
		if n > 0 { // 0 is for one that has no speed to name (RFC 2863), such as a port of a virtual switch
			f.SpeedMbps = &n
		}
	})
	add(duplexStatus, func(f *Interface, n uint64) { f.Duplex = nameOf(duplexes, n) })
	add(ifInOctets, func(f *Interface, n uint64) { f.InBytes = &n })
	add(ifOutOctets, func(f *Interface, n uint64) { f.OutBytes = &n })
	add(ifInErrors, func(f *Interface, n uint64) { f.InErrors = &n })
	add(ifOutErrors, func(f *Interface, n uint64) { f.OutErrors = &n })
	add(ifInDiscards, func(f *Interface, n uint64) { f.InDiscards = &n })
	add(ifOutDiscards, func(f *Interface, n uint64) { f.OutDiscards = &n })
	if forReview {
		columns = append(columns, endsOf(byIndex)...)
		for _, p := range packetCounters {
			add(p.oid, func(f *Interface, n uint64) { *p.to(f) = &n })
		}
	}
	if err := r.columns(append(columns, column{oid: ifAlias, octets: func(i snmp.OID, b []byte) {
		if f := byIndex[one(i)]; f != nil {
			f.Description = textOf(b)
		}
	}})...); err != nil {
		return nil, err
	}
	// The clock comes last: a port that changed in between would be later than it.
	up, err := r.Get(sysUpTime)
	if err != nil {
		return nil, err
	}
	if now, known := number(up[0].Value); known {
		for _, f := range all {
			if f.changed != nil && *f.changed <= now { // otherwise the clock has started again since
				n := (now - *f.changed) / 100
				f.StateFor = &n
			}
		}
	}
	return all, nil
}

// interfaceVLANs reads which VLANs are on these interfaces.
func (r *reading) interfaceVLANs(byIndex map[uint32]*Interface, on []*Interface) error {
	ports, err := r.bridgePorts()
	if err != nil {
		return err
	}
	of := map[uint32][]uint32{} // an interface can have several bridge ports (RFC 4188)
	for port, index := range ports {
		if byIndex[index] != nil {
			of[index] = append(of[index], port)
		}
	}
	portVLANs := false
	if err := r.columns(column{oid: portVLAN, number: func(i snmp.OID, n uint64) {
		if f := byIndex[ports[one(i)]]; f != nil {
			f.PortVLAN, portVLANs = &n, true
		}
	}}); err != nil {
		return err
	}
	vlans, err := r.vlans()
	if err != nil {
		return err
	}
	// A list of VLANs is only right when the switch tells the ports of every VLAN.
	untagged := len(vlans) > 0 && len(of) > 0
	carried := untagged
	for _, v := range vlans {
		untagged, carried = untagged && v.untagged != nil, carried && v.ports != nil
	}
	for _, f := range []struct {
		what  string
		there bool
	}{{"port_vlan", portVLANs}, {"untagged_vlans", untagged}, {"tagged_vlans", untagged && carried}} {
		if !f.there {
			r.lacks(f.what)
		}
	}
	for _, f := range on {
		mine := of[f.Index]
		for _, l := range []struct {
			show bool
			to   *[]uint32
			in   func(v *VLAN, port uint32) bool
		}{
			{untagged, &f.UntaggedVLAN, func(v *VLAN, port uint32) bool { return v.untagged.has(port) }},
			{untagged && carried, &f.TaggedVLAN, func(v *VLAN, port uint32) bool { return v.ports.has(port) && !v.untagged.has(port) }},
			{!untagged && carried, &f.VLANs, func(v *VLAN, port uint32) bool { return v.ports.has(port) || v.untagged.has(port) }},
		} {
			if !l.show || len(mine) == 0 {
				continue
			}
			*l.to = []uint32{}
			for _, v := range vlans {
				size := 0
				if slices.ContainsFunc(mine, func(port uint32) bool { return l.in(v, port) }) {
					*l.to, size = append(*l.to, v.ID), 5
				}
				if err := r.grows(size); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// bridgePorts says which interface each port number of the VLAN and address tables means.
func (r *reading) bridgePorts() (map[uint32]uint32, error) {
	ports := map[uint32]uint32{}
	err := r.columns(column{oid: bridgePortInterface, number: func(i snmp.OID, n uint64) {
		if p := one(i); p != 0 && n < 1<<32 {
			ports[p] = uint32(n)
		}
	}})
	return ports, err
}

// VLAN is one VLAN with the names of its ports.
type VLAN struct {
	ID       uint32   `json:"id"`
	Name     *string  `json:"name,omitempty"`
	Untagged []string `json:"untagged_ports,omitzero"`
	Tagged   []string `json:"tagged_ports,omitzero"`
	Ports    []string `json:"ports,omitzero"` // when the switch doesn't say which ones are tagged
	Note     string   `json:"note,omitempty"` // what is missing for this VLAN and not for all

	ports, untagged portList // nil when the switch doesn't say it
}

var vlanFields = []field[*VLAN]{
	{"name", func(v *VLAN) bool { return v.Name != nil }},
	{"untagged_ports", func(v *VLAN) bool { return v.untagged != nil }},
	{"tagged_ports", func(v *VLAN) bool { return v.untagged != nil && v.ports != nil }},
}

const maxVLAN = 4094

// vlans reads the VLANs as they are in use, or as they are set up when the switch only tells that.
func (r *reading) vlans() ([]*VLAN, error) {
	byID := map[uint32]*VLAN{}
	set := func(to func(*VLAN) *portList) func(snmp.OID, []byte) {
		return func(i snmp.OID, b []byte) {
			id := one(i)
			if id == 0 || id > maxVLAN {
				return
			}
			if byID[id] == nil {
				byID[id] = &VLAN{ID: id}
			}
			*to(byID[id]) = append(portList{}, b[:min(len(b), maxPort/8)]...)
		}
	}
	ports, untagged := set(func(v *VLAN) *portList { return &v.ports }), set(func(v *VLAN) *portList { return &v.untagged })
	name := column{oid: vlanName, octets: func(i snmp.OID, b []byte) {
		if v := byID[one(i)]; v != nil {
			v.Name = textOf(b)
		}
	}}
	err := r.columns(column{oid: vlanCurrentPorts, timed: true, octets: ports}, column{oid: vlanCurrentUntagged, timed: true, octets: untagged}, name)
	if err == nil && len(byID) == 0 {
		err = r.columns(column{oid: vlanStaticPorts, octets: ports}, column{oid: vlanStaticUntagged, octets: untagged}, name)
	}
	if err != nil {
		return nil, err
	}
	return slices.SortedFunc(maps.Values(byID), func(a, b *VLAN) int { return int(a.ID) - int(b.ID) }), nil
}

// portList is a list of ports: one bit for each, the first port in the highest bit (RFC 4363).
type portList []byte

const maxPort = 1 << 16 // the highest number of a port is one less

func (l portList) has(port uint32) bool {
	return port > 0 && (port-1)/8 < uint32(len(l)) && l[(port-1)/8]&(0x80>>((port-1)%8)) != 0 //nolint:gosec // at most maxPort/8 bytes
}

// VLANs reads the VLANs with their ports.
func (c *Client) VLANs(ctx context.Context, offset, limit int) (*Page[*VLAN], error) {
	p := &Page[*VLAN]{Device: c.name}
	missing, err := c.read(ctx, func(r *reading) error {
		all, err := r.vlans()
		if err != nil {
			return err
		}
		p.take(all, offset, limit)
		if len(all) == 0 {
			r.lacks("vlans")
			return nil
		}
		noted(r, all, vlanFields)
		name, err := r.portNames()
		if err != nil {
			return err
		}
		list := func(in func(port uint32) bool) ([]string, error) {
			names := []string{}
			for port := uint32(1); port < maxPort; port++ {
				if in(port) {
					n, _, _ := name(port)
					names = append(names, n)
					if err := r.grows(len(n) + 3); err != nil {
						return nil, err
					}
				}
			}
			return names, r.ctx.Err()
		}
		for _, v := range p.Items {
			if (v.untagged == nil || v.ports == nil) && !slices.Contains(r.missing, "tagged_ports") {
				v.Note = "for this VLAN the switch doesn't say which ports are tagged"
			}
			if v.untagged == nil {
				if v.Ports, err = list(v.ports.has); err != nil {
					return err
				}
				continue
			}
			if v.Untagged, err = list(v.untagged.has); err != nil {
				return err
			}
			if v.ports != nil {
				if v.Tagged, err = list(func(port uint32) bool { return v.ports.has(port) && !v.untagged.has(port) }); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	p.NotOffered = missing
	return p, nil
}

// portNames returns the name of the interface for a port number of the VLAN and address tables.
// index is the number of that interface, when known.
func (r *reading) portNames() (func(port uint32) (name string, index uint32, known bool), error) {
	all, err := r.names()
	if err != nil {
		return nil, err
	}
	ports, err := r.bridgePorts()
	if err != nil {
		return nil, err
	}
	byIndex := map[uint32]string{}
	for _, f := range all {
		byIndex[f.Index] = f.Name
	}
	return func(port uint32) (string, uint32, bool) {
		if name := byIndex[ports[port]]; name != "" {
			return name, ports[port], true
		}
		return fmt.Sprintf("bridge port %d", port), 0, false
	}, nil
}

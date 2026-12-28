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
	"unicode"

	"github.com/besfort-ai/relay/internal/snmp"
)

// What is connected to the ports.
var (
	// LLDP-MIB, IEEE 802.1AB
	lldpLocalChassis     = oid("1.0.8802.1.1.2.1.3.2.0")
	lldpLocalPortKind    = oid("1.0.8802.1.1.2.1.3.7.1.2")
	lldpLocalPort        = oid("1.0.8802.1.1.2.1.3.7.1.3")
	lldpLocalDescription = oid("1.0.8802.1.1.2.1.3.7.1.4")
	lldpChassisKind      = oid("1.0.8802.1.1.2.1.4.1.1.4")
	lldpChassis          = oid("1.0.8802.1.1.2.1.4.1.1.5")
	lldpPortKind         = oid("1.0.8802.1.1.2.1.4.1.1.6")
	lldpPort             = oid("1.0.8802.1.1.2.1.4.1.1.7")
	lldpPortDescription  = oid("1.0.8802.1.1.2.1.4.1.1.8")
	lldpName             = oid("1.0.8802.1.1.2.1.4.1.1.9")
	lldpDescription      = oid("1.0.8802.1.1.2.1.4.1.1.10")
	lldpAddress          = oid("1.0.8802.1.1.2.1.4.2.1.3")

	// POWER-ETHERNET-MIB, RFC 3621
	poeEnabled     = oid("1.3.6.1.2.1.105.1.1.1.3")
	poeState       = oid("1.3.6.1.2.1.105.1.1.1.6")
	poeClass       = oid("1.3.6.1.2.1.105.1.1.1.10")
	poeSupply      = oid("1.3.6.1.2.1.105.1.3.1.1.2")
	poeConsumption = oid("1.3.6.1.2.1.105.1.3.1.1.4")
)

// Neighbor is a device that says over LLDP that it is connected to a port.
type Neighbor struct {
	Port            string   `json:"port"`
	Name            *string  `json:"name,omitempty"`
	Description     *string  `json:"description,omitempty"`
	ID              *string  `json:"id,omitempty"`
	RemotePort      *string  `json:"remote_port,omitempty"`
	PortDescription *string  `json:"remote_port_description,omitempty"`
	Addresses       []string `json:"addresses,omitempty"`

	index                 uint32 // of the interface with the name Port, or 0
	local, remote         uint32
	chassisKind, portKind uint64
	chassis, portID       []byte
}

var neighborFields = []field[*Neighbor]{
	{"id", func(n *Neighbor) bool { return n.chassis != nil }},
	{"name", func(n *Neighbor) bool { return n.Name != nil }},
	{"description", func(n *Neighbor) bool { return n.Description != nil }},
	{"remote_port", func(n *Neighbor) bool { return n.portID != nil }},
	{"remote_port_description", func(n *Neighbor) bool { return n.PortDescription != nil }},
	{"addresses", func(n *Neighbor) bool { return n.Addresses != nil }},
}

// Neighbors reads what the neighbors tell about themselves.
func (c *Client) Neighbors(ctx context.Context, port string, offset, limit int) (*Page[*Neighbor], error) {
	p := &Page[*Neighbor]{Device: c.name, NotTested: c.notTested()}
	missing, err := c.read(ctx, func(r *reading) error {
		only, err := r.port(port)
		if err != nil {
			return err
		}
		all, err := r.neighbors()
		if err != nil {
			return err
		}
		if len(all) > 0 {
			ports, err := r.localPorts()
			if err != nil {
				return err
			}
			onPorts(all, ports)
		}
		if only != "" {
			all = slices.DeleteFunc(all, func(n *Neighbor) bool {
				if n.index == 0 {
					r.lacks("the ports of some neighbors")
				}
				return n.Port != only
			})
		}
		p.take(all, offset, limit)
		for _, n := range p.Items {
			if n.chassis != nil {
				id := lldpID(n.chassisKind, 4, 5, n.chassis)
				n.ID = &id
			}
			if n.portID != nil {
				id := lldpID(n.portKind, 3, 4, n.portID)
				n.RemotePort = &id
			}
			if err := r.grows(40 * len(n.Addresses)); err != nil {
				return err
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

// neighbors reads all of them. onPorts then says on which ports they are.
func (r *reading) neighbors() ([]*Neighbor, error) {
	var all []*Neighbor
	rows, err := r.Get(lldpLocalChassis)
	if err != nil {
		return nil, err
	}
	byKey := map[[2]uint32]*Neighbor{}
	const hardwareFamily = 6 // of an address
	// Each column can name a neighbor. When a switch leaves one out, the neighbor is still there.
	at := func(i snmp.OID) *Neighbor {
		key := [2]uint32{i[0], i[1]} // the port and the number of the neighbor there
		if byKey[key] == nil {
			byKey[key] = &Neighbor{local: i[0], remote: i[1]}
			all = append(all, byKey[key])
		}
		return byKey[key]
	}
	var columns []column
	add := func(o snmp.OID, set func(n *Neighbor, v snmp.Value)) {
		columns = append(columns, column{oid: o, timed: true, any: func(i snmp.OID, v snmp.Value) {
			if len(i) == 2 {
				set(at(i), v)
			}
		}})
	}
	kind := func(o snmp.OID, set func(*Neighbor, uint64)) {
		add(o, func(n *Neighbor, v snmp.Value) {
			if k, ok := number(v); ok {
				set(n, k)
			}
		})
	}
	octets := func(o snmp.OID, set func(*Neighbor, []byte)) {
		add(o, func(n *Neighbor, v snmp.Value) {
			if v.Kind == snmp.Octets {
				set(n, v.Bytes)
			}
		})
	}
	kind(lldpChassisKind, func(n *Neighbor, k uint64) { n.chassisKind = k })
	octets(lldpChassis, func(n *Neighbor, b []byte) { n.chassis = b })
	kind(lldpPortKind, func(n *Neighbor, k uint64) { n.portKind = k })
	octets(lldpPort, func(n *Neighbor, b []byte) { n.portID = b })
	octets(lldpPortDescription, func(n *Neighbor, b []byte) { n.PortDescription = textOf(b) })
	octets(lldpName, func(n *Neighbor, b []byte) { n.Name = textOf(b) })
	octets(lldpDescription, func(n *Neighbor, b []byte) { n.Description = textOf(b) })
	columns = append(columns, column{oid: lldpAddress, timed: true, any: func(i snmp.OID, _ snmp.Value) {
		// the port, the neighbor, the family, the length and the address itself
		if len(i) <= 4 || uint64(len(i)) != 4+uint64(i[3]) || slices.Max(i[4:]) > 255 {
			return
		}
		var b []byte
		for _, part := range i[4:] {
			b = append(b, byte(part)) //nolint:gosec // not over 255
		}
		a := ip(i[2], b)
		if i[2] == hardwareFamily {
			a = mac(b)
		}
		n := at(i)
		if n.Addresses == nil {
			n.Addresses = []string{} // the switch has one, also when the relay can't read it
		}
		if a != "" {
			n.Addresses = append(n.Addresses, a)
		}
	}})
	if err := r.columns(columns...); err != nil {
		return nil, err
	}
	if len(all) == 0 {
		if !rows[0].Value.Exists() {
			r.lacks("neighbors")
		}
		return nil, nil
	}
	noted(r, all, neighborFields)
	return all, nil
}

// port looks for the interface that a question is about, if any. That comes first, so that a name
// which doesn't exist is an error also when there is nothing to list.
func (r *reading) port(name string) (string, error) {
	if name == "" {
		return "", nil
	}
	all, err := r.names()
	if err != nil {
		return "", err
	}
	f, err := pick(r.ctx, all, name)
	if err != nil {
		return "", err
	}
	return f.Name, nil
}

// lldpID reads an id, which can be an address or a text. The numbers for the two kinds of
// addresses are not the same for devices and for ports.
func lldpID(kind, hardware, network uint64, b []byte) string {
	switch {
	case kind == hardware && len(b) == 6:
		return mac(b)
	case kind == network && len(b) > 1:
		if a := ip(uint32(b[0]), b[1:]); a != "" {
			return a
		}
	}
	s := text(b)
	if strings.ContainsFunc(s, unicode.IsControl) { // no text
		return fmt.Sprintf("% x", b)
	}
	return s
}

// localPort is a port with a number of LLDP. index is the one of the interface, or 0.
type localPort struct {
	name   string
	index  uint32
	itself string // how the switch calls it when it speaks to the neighbors
}

// someDescriptions is missing when a port got its name from a text that somebody can have typed at another one, too.
const someDescriptions = "the descriptions of some interfaces"

// localPorts names the ports of LLDP, which has its own numbers for them. The switch says for each one
// what it is called, and that is compared with the names of its interfaces.
func (r *reading) localPorts() (map[uint32]localPort, error) {
	interfaces, err := r.names()
	if err != nil {
		return nil, err
	}
	const typedText, nameOfInterface = 1, 5 // kinds of an id
	kinds, ids, descriptions := map[uint32]uint64{}, map[uint32]string{}, map[uint32]string{}
	all := map[uint32]localPort{}
	if err := r.columns(
		column{oid: lldpLocalPortKind, number: func(i snmp.OID, n uint64) { kinds[one(i)] = n }},
		column{oid: lldpLocalPort, octets: func(i snmp.OID, b []byte) {
			ids[one(i)], all[one(i)] = lldpID(kinds[one(i)], 3, 4, b), localPort{itself: string(b)}
		}},
		column{oid: lldpLocalDescription, octets: func(i snmp.OID, b []byte) {
			descriptions[one(i)], all[one(i)] = text(b), all[one(i)]
		}},
	); err != nil {
		return nil, err
	}
	byName := map[string][]*Interface{}
	for _, f := range interfaces {
		byName[strings.ToLower(f.Name)] = append(byName[strings.ToLower(f.Name)], f)
	}
	named := func(name string) *Interface {
		if f := byName[strings.ToLower(name)]; len(f) == 1 {
			return f[0]
		}
		return nil
	}
	texts := slices.Collect(maps.Values(descriptions))
	for number, id := range ids {
		if kinds[number] == typedText {
			texts = append(texts, id)
		}
	}
	typed, whole, err := r.typed(interfaces, texts, named)
	if err != nil {
		return nil, err
	}
	for number, id := range ids {
		if kinds[number] == typedText && len(typed[strings.ToLower(id)]) > 0 {
			ids[number] = "" // the same text once more decides nothing
		}
	}
	// LLDP can describe a port with its real name. Then it doesn't send what somebody typed for this port.
	real := map[uint32]bool{}
	for _, d := range descriptions {
		if f := named(d); whole && f != nil && len(typed[strings.ToLower(d)]) == 0 {
			real[f.Index] = true
		}
	}
	for name, on := range typed {
		typed[name] = slices.DeleteFunc(on, func(index uint32) bool { return real[index] })
	}
	for number, p := range all {
		// Any other kind of id can look like the name of another interface, such as "3".
		names := []string{descriptions[number], ids[number]}
		if kinds[number] == nameOfInterface {
			slices.Reverse(names)
		}
		p.name = cmp.Or(names[0], names[1])
		for _, name := range names {
			f := named(name)
			if f == nil {
				continue
			}
			// Somebody can have typed the name of one port as the description of another one.
			if on := typed[strings.ToLower(name)]; name == descriptions[number] && len(on) > 0 {
				byID := named(ids[number])
				if byID != f && !slices.Contains(on, cmp.Or(byID, f).Index) {
					p.name = "" // it can be either of them
					break
				}
				f = byID
			}
			if !whole && (kinds[number] == typedText || name != ids[number]) {
				r.lacks(someDescriptions) // so somebody can have typed this name at another one
			}
			p.name, p.index = f.Name, f.Index
			break
		}
		all[number] = p
	}
	return all, nil
}

// typed says which interfaces have a description that is the name of another interface, by that name. It asks the
// switch only when one of the texts from LLDP is a name of an interface. whole says that the switch has told the
// description of every interface, also when it is empty.
func (r *reading) typed(interfaces []*Interface, texts []string, named func(string) *Interface) (on map[string][]uint32, whole bool, err error) {
	if !slices.ContainsFunc(texts, func(s string) bool { return named(s) != nil }) {
		return nil, true, nil
	}
	on = map[string][]uint32{}
	told := map[uint32]bool{}
	err = r.columns(column{oid: ifAlias, octets: func(i snmp.OID, b []byte) {
		told[one(i)] = true
		if f := named(text(b)); f != nil && f.Index != one(i) {
			name := strings.ToLower(f.Name)
			on[name] = append(on[name], one(i))
		}
	}})
	return on, !slices.ContainsFunc(interfaces, func(f *Interface) bool { return !told[f.Index] }), err
}

// onPorts gives each neighbor the name of its port.
func onPorts(all []*Neighbor, ports map[uint32]localPort) {
	for _, n := range all {
		n.Port, n.index = cmp.Or(ports[n.local].name, fmt.Sprintf("LLDP port %d", n.local)), ports[n.local].index
	}
	slices.SortStableFunc(all, func(a, b *Neighbor) int {
		return cmp.Or(cmp.Compare(a.local, b.local), cmp.Compare(a.remote, b.remote))
	})
}

// Address is a hardware address and the port behind which the switch last saw it.
type Address struct {
	MAC  string `json:"mac"`
	Port string `json:"port,omitempty"` // missing when the switch doesn't know it any more
	// VLANs has more than one entry when these VLANs share their addresses.
	VLANs []uint32 `json:"vlans,omitempty"`
	// Database is the number of the address table, when the switch does not say for which VLANs it is.
	Database uint32 `json:"address_table,omitempty"`
	Kind     string `json:"kind,omitempty"`

	number, index uint32 // of the port of the bridge, and of the interface when known
	known         bool   // Port is the name of an interface
}

var addressKinds = []string{1: "other", 2: "invalid", 3: "learned", 4: "the switch itself", 5: "set by an admin"}

// Addresses reads the address table: which device is behind which port.
func (c *Client) Addresses(ctx context.Context, port, address string, offset, limit int) (*Page[*Address], error) {
	want := ""
	if address != "" {
		var err error
		if want, err = wantedMAC(address); err != nil {
			return nil, err
		}
	}
	p := &Page[*Address]{Device: c.name}
	missing, err := c.read(ctx, func(r *reading) error {
		only, err := r.port(port)
		if err != nil {
			return err
		}
		all, err := r.addresses()
		if err != nil {
			return err
		}
		if only != "" {
			all = slices.DeleteFunc(all, func(a *Address) bool {
				if !a.known && a.number != 0 {
					r.lacks("the ports of some addresses")
				}
				return a.Port != only
			})
		}
		if want != "" {
			all = slices.DeleteFunc(all, func(a *Address) bool { return a.MAC != want })
		}
		p.take(all, offset, limit)
		for _, a := range p.Items {
			if err := r.grows(5 * len(a.VLANs)); err != nil {
				return err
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

// addresses reads the whole table, each address with the name of its port.
func (r *reading) addresses() ([]*Address, error) {
	var all []*Address
	byKey := map[string]*Address{}
	withoutPort := false
	const most = 200 // so many that one by one takes too long
	// Rows are named by the number of the table and the address, or only by the address.
	read := func(ports, kinds snmp.OID, tables int) error {
		learned := map[string]uint64{} // the kinds of those without a port
		var names []snmp.OID
		port := func(i snmp.OID, n uint64) {
			if len(i) != 6+tables || n >= 1<<32 {
				return
			}
			if a := (&Address{MAC: mac(i[tables:]), number: uint32(n)}); a.MAC != "" {
				if tables == 1 {
					a.Database = i[0]
				}
				byKey[i.String()] = a
				all = append(all, a)
			}
		}
		if err := r.columns(column{oid: ports, number: port}, column{oid: kinds, number: func(i snmp.OID, n uint64) {
			if a := byKey[i.String()]; a != nil {
				a.Kind = nameOf(addressKinds, n)
			} else {
				learned[i.String()], names = n, append(names, i)
			}
		}}); err != nil {
			return err
		}
		// A switch goes on learning addresses while the relay reads. One from after the first column has a port, too.
		withoutPort = withoutPort || len(names) > most
		for _, i := range names {
			if withoutPort {
				break
			}
			rows, err := r.Get(append(slices.Clone(ports), i...))
			if err != nil { // the rest of the list still counts. When the switch is gone, the next question says so
				withoutPort = true
				break
			}
			if n, ok := number(rows[0].Value); ok {
				port(i, n)
			}
			if a := byKey[i.String()]; a != nil {
				a.Kind = nameOf(addressKinds, learned[i.String()])
			} else {
				withoutPort = true // the switch doesn't show it
			}
		}
		return nil
	}
	if err := read(vlanAddressPort, vlanAddressStatus, 1); err != nil {
		return nil, err
	}
	if len(all) > 0 {
		if err := r.tablesOfVLANs(all); err != nil {
			return nil, err
		}
	} else {
		if err := read(bridgeAddressPort, bridgeAddressStatus, 0); err != nil {
			return nil, err
		}
		if len(all) == 0 {
			rows, err := r.Get(bridgeAgingTime)
			if err != nil {
				return nil, err
			}
			if withoutPort || !rows[0].Value.Exists() {
				r.lacks("addresses")
				return nil, nil
			}
		} else {
			r.lacks("vlans of the addresses")
		}
		// Some switches have such a table for each VLAN and show only one of them.
		r.lacks("addresses of other VLANs")
	}
	if withoutPort {
		r.lacks("some addresses")
	}
	if len(all) > 0 {
		noted(r, all, []field[*Address]{{"kind", func(a *Address) bool { return a.Kind != "" }}})
	}
	name, err := r.portNames()
	if err != nil {
		return nil, err
	}
	for _, a := range all {
		if a.number != 0 { // 0 means that the switch doesn't know the port
			a.Port, a.index, a.known = name(a.number)
		}
	}
	return all, nil
}

// tablesOfVLANs says which VLANs each address belongs to. Several VLANs can share one table.
func (r *reading) tablesOfVLANs(all []*Address) error {
	vlans := map[uint32][]uint32{}
	if err := r.columns(column{oid: vlanDatabase, timed: true, number: func(i snmp.OID, n uint64) {
		if n < 1<<32 && one(i) != 0 && one(i) <= maxVLAN {
			vlans[uint32(n)] = append(vlans[uint32(n)], one(i))
		}
	}}); err != nil {
		return err
	}
	if len(vlans) == 0 {
		r.lacks("vlans of the addresses")
	}
	for _, a := range all {
		if a.VLANs = vlans[a.Database]; a.VLANs != nil {
			a.Database = 0
		}
	}
	return nil
}

func wantedMAC(s string) (string, error) {
	if s = normalMAC(s); s == "" {
		return "", errors.New("mac must have 12 hexadecimal digits, such as 00:1b:21:aa:bb:cc")
	}
	return s, nil
}

// normalMAC takes the usual ways to write an address.
func normalMAC(s string) string {
	s = strings.ToLower(strings.NewReplacer(":", "", "-", "", ".", "", " ", "").Replace(s))
	if len(s) != 12 || strings.Trim(s, "0123456789abcdef") != "" {
		return ""
	}
	var parts []string
	for pair := range slices.Chunk([]byte(s), 2) {
		parts = append(parts, string(pair))
	}
	return strings.Join(parts, ":")
}

// PowerPort is a port that can give power to a device.
type PowerPort struct {
	Unit    uint32 `json:"unit"`
	Port    uint32 `json:"port_number"`
	Enabled *bool  `json:"enabled,omitempty"`
	State   string `json:"state,omitempty"`
	Class   *int   `json:"class,omitempty"`
}

// PowerSupply is what one unit of a switch has for all its ports together.
type PowerSupply struct {
	Unit          uint32  `json:"unit"`
	SupplyWatts   *uint64 `json:"supply_watts,omitempty"`
	ConsumedWatts *uint64 `json:"consumed_watts,omitempty"`
}

var powerStates = []string{1: "disabled", 2: "searching", 3: "delivering power", 4: "fault", 5: "test", 6: "other fault"}

// Power reads the ports with power over Ethernet and what the units have for them.
func (c *Client) Power(ctx context.Context, offset, limit int) (*Page[*PowerPort], error) {
	p := &Page[*PowerPort]{Device: c.name}
	missing, err := c.read(ctx, func(r *reading) error {
		var ports []*PowerPort
		byKey := map[[2]uint32]*PowerPort{}
		port := func(set func(p *PowerPort, n uint64)) func(snmp.OID, uint64) {
			return func(i snmp.OID, n uint64) {
				if len(i) == 2 && byKey[[2]uint32{i[0], i[1]}] != nil {
					set(byKey[[2]uint32{i[0], i[1]}], n)
				}
			}
		}
		units := map[uint32]*PowerSupply{}
		unit := func(set func(*PowerSupply, uint64)) func(snmp.OID, uint64) {
			return func(i snmp.OID, n uint64) {
				u := one(i)
				if units[u] == nil {
					units[u] = &PowerSupply{Unit: u}
					p.Supplies = append(p.Supplies, units[u])
				}
				set(units[u], n)
			}
		}
		classes := false
		if err := r.columns(
			column{oid: poeState, number: func(i snmp.OID, n uint64) {
				if len(i) == 2 {
					port := &PowerPort{Unit: i[0], Port: i[1], State: nameOf(powerStates, n)}
					byKey[[2]uint32{i[0], i[1]}] = port
					ports = append(ports, port)
				}
			}},
			column{oid: poeEnabled, number: port(func(p *PowerPort, n uint64) { on := n == 1; p.Enabled = &on })},
			column{oid: poeClass, number: port(func(p *PowerPort, n uint64) {
				classes = true
				if n >= 1 && n <= 5 && p.State == powerStates[3] { // only then the class means something
					class := int(n) - 1
					p.Class = &class
				}
			})},
			column{oid: poeSupply, number: unit(func(s *PowerSupply, n uint64) { s.SupplyWatts = &n })},
			column{oid: poeConsumption, number: unit(func(s *PowerSupply, n uint64) { s.ConsumedWatts = &n })},
		); err != nil {
			return err
		}
		if err := r.grows(100 * len(p.Supplies)); err != nil {
			return err
		}
		p.take(ports, offset, limit)
		if len(ports) == 0 {
			r.lacks("power over Ethernet")
			return nil
		}
		noted(r, ports, []field[*PowerPort]{
			{"enabled", func(p *PowerPort) bool { return p.Enabled != nil }},
			{"class", func(*PowerPort) bool { return classes }},
		})
		if len(p.Supplies) == 0 {
			r.lacks("power_supplies")
			return nil
		}
		noted(r, p.Supplies, []field[*PowerSupply]{
			{"supply_watts", func(s *PowerSupply) bool { return s.SupplyWatts != nil }},
			{"consumed_watts", func(s *PowerSupply) bool { return s.ConsumedWatts != nil }},
		})
		return nil
	})
	if err != nil {
		return nil, err
	}
	p.NotOffered = missing
	return p, nil
}

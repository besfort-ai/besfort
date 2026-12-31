// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package switches

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/besfort-ai/besfort/internal/crash"
	"github.com/besfort-ai/besfort/internal/snmp"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

var (
	lldpLocalChassisKind = oid("1.0.8802.1.1.2.1.3.1.0")
	// IEEE8023-LAG-MIB: the port group each port is in
	groupOfPort = oid("1.2.840.10006.300.43.1.2.1.1.13")
)

// Found says where a hardware address is.
type Found struct {
	MAC    string `json:"mac"`
	Answer string `json:"answer"` // one of the four below
	// Ports are the ones that are left. More than one means that nobody can say which it is.
	Ports []*FoundPort `json:"ports"`
	// Between are ports that only lead to the switch where the device is.
	Between []*FoundPort `json:"on_the_way,omitempty"`
	Asked   int          `json:"switches_asked"`
	NotRead []*NotRead   `json:"switches_not_read,omitempty"`
	// Gaps names, for each switch, what it has no data for.
	Gaps map[string][]string `json:"not_offered,omitempty"`
}

const (
	onePort      = "one port"
	severalPorts = "several ports"
	portNotKnown = "port not known" // the switch has the address without a port
	notSeen      = "not seen"
)

// FoundPort is a port behind which a switch saw the address.
type FoundPort struct {
	Device string `json:"device"`
	Port   string `json:"port,omitempty"` // missing when the switch doesn't know it any more
	// VLANs and Database are as in Address.
	VLANs []uint32 `json:"vlans,omitempty"`
	// MoreVLANs is how many others there are.
	MoreVLANs int      `json:"more_vlans,omitempty"`
	Database  []uint32 `json:"address_tables,omitempty"`
	Kind      string   `json:"kind,omitempty"`
	// Others is how many other addresses the switch saw behind this port.
	Others int `json:"other_addresses"`
	// Neighbors are the names of the devices that say over LLDP that they are on this port.
	Neighbors []string `json:"neighbors,omitempty"`
	// MoreNeighbors is how many others do.
	MoreNeighbors int `json:"more_neighbors,omitempty"`
	// LeadsTo is a switch of this relay on this port.
	LeadsTo string `json:"leads_to,omitempty"`
	// SameName says that the switch has another port with this name.
	SameName bool `json:"another_port_has_this_name,omitempty"`

	key    portKey
	itself []string // how the switch calls this port over LLDP, or each port of a group
}

// portKey is one port of a switch. Two ports can have the same name.
type portKey struct {
	index, bridge uint32 // of the interface, or of the port of the bridge when the interface is not known
	itself        bool   // the address is the one of the switch
}

func keyOf(a *Address) portKey {
	k := portKey{index: a.index, itself: a.Kind == addressKinds[4]}
	if !a.known {
		k.bridge = a.number
	}
	return k
}

// ends says whether the device can be plugged in here, as far as this switch knows its own ports.
func (p *FoundPort) ends() bool { return p.key.index != 0 && !p.SameName || p.key.itself }

// NotRead is a switch that gave no answer, or not all of it. What it did say still counts.
type NotRead struct {
	Device string `json:"device"`
	Why    string `json:"why"`
}

// chassis is how a switch calls itself over LLDP.
type chassis struct {
	kind uint64
	id   string
}

// seen is what one switch says about the address.
type seen struct {
	name    string
	self    chassis
	ports   []*FoundPort
	hears   map[chassis]map[portKey][]cable // who says that it is on which ports, also on those without the address
	doubted map[chassis]map[portKey]bool    // hears where another port hears the same port of this one, so one of them can be wrong
	missing []string
	err     error
}

// cable is what this switch and its neighbor call the two ports that they are connected with.
type cable struct{ mine, theirs string }

const (
	maxNeighbors = 10        // names for one port
	maxCables    = 32        // from one port or port group to one other switch
	maxPorts     = 50        // of one switch behind which it saw the address
	maxTimes     = 5000      // how often one switch may name the address. There are 4094 VLANs
	maxVLANs     = 50        // numbers for one port
	maxFound     = 200 << 10 // bytes. The relay sends no answer above 256 KB
)

// together is how many switches are asked at the same time.
const together = 8

// largeTogether is how many of them can have a large table at the same time. The relay counts only calls.
const largeTogether = 2

// Find asks all switches where they saw this address.
func (c *Connector) Find(ctx context.Context, address string) (*Found, error) {
	want, err := wantedMAC(address)
	if err != nil {
		return nil, err
	}
	if len(c.order) == 0 {
		_, err := c.Device("")
		return nil, err
	}
	all := make([]*seen, len(c.order))
	turn, large := make(chan struct{}, together), make(chan struct{}, largeTogether)
	// The answer comes also when some switches are slow: each gets half of the time, and all together a bit
	// less than there is.
	total := readTime
	if end, ok := ctx.Deadline(); ok {
		total = min(total, time.Until(end))
	}
	asking, stopAsking := context.WithTimeout(ctx, total/10*9)
	defer stopAsking()
	var wait sync.WaitGroup
	for i, name := range c.order {
		sdk.Asks(ctx, name)
		turn <- struct{}{}
		wait.Go(func() {
			defer func() { <-turn }()
			// Nothing else catches a crash here, and one would end the relay.
			defer func() {
				if v := recover(); v != nil {
					place := crash.Where(v)
					all[i] = &seen{name: name, err: fmt.Errorf("switch %s: %w (%s)", name, &crash.Error{Place: place}, place)}
				}
			}()
			if asking.Err() != nil {
				all[i] = &seen{name: name, err: fmt.Errorf("switch %s: it was not asked, because the others took all the time", name)}
				return
			}
			one, stop := context.WithTimeout(asking, total/2)
			defer stop()
			has := false
			defer func() {
				if has {
					<-large
				}
			}()
			outer := one
			one = sdk.OnRoom(one, func() error {
				if !has {
					select {
					case large <- struct{}{}:
						has = true
					case <-outer.Done():
						return outer.Err()
					}
				}
				return sdk.Room(outer)
			})
			// When the time is over, some errors say something else, such as that nobody is there.
			if all[i] = c.devices[name].find(one, want); all[i].err != nil && one.Err() != nil {
				all[i].err = fmt.Errorf("switch %s: it did not give the whole answer in time", name)
			}
		})
	}
	wait.Wait()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	f, ports := &Found{MAC: want, Ports: []*FoundPort{}, Asked: len(all)}, 0
	for _, s := range all {
		ports += len(s.ports)
		if s.err != nil {
			f.NotRead = append(f.NotRead, &NotRead{s.name, s.err.Error()})
			err = s.err
		}
		if len(s.missing) > 0 {
			if f.Gaps == nil {
				f.Gaps = map[string][]string{}
			}
			f.Gaps[s.name] = s.missing
		}
	}
	if len(f.NotRead) == len(all) && ports == 0 {
		return nil, err
	}
	sorting, stop := context.WithTimeout(ctx, total/20)
	defer stop()
	f.sort(sorting, all)
	return f, f.fit(maxFound)
}

// find reads one switch.
func (c *Client) find(ctx context.Context, want string) *seen {
	s := &seen{name: c.name, hears: map[chassis]map[portKey][]cable{}, doubted: map[chassis]map[portKey]bool{}}
	if c.unusable != nil {
		s.err = c.unusable
		return s
	}
	_, s.err = c.read(ctx, func(r *reading) error {
		defer func() { s.missing = r.missing }() // also when it breaks off later
		addresses, err := r.addresses()
		if err != nil {
			return err
		}
		byPort, times := map[portKey]*FoundPort{}, 0
		for _, a := range addresses {
			if a.MAC != want || a.Kind == "invalid" {
				continue
			}
			p := byPort[keyOf(a)]
			if times++; times > maxTimes || p == nil && len(byPort) == maxPorts {
				return fmt.Errorf("it names the address more than %d times or behind more than %d ports, which can't be right", maxTimes, maxPorts)
			}
			if p == nil {
				p = &FoundPort{Device: c.name, Port: a.Port, Kind: a.Kind, key: keyOf(a)}
				byPort[p.key] = p
				s.ports = append(s.ports, p)
			}
			p.VLANs = append(p.VLANs, a.VLANs...)
			if a.Database != 0 {
				p.Database = append(p.Database, a.Database)
			}
		}
		others := map[portKey]map[string]bool{}
		for _, a := range addresses {
			if k := keyOf(a); byPort[k] != nil && a.Port != "" && a.MAC != want {
				if others[k] == nil {
					others[k] = map[string]bool{}
				}
				others[k][a.MAC] = true
			}
		}
		for _, p := range s.ports {
			slices.Sort(p.VLANs)
			p.Others = len(others[p.key])
		}
		// Also a switch that didn't see the address says who it is, for the others.
		rows, err := r.Get(lldpLocalChassisKind, lldpLocalChassis)
		if err != nil {
			return err
		}
		if kind, ok := number(rows[0].Value); ok && rows[1].Value.Kind == snmp.Octets {
			s.self = chassis{kind, string(rows[1].Value.Bytes)}
		}
		if len(s.ports) == 0 {
			return nil
		}
		return r.neighborsOf(s, byPort)
	})
	return s
}

// neighborsOf notes who says over LLDP that it is on which port. In a port group each port has its
// own neighbor, and the addresses are on the group.
func (r *reading) neighborsOf(s *seen, byPort map[portKey]*FoundPort) error {
	interfaces, err := r.names()
	if err != nil {
		return err
	}
	known, withName, groups := map[uint32]bool{}, map[string]int{}, map[uint32]uint32{}
	for _, f := range interfaces {
		known[f.Index] = true
		withName[strings.ToLower(f.Name)]++
	}
	for _, p := range s.ports {
		p.SameName = p.key.index != 0 && withName[strings.ToLower(p.Port)] > 1
	}
	neighbors, err := r.neighbors()
	if err != nil {
		return err
	}
	ports, err := r.localPorts()
	if err != nil {
		return err
	}
	onPorts(neighbors, ports)
	if err := r.columns(column{oid: groupOfPort, number: func(i snmp.OID, n uint64) {
		if n < 1<<32 && known[uint32(n)] {
			groups[one(i)] = uint32(n)
		}
	}}); err != nil {
		return err
	}
	for _, l := range ports {
		if p := byPort[portKey{index: cmp.Or(groups[l.index], l.index)}]; p != nil && l.itself != "" {
			p.itself = append(p.itself, l.itself)
		}
	}
	// says is one port of a neighbor, and spot is where this switch hears it. local is only there without an interface.
	type says struct {
		id   chassis
		port string
	}
	type spot struct {
		on    portKey
		local uint32
	}
	first := map[says]spot{}
	named := map[*FoundPort]map[string]bool{}
	for _, n := range neighbors {
		if n.chassis != nil && len(n.portID) > 0 { // before any limit, so that nobody can hide it
			id := chassis{n.chassisKind, string(n.chassis)}
			here := spot{on: portKey{index: cmp.Or(groups[n.index], n.index)}}
			if n.index == 0 {
				here = spot{local: n.local}
			}
			port := says{id, string(n.portID)}
			if before, ok := first[port]; !ok {
				first[port] = here
			} else if before != here {
				if s.doubted[id] == nil {
					s.doubted[id] = map[portKey]bool{}
				}
				s.doubted[id][before.on], s.doubted[id][here.on] = true, true
			}
		}
		if n.index == 0 { // a name that two ports have says nothing
			r.lacks("the ports of some neighbors")
			continue
		}
		on := portKey{index: cmp.Or(groups[n.index], n.index)}
		if n.chassis != nil {
			id := chassis{n.chassisKind, string(n.chassis)}
			if s.hears[id] == nil {
				s.hears[id] = map[portKey][]cable{}
			}
			if len(s.hears[id][on]) < maxCables {
				s.hears[id][on] = append(s.hears[id][on], cable{ports[n.local].itself, string(n.portID)})
			}
		}
		p := byPort[on]
		if p == nil {
			continue
		}
		name := lldpID(n.chassisKind, 4, 5, n.chassis)
		if n.Name != nil {
			name = cmp.Or(*n.Name, name)
		}
		if name == "" || named[p][name] {
			continue
		}
		if named[p] == nil {
			named[p] = map[string]bool{}
		}
		if named[p][name] = true; len(p.Neighbors) < maxNeighbors {
			p.Neighbors = append(p.Neighbors, name) // a whole one, because nobody knows half of a secret as one
		} else {
			p.MoreNeighbors++
		}
	}
	return nil
}

// sort finds out which ports only lead to another switch of this relay. Three things have to be there,
// for each VLAN of the port:
//   - both switches say over LLDP that they are connected to each other on this port
//   - the other one saw the address in this VLAN
//   - the way ends there, or at a switch behind it, on a port that leads to no other switch
//
// So a port is never left out for another reason, such as many addresses. When the time is over, the ports
// that are left stay in the answer.
func (f *Found) sort(ctx context.Context, all []*seen) {
	byChassis := map[chassis]*seen{}
	for _, s := range all {
		if s.self.id == "" {
			continue
		}
		if byChassis[s.self] != nil { // two that call themselves the same: nobody can say which one it is
			byChassis[s.self] = &seen{}
			continue
		}
		byChassis[s.self] = s
	}
	type place struct {
		on *seen
		at portKey
	}
	// between holds how the switch on calls its ports to the switch to, and what it hears from there.
	type pair struct{ on, to *seen }
	between := map[pair]*cables{}
	heard := map[chassis]map[string]bool{} // the ports of a switch that any other one hears
	inVLAN := map[*seen]map[uint32][]*FoundPort{}
	for _, s := range all {
		for id, ports := range s.hears {
			to := byChassis[id]
			known := to != nil && to != s
			c := &cables{ports: len(ports), mine: map[string]bool{}, theirs: map[string]bool{}}
			for _, list := range ports {
				for _, one := range list {
					if heard[id] == nil {
						heard[id] = map[string]bool{}
					}
					heard[id][one.theirs] = true
					c.mine[one.mine], c.theirs[one.theirs] = true, true
				}
			}
			if known {
				between[pair{s, to}] = c
			}
		}
		inVLAN[s] = map[uint32][]*FoundPort{}
		for _, p := range s.ports {
			for _, v := range p.VLANs {
				inVLAN[s][v] = append(inVLAN[s][v], p)
			}
		}
	}
	// hears are the switches of this relay on a port, and leading those that hear it, too.
	hears, leading := map[place][]*seen{}, map[place][]*seen{}
	for _, s := range all {
		for id, ports := range s.hears {
			to := byChassis[id]
			if to == nil || to == s {
				continue
			}
			for _, p := range s.ports {
				if list := ports[p.key]; len(list) > 0 {
					here := place{s, p.key}
					hears[here] = append(hears[here], to)
					if !s.doubted[id][p.key] && connected(list, len(ports), between[pair{to, s}]) {
						leading[here] = append(leading[here], to)
					}
				}
			}
		}
	}
	for _, next := range []map[place][]*seen{hears, leading} {
		for _, list := range next {
			slices.SortFunc(list, func(a, b *seen) int { return cmp.Compare(a.name, b.name) })
		}
	}
	// end says that the device can be plugged in at this port: the switch hears no other one there, and no
	// other one hears this port.
	end := func(on *seen, p *FoundPort) bool {
		return p.ends() && len(hears[place{on, p.key}]) == 0 && !slices.ContainsFunc(p.itself, func(name string) bool { return heard[on.self][name] })
	}
	// leads gives the switch behind this port over which the way ends, for one VLAN.
	var leads func(from place, vlan uint32, been map[place]bool) *seen
	leads = func(from place, vlan uint32, been map[place]bool) *seen {
		if been[from] || ctx.Err() != nil {
			return nil
		}
		been[from] = true
		for _, to := range leading[from] {
			for _, p := range inVLAN[to][vlan] {
				if end(to, p) || leads(place{to, p.key}, vlan, been) != nil {
					return to
				}
			}
		}
		return nil
	}
	for _, s := range all {
		for _, p := range s.ports {
			here := place{s, p.key}
			if n := hears[here]; len(n) > 0 {
				p.LeadsTo = n[0].name
			}
			only := len(p.VLANs) > 0 && len(p.Database) == 0
			for _, v := range slices.Backward(p.VLANs) {
				to := leads(here, v, map[place]bool{})
				if to == nil {
					only = false
					break
				}
				p.LeadsTo = to.name
			}
			if only {
				f.Between = append(f.Between, p)
			} else {
				f.Ports = append(f.Ports, p)
			}
		}
	}
	switch {
	case len(f.Ports) == 0:
		f.Answer = notSeen
	case len(f.Ports) > 1:
		f.Answer = severalPorts
	case f.Ports[0].Port == "" && !f.Ports[0].key.itself:
		f.Answer = portNotKnown
	default:
		f.Answer = onePort
	}
}

// cables is what one switch says about its ports to another one: how it calls them, and how the other one does.
type cables struct {
	ports        int
	mine, theirs map[string]bool
}

// connected reports whether both switches hear each other on this port. list is what the switch hears from
// the other one there, on is the number of ports where it hears it, and there is what the other one says.
func connected(list []cable, on int, there *cables) bool {
	if there == nil {
		return false
	}
	compared := false
	for _, c := range list {
		if c.theirs != "" && there.mine[c.theirs] || c.mine != "" && there.theirs[c.mine] {
			return true
		}
		compared = compared || c.theirs != "" && !there.mine[""] || c.mine != "" && !there.theirs[""]
	}
	// Without names there can only be one cable.
	return !compared && on == 1 && there.ports == 1
}

// fit shortens the answer when it is too long. Each switch has the same part of it, so that one that says
// too much doesn't take the place of the others.
func (f *Found) fit(limit int) error {
	size, all, total := map[*FoundPort]int{}, map[string]int{}, 0
	measure := func(p *FoundPort) error {
		b, err := json.Marshal(p)
		size[p] = len(b)
		return err
	}
	for _, list := range [][]*FoundPort{f.Ports, f.Between} {
		for _, p := range list {
			if len(p.VLANs) > maxVLANs {
				p.VLANs, p.MoreVLANs = p.VLANs[:maxVLANs], len(p.VLANs)-maxVLANs
			}
			if err := measure(p); err != nil {
				return err
			}
			all[p.Device] += size[p]
			total += size[p]
		}
	}
	if total <= limit {
		return nil
	}
	// The names of neighbors go first, because a port says more than they do.
	for _, list := range [][]*FoundPort{f.Ports, f.Between} {
		for _, p := range list {
			if all[p.Device] > limit/f.Asked && len(p.Neighbors) > 0 {
				p.MoreNeighbors += len(p.Neighbors)
				p.Neighbors = nil
				total -= size[p]
				if err := measure(p); err != nil {
					return err
				}
				total += size[p]
			}
		}
	}
	if total <= limit {
		return nil
	}
	left, out := map[string]int{}, map[string]int{}
	tooMuch := func(p *FoundPort) bool {
		if left[p.Device] += size[p]; left[p.Device] <= limit/f.Asked {
			return false
		}
		out[p.Device]++
		return true
	}
	f.Ports, f.Between = slices.DeleteFunc(f.Ports, tooMuch), slices.DeleteFunc(f.Between, tooMuch)
	for _, name := range slices.Sorted(maps.Keys(out)) {
		f.NotRead = append(f.NotRead, &NotRead{name, fmt.Sprintf("switch %s: its answer is too long, so %d of its ports are left out here", name, out[name])})
	}
	return nil
}

// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package switches

import (
	"fmt"

	"github.com/besfort-ai/besfort/internal/checks"
	"github.com/besfort-ai/besfort/internal/snmp"
)

// ends is what the two ends of a cable say to each other about their speeds.
type ends struct {
	plugs    int     // how many the port has; with two, nobody knows which one the speed is about
	auto     *uint64 // 1 when the port looks for the best speed by itself
	can      []byte  // what the port can do
	offers   []byte  // what it tells the other end
	received []byte  // what the other end told it
}

// speeds are the kinds of a connection that two ends can agree on, by their bits in IANA-MAU-MIB, in Mbit/s. The other
// bits are about pauses and repairs. Newer kinds than these aren't known here.
var speeds = map[int]uint64{
	1: 10, 2: 10, 3: 100, 4: 100, 5: 100, 6: 100, 7: 100, 12: 1000, 13: 1000, 14: 1000, 15: 1000, 16: 10_000, 17: 1000, 18: 10_000, 19: 10_000,
	20: 40_000, 21: 40_000, 22: 100_000, 23: 1000, 24: 25_000, 25: 25_000, 28: 25_000, 29: 40_000, 30: 100_000, 31: 100_000, 32: 100_000,
	34: 2500, 35: 5000, 36: 2500, 37: 5000, 38: 50_000, 39: 100_000, 40: 200_000, 41: 10, 42: 10, 43: 2500, 44: 5000, 45: 10_000, 46: 25_000,
	47: 800_000, 48: 100_000, 49: 200_000, 50: 400_000, 51: 100,
}

// fastestOf is the highest speed that stands in both, or 0.
func fastestOf(one, other []byte) (best uint64) {
	has := func(bits []byte, n int) bool { return n/8 < len(bits) && bits[n/8]&(0x80>>(n%8)) != 0 }
	for bit, speed := range speeds {
		if speed > best && has(one, bit) && has(other, bit) {
			best = speed
		}
	}
	return best
}

// endsOf are the columns about the two ends of a cable.
func endsOf(byIndex map[uint32]*Interface) []column {
	of := func(i snmp.OID) *ends {
		if len(i) != 2 || byIndex[i[0]] == nil { // the port, and which plug of it
			return &ends{}
		}
		f := byIndex[i[0]]
		if f.ends == nil {
			f.ends = &ends{}
		}
		return f.ends
	}
	return []column{
		{oid: mauAuto, number: func(i snmp.OID, n uint64) { e := of(i); e.plugs, e.auto = e.plugs+1, &n }},
		{oid: mauCan, octets: func(i snmp.OID, b []byte) { of(i).can = b }},
		{oid: mauOffers, octets: func(i snmp.OID, b []byte) { of(i).offers = b }},
		{oid: mauReceived, octets: func(i snmp.OID, b []byte) { of(i).received = b }},
	}
}

// slow looks for ports that run slower than both ends can.
func (r *Report) slow(all []*Interface) {
	named := namesOf(all)
	var noSpeed, unknown []string
	said, judged, left := false, 0, 0
	for _, f := range all {
		said = said || f.ends != nil
		if saysState(f) && f.State != "up" {
			continue
		}
		left++ // until it is judged
		name := checks.Name(f.Name)
		if f.SpeedMbps == nil {
			noSpeed = append(noSpeed, name)
			continue
		}
		e, speed := f.ends, *f.SpeedMbps
		if e == nil || e.plugs != 1 || e.received == nil || e.can == nil && e.offers == nil {
			if speed < fastest { // a port for a fiber mostly has nothing to say here
				unknown = append(unknown, name)
			}
			continue
		}
		judged++
		if *e.auto != 1 { // somebody set the speed
			continue
		}
		both, able := fastestOf(e.offers, e.received), fastestOf(e.can, e.received)
		var why string
		switch {
		case both > speed:
			why = fmt.Sprintf("Both ends offer %d Mbit/s, and the port runs with %d.", both, speed)
		case able > speed:
			both = able
			why = fmt.Sprintf("The port can do %d Mbit/s and the other end offers it, but the port runs with %d and doesn't offer more now. Somebody can have limited it, or the switch gave up the higher speed because the cable is bad.", able, speed)
		default:
			continue
		}
		r.found(checkSlow, checkSlow.Severity, "port "+name, fmt.Sprintf("Port %s runs with %d Mbit/s, and both ends can do %d", name, speed, both), why).
			About("port "+name, f.Name, speed, both).Unclear(f.unnamed || named[checks.ObjectName(name)] > 1)
	}
	// Many switches have no such table, or fill only a part of it. Then one note is enough.
	if !said || judged == 0 && len(unknown) == 0 {
		if left > 0 {
			r.unread = append(r.unread, "whether ports run slower than they could")
			r.Notes = append(r.Notes, "The switch does not say enough about the two ends of a cable. So this report doesn't say whether a port runs slower than it could.")
		}
		return
	}
	if len(noSpeed) > 0 {
		r.gap(checkSlow, "The switch does not say how fast these ports run: "+names(noSpeed)+".")
	}
	if len(unknown) > 0 {
		r.gap(checkSlow, "The switch does not say what both ends of the cable can do at these ports, which run with less than 1000 Mbit/s: "+names(unknown)+".")
	}
}

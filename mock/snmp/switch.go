// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package snmp

import "fmt"

// Switch returns the values of a made-up switch, with the tables of the RFCs 2863, 3418, 3621,
// 3635, 4188, 4363 and 6933, and of IEEE 802.1AB. The numbers of its interfaces, of its ports in
// the bridge and of its ports in LLDP all differ, as they may.
//
// Port 1/1/1 has a PC, 1/1/2 a phone with a PC behind it, 1/1/3 nothing for a day, 1/1/4 is
// switched off, and 1/1/25 leads to another switch with the VLANs 10, 20 and 30.
func Switch() Values {
	v := Values{}
	v.Set("1.3.6.1.2.1.1.1.0", "text", "Made-up switch, 25 ports")
	v.Set("1.3.6.1.2.1.1.3.0", "ticks", 100*200_000)
	v.Set("1.3.6.1.2.1.1.5.0", "text", "sw-floor-1")
	v.Set("1.3.6.1.2.1.1.6.0", "text", "Floor 1")
	for column, value := range map[int]Row{5: {Type: "int", Value: 3}, 10: {Type: "text", Value: "4.2.1"}, 11: {Type: "text", Value: "SIM0001"}, 13: {Type: "text", Value: "MS-25"}} {
		v.Set(fmt.Sprintf("1.3.6.1.2.1.47.1.1.1.1.%d.1", column), value.Type.(string), value.Value)
	}
	v.Set("1.3.6.1.2.1.47.1.1.1.1.5.2", "int", 6) // a power supply is no unit

	ports := []struct {
		name, alias    string
		index, bridge  int
		admin, oper    int
		changed, speed int
		errors         int
		vlan           int
	}{
		{"1/1/1", "reception", 101, 1, 1, 1, 5000, 1000, 0, 10},
		{"1/1/2", "", 102, 2, 1, 1, 6000, 1000, 17, 10},
		{"1/1/3", "", 103, 3, 1, 2, 100 * 113_600, 0, 0, 10},
		{"1/1/4", "", 104, 4, 2, 2, 0, 0, 0, 1},
		{"1/1/25", "to sw-core", 125, 25, 1, 1, 4000, 10000, 0, 1},
	}
	for _, p := range ports {
		set := func(column string, kind string, value any) { v.Set(fmt.Sprintf("%s.%d", column, p.index), kind, value) }
		set("1.3.6.1.2.1.2.2.1.2", "text", "Port "+p.name)
		set("1.3.6.1.2.1.2.2.1.3", "int", 6)
		set("1.3.6.1.2.1.2.2.1.7", "int", p.admin)
		set("1.3.6.1.2.1.2.2.1.8", "int", p.oper)
		set("1.3.6.1.2.1.2.2.1.9", "ticks", p.changed)
		for i, column := range []string{"14", "20", "13", "19"} { // each counter has its own number
			n := 0
			if p.errors > 0 {
				n = p.errors + i
			}
			set("1.3.6.1.2.1.2.2.1."+column, "counter", n)
		}
		set("1.3.6.1.2.1.31.1.1.1.1", "text", p.name)
		set("1.3.6.1.2.1.31.1.1.1.6", "counter64", uint64(5_000_000_000_000)+uint64(p.index))
		set("1.3.6.1.2.1.31.1.1.1.10", "counter64", p.index)
		for i, column := range []string{"7", "8", "9", "11", "12", "13"} { // packets to one, to a group and to all, in and out
			set("1.3.6.1.2.1.31.1.1.1."+column, "counter64", uint64(100_000*(i+1)))
		}
		set("1.3.6.1.2.1.31.1.1.1.15", "gauge", p.speed)
		set("1.3.6.1.2.1.31.1.1.1.18", "text", p.alias)
		if p.oper == 1 {
			set("1.3.6.1.2.1.10.7.2.1.19", "int", 3)
		}
		if p.index != 125 { // the port for a fiber has no second end to talk to about its speed
			heard := "0000"
			if p.oper == 1 {
				heard = "6c01"
			}
			// 10, 100 and 1000 Mbit/s over copper: the port looks for the best one, can do them, offers them, and hears them.
			for column, value := range map[int]Row{1: {Type: "int", Value: 1}, 9: {Type: "hex", Value: "6c01"}, 10: {Type: "hex", Value: "6c01"}, 11: {Type: "hex", Value: heard}} {
				v.Set(fmt.Sprintf("1.3.6.1.2.1.26.5.1.1.%d.%d.1", column, p.index), value.Type.(string), value.Value)
			}
		}
		v.Set(fmt.Sprintf("1.3.6.1.2.1.17.1.4.1.2.%d", p.bridge), "int", p.index)
		v.Set(fmt.Sprintf("1.3.6.1.2.1.17.7.1.4.5.1.1.%d", p.bridge), "gauge", p.vlan)
	}

	// The bits of a list of ports: 1 is 80000000, 25 is 00000080.
	for id, vlan := range map[int]struct{ name, all, untagged string }{
		1:  {"default", "10000080", "10000080"}, // 4 and 25
		10: {"office", "e0000080", "e0000000"},  // 1 to 3, and 25 tagged
		20: {"phones", "40000080", "00000000"},  // 2 and 25 tagged
		30: {"guests", "00000080", "00000000"},  // only 25
	} {
		v.Set(fmt.Sprintf("1.3.6.1.2.1.17.7.1.4.2.1.3.0.%d", id), "gauge", 1000+id) // the number of its address table
		v.Set(fmt.Sprintf("1.3.6.1.2.1.17.7.1.4.2.1.4.0.%d", id), "hex", vlan.all)
		v.Set(fmt.Sprintf("1.3.6.1.2.1.17.7.1.4.2.1.5.0.%d", id), "hex", vlan.untagged)
		v.Set(fmt.Sprintf("1.3.6.1.2.1.17.7.1.4.3.1.1.%d", id), "text", vlan.name)
	}

	v.Set("1.3.6.1.2.1.17.4.2.0", "int", 300)
	v.Address(10, "0.27.33.0.0.1", 1)
	v.Address(10, "0.27.33.0.0.2", 2)
	v.Address(20, "0.27.33.0.0.32", 2)
	v.Address(30, "0.27.33.0.0.48", 25)

	v.Chassis("001b210000ff")
	v.Neighbor(7, "1/1/2", "001b21000020", "phone-20", "Made-up phone", "192.0.2.20")
	v.Neighbor(9, "1/1/25", "001b21000099", "sw-core", "Made-up core switch", "192.0.2.1")

	for port, state := range map[int]int{1: 2, 2: 3, 3: 2, 4: 1} {
		on := 1
		if state == 1 {
			on = 2
		}
		v.Set(fmt.Sprintf("1.3.6.1.2.1.105.1.1.1.3.1.%d", port), "int", on)
		v.Set(fmt.Sprintf("1.3.6.1.2.1.105.1.1.1.6.1.%d", port), "int", state)
		v.Set(fmt.Sprintf("1.3.6.1.2.1.105.1.1.1.10.1.%d", port), "int", 3)
	}
	v.Set("1.3.6.1.2.1.105.1.3.1.1.2.1", "gauge", 370)
	v.Set("1.3.6.1.2.1.105.1.3.1.1.4.1", "gauge", 6)
	return v
}

// Address adds a learned hardware address, written as six numbers with dots, on a port of the bridge.
func (v Values) Address(vlan int, mac string, port int) {
	v.Set(fmt.Sprintf("1.3.6.1.2.1.17.7.1.2.2.1.2.%d.%s", 1000+vlan, mac), "int", port)
	v.Set(fmt.Sprintf("1.3.6.1.2.1.17.7.1.2.2.1.3.%d.%s", 1000+vlan, mac), "int", 3)
}

// Chassis sets the hardware address with which the switch names itself over LLDP.
func (v Values) Chassis(mac string) {
	v.Set("1.0.8802.1.1.2.1.3.1.0", "int", 4)
	v.Set("1.0.8802.1.1.2.1.3.2.0", "hex", mac)
}

// Neighbor adds a device that says over LLDP that it is on a port.
func (v Values) Neighbor(port int, name, chassis, system, description, address string) {
	v.Set(fmt.Sprintf("1.0.8802.1.1.2.1.3.7.1.3.%d", port), "text", name)
	for column, value := range map[int]Row{
		4: {Type: "int", Value: 4}, 5: {Type: "hex", Value: chassis}, 6: {Type: "int", Value: 5}, 7: {Type: "text", Value: "1/1/25"},
		8: {Type: "text", Value: "Uplink"}, 9: {Type: "text", Value: system}, 10: {Type: "text", Value: description},
	} {
		v.Set(fmt.Sprintf("1.0.8802.1.1.2.1.4.1.1.%d.900.%d.1", column, port), value.Type.(string), value.Value)
	}
	v.Set(fmt.Sprintf("1.0.8802.1.1.2.1.4.2.1.3.900.%d.1.1.4.%s", port, address), "int", 2)
}

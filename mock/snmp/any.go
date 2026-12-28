// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package snmp

import "fmt"

// Printer returns the values of a made-up printer, with the tables of the RFCs 2790, 2863, 3418 and 3805.
func Printer() Values {
	v := host("Made-up printer, color", "printer-2", "Floor 2")
	v.Set("1.3.6.1.2.1.25.3.2.1.2.1", "oid", "1.3.6.1.2.1.25.3.1.5")
	v.Set("1.3.6.1.2.1.25.3.2.1.3.1", "text", "Made-up Color 400")
	v.Set("1.3.6.1.2.1.25.3.2.1.3.2", "text", "Made-up processor")
	v.Set("1.3.6.1.2.1.25.3.5.1.1.1", "int", 3)
	v.Set("1.3.6.1.2.1.25.3.5.1.2.1", "hex", "2004") // low toner, input tray empty
	for i, s := range []struct {
		name                     string
		class, unit, most, level int
	}{{"Black toner", 3, 7, 12000, 600}, {"Cyan toner", 3, 19, -2, 40}, {"Drum", 3, 7, -2, -3}, {"Waste box", 4, 19, 100, 90}, {"Staples", 3, 18, -2, -2}} {
		for column, value := range map[int]int{4: s.class, 7: s.unit, 8: s.most, 9: s.level} {
			v.Set(fmt.Sprintf("1.3.6.1.2.1.43.11.1.1.%d.1.%d", column, i+1), "int", value)
		}
		v.Set(fmt.Sprintf("1.3.6.1.2.1.43.11.1.1.6.1.%d", i+1), "text", s.name)
	}
	return v
}

// Storage returns the values of a made-up storage system, with the tables of the RFCs 2790, 2863 and 3418. It also has a
// list of its programs, and one of them was started with a password.
func Storage() Values {
	v := host("Made-up storage, 4 disks", "nas-1", "Rack 1")
	for i, s := range []struct {
		name                   string
		kind, unit, size, used int
	}{{"Physical memory", 2, 1024, 8_000_000, 7_600_000}, {"/volume1", 4, 65536, 100_000_000, 91_500_000}, {"/backup", 10, 4096, 0, 0}} {
		v.Set(fmt.Sprintf("1.3.6.1.2.1.25.2.3.1.2.%d", i+1), "oid", fmt.Sprintf("1.3.6.1.2.1.25.2.1.%d", s.kind))
		v.Set(fmt.Sprintf("1.3.6.1.2.1.25.2.3.1.3.%d", i+1), "text", s.name)
		for column, value := range map[int]int{4: s.unit, 5: s.size, 6: s.used} {
			v.Set(fmt.Sprintf("1.3.6.1.2.1.25.2.3.1.%d.%d", column, i+1), "int", value)
		}
	}
	v.Set("1.3.6.1.2.1.25.4.2.1.1.7", "int", 7)
	v.Set("1.3.6.1.2.1.25.4.2.1.2.7", "text", "backup")
	v.Set("1.3.6.1.2.1.25.4.2.1.5.7", "text", "--user backup --password made-up-Hunter22")
	return v
}

// UPS returns the values of a made-up uninterruptible power supply that runs on its battery, with the tables of RFC 1628.
func UPS() Values {
	v := host("Made-up UPS card", "ups-1", "Rack 1")
	for name, value := range map[string]string{"1.1.0": "Made-up Power", "1.2.0": "MP 3000", "1.3.0": "2.1"} {
		v.Set("1.3.6.1.2.1.33.1."+name, "text", value)
	}
	for name, value := range map[string]int{"2.1.0": 2, "2.2.0": 95, "2.3.0": 38, "2.4.0": 87, "4.1.0": 5, "4.4.1.5.1": 31, "4.4.1.5.2": 44, "4.4.1.5.3": 12} {
		v.Set("1.3.6.1.2.1.33.1."+name, "int", value)
	}
	v.Set("1.3.6.1.2.1.33.1.6.1.0", "gauge", 1)
	return v
}

// host has what nearly every device tells: its name, and one network interface.
func host(description, name, location string) Values {
	v := Values{}
	v.Set("1.3.6.1.2.1.1.1.0", "text", description)
	v.Set("1.3.6.1.2.1.1.3.0", "ticks", 100*86_400)
	v.Set("1.3.6.1.2.1.1.5.0", "text", name)
	v.Set("1.3.6.1.2.1.1.6.0", "text", location)
	v.Set("1.3.6.1.2.1.2.2.1.2.1", "text", "eth0")
	v.Set("1.3.6.1.2.1.2.2.1.3.1", "int", 6)
	v.Set("1.3.6.1.2.1.2.2.1.7.1", "int", 1)
	v.Set("1.3.6.1.2.1.2.2.1.8.1", "int", 1)
	return v
}

// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package rules

import "slices"

// RiskyPort is a usual port of a service that should never be open to the whole internet.
type RiskyPort struct {
	Protocol string
	Port     int
	Name     string
}

// Line is where the port is on the line of Ports.
func (r RiskyPort) Line() int {
	if r.Protocol == "UDP" {
		return UDP + r.Port
	}
	return r.Port
}

// RiskyPorts are the usual ports of services that should never be open to the whole internet.
var RiskyPorts = []RiskyPort{
	{"TCP", 21, "FTP"}, {"TCP", 22, "SSH"}, {"TCP", 23, "TELNET"}, {"UDP", 69, "TFTP"}, {"UDP", 137, "NetBIOS"}, {"UDP", 138, "NetBIOS"}, {"TCP", 139, "NetBIOS"},
	{"TCP", 161, "SNMP"}, {"UDP", 161, "SNMP"}, {"TCP", 162, "SNMP"}, {"UDP", 162, "SNMP"}, {"TCP", 389, "LDAP"},
	{"UDP", 389, "LDAP"}, {"TCP", 445, "SMB"}, {"TCP", 1433, "MS-SQL"}, {"TCP", 1434, "MS-SQL"}, {"TCP", 1512, "WINS"}, {"UDP", 1512, "WINS"},
	{"TCP", 3306, "MYSQL"}, {"TCP", 3389, "RDP"}, {"UDP", 3389, "RDP"}, {"TCP", 5900, "VNC"},
}

// RiskyIn names the services on these ports that should never be open to the whole internet.
func RiskyIn(protocol string, from, to int) (names []string) {
	for _, r := range RiskyPorts {
		if r.Protocol == protocol && from <= r.Port && r.Port <= to && !slices.Contains(names, r.Name) {
			names = append(names, r.Name)
		}
	}
	return names
}

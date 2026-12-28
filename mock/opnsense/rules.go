// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense

import (
	"fmt"
	"strings"
)

// Rule is one in the new form with the values that OPNsense gives a new rule. fields replace them.
func Rule(n int, group string, fields object) object {
	r := object{
		"uuid": fmt.Sprintf("00000000-0000-4000-8000-%012d", n), "enabled": "1", "statetype": "keep", "%statetype": "keep state", "state-policy": "", "sequence": fmt.Sprint(n),
		"sort_order": fmt.Sprintf("%s.0%06d", group, n), "prio_group": group, "action": "pass", "%action": "Pass", "quick": "1", "interfacenot": "0", "interface": "lan", "%interface": "LAN",
		"received-on-not": "0", "received-on": "", "direction": "in", "%direction": "In", "ipprotocol": "inet", "%ipprotocol": "IPv4", "protocol": "any", "%protocol": "any", "icmptype": "", "icmp6type": "",
		"source_net": "any", "source_not": "0", "source_port": "", "destination_net": "any", "destination_not": "0", "destination_port": "", "divert-to": "", "gateway": "", "replyto": "", "disablereplyto": "0",
		"log": "0", "allowopts": "0", "nosync": "0", "nopfsync": "0", "statetimeout": "", "udp-first": "", "udp-multiple": "", "udp-single": "", "adaptivestart": "", "adaptiveend": "", "set-prio-low": "", "audit": "", "max-src-nodes": "", "max-src-states": "", "max-src-conn": "", "max": "", "max-src-conn-rate": "", "max-src-conn-rates": "", "max-pkt-rate-number": "", "max-pkt-rate-seconds": "",
		"overload": "", "prio": "", "set-prio": "", "tag": "", "tagged": "", "tcpflags1": "", "tcpflags2": "", "tcpflags_any": "0", "categories": "", "sched": "", "tos": "", "shaper1": "", "shaper2": "", "description": "",
		"category_colors": list{}, "evaluations": 900, "packets": 420, "bytes": 65536, "states": 2, "pf_rules": 1,
	}
	for k, v := range fields {
		r[k] = v
	}
	return r
}

// Own is a rule in the old form, or one that OPNsense makes itself. It has only the fields that are set.
func Own(n int, group string, automatic bool, fields object) object {
	r := object{
		"uuid": fmt.Sprintf("%032x", n), "enabled": "1", "legacy": true, "prio": strings.TrimLeft(group, "0"), "is_automatic": automatic, "sort_order": fmt.Sprintf("%s.1%06d", group, n), "ref": "", "action": "pass", "%action": "Pass",
		"direction": "in", "%direction": "In", "ipprotocol": "IPv4", "%ipprotocol": "IPv4", "protocol": "", "%protocol": "", "source_net": "any", "source_port": "", "destination_net": "any", "destination_port": "",
		"replyto": "", "description": "", "category_colors": list{},
	}
	if group >= "200000" && group < "500000" { // somebody made it
		r["source_not"], r["destination_not"] = "0", "0"
	}
	for k, v := range fields {
		r[k] = v
	}
	return r
}

// rules are those of the firewall, in no order: OPNsense sorts them by sort_order.
func rules(more int) list {
	all := list{
		Own(1, "000001", true, object{"action": "block", "quick": false, "log": true, "source_net": "", "destination_net": "", "ipprotocol": "", "description": "Default deny / state violation rule", "packets": 12, "bytes": 800}),
		Own(2, "000005", true, object{"interface": "LAN", "quick": true, "destination_net": "(self)", "protocol": "tcp", "destination_port": "443", "description": "anti-lockout rule"}),
		Rule(10, "200000", object{"interface": "", "%interface": "", "protocol": "ICMP", "%protocol": "ICMP", "icmptype": "echoreq", "description": "Ping from everywhere", "ipprotocol": "inet46", "%ipprotocol": "any"}),
		Rule(11, "200000", object{"interface": "wan,opt1", "%interface": "WAN, DMZ", "interfacenot": "1", "action": "block", "quick": "0", "destination_net": "Bad_hosts", "description": "No way to bad hosts"}),
		Rule(20, "300010", object{"interface": "Inside", "%interface": "Inside", "protocol": "TCP/UDP", "destination_net": "lanip", "destination_port": "53", "description": "Names"}),
		Rule(30, "400000", object{"source_net": "lan", "description": "Default allow LAN to any", "log": "1"}),
		Rule(31, "400000", object{"interface": "wan", "%interface": "WAN", "protocol": "TCP", "destination_net": "Web_servers", "destination_port": "Web_ports", "description": "Shop", "sched": "Office_hours", "gateway": "WAN_GW", "packets": 0, "bytes": 0}),
		Rule(32, "400000", object{"enabled": "0", "protocol": "TCP", "destination_port": "3389", "source_net": "192.0.2.10,192.0.2.11", "source_not": "1", "description": "Old remote access", "tagged": "helpdesk", "max-src-conn": "5"}),
		Own(41, "200000", false, object{"interface": "LAN,DMZ", "floating": "yes", "updated": object{"time": 1766500000}, "description": "Floating in the old form"}),
		Own(40, "400000", false, object{"interface": "LAN", "protocol": "tcp", "destination_net": "198.51.100.7", "destination_not": true, "destination_port": "25", "updated": object{"time": 1766500000}, "description": "Mail in the old form", "packets": 7, "bytes": 900}),
		Own(42, "400000", true, object{"interface": "LAN", "protocol": "tcp", "destination_port": "443", "description": "Old, and never changed since"}),
		Own(43, "500000", true, object{"interface": "LAN", "action": "", "%action": "", "protocol": "tcp", "destination_net": "192.0.2.80", "destination_port": "80", "description": "For a port forward"}),
		Rule(50, "600000", object{"interface": "opt9", "%interface": "opt9", "description": "Guest net that is gone"}),
	}
	for i := range more {
		all = append(all, Rule(1000+i, "400000", object{"description": fmt.Sprintf("More %d", i)}))
	}
	return all
}

// Forward is a port forward with the values that OPNsense gives a new one. fields replace them.
func Forward(n int, fields object) object {
	r := object{
		"uuid": fmt.Sprintf("00000000-0000-4000-8000-%012d", n), "sequence": fmt.Sprint(n), "sort_order": fmt.Sprintf("400000.0%06d", n), "prio_group": "400000", "disabled": "0", "nordr": "0", "interface": "wan", "%interface": "WAN",
		"ipprotocol": "inet", "%ipprotocol": "IPv4", "protocol": "tcp", "%protocol": "TCP", "source.network": "any", "source.address": "any", "source.port": "", "source.not": "0",
		"destination.network": "wanip", "%destination.network": "WAN address", "destination.address": "wanip", "destination.port": "", "destination.not": "0", "target": "", "local-port": "", "poolopts": "", "%poolopts": "Default",
		"log": "0", "category": "", "categories": "", "descr": "", "tag": "", "tagged": "", "nosync": "0", "natreflection": "", "%natreflection": "Use system default", "pass": "", "%pass": "Manual", "category_colors": list{},
	}
	for k, v := range fields {
		r[k] = v
	}
	return r
}

// forwards are the port forwards of the firewall. Its own one comes first and lacks some fields.
func forwards() list {
	return list{
		object{
			"uuid": "automatic_pf_1", "ipprotocol": "", "%ipprotocol": "*", "protocol": "tcp", "%protocol": "TCP", "disabled": "0", "nordr": "1", "interface": "lan", "%interface": "LAN", "source.network": "", "source.port": "", "source.not": "0",
			"destination.network": "lanip", "destination.port": "443", "destination.not": "0", "target": "", "local-port": "", "natreflection": "", "descr": "Anti lockout", "is_automatic": true, "ref": "", "sort_order": "100000.0000001", "prio_group": "100000", "category_colors": list{},
		},
		Forward(61, object{"destination.port": "443", "target": "192.0.2.80", "local-port": "8443", "pass": "pass", "%pass": "Pass", "descr": "Shop without a rule"}),
		Forward(62, object{"destination.port": "80", "target": "192.0.2.80", "local-port": "80", "pass": "rule", "%pass": "Register rule", "descr": "For a port forward"}),
		Forward(63, object{"source.network": "Helpdesk", "protocol": "tcp/udp", "destination.port": "3389-3391", "target": "Terminals", "local-port": "3389", "descr": "Remote help", "tagged": "helpdesk", "interface": "wan,opt1", "%interface": "WAN, DMZ"}),
		Forward(64, object{"disabled": "1", "protocol": "", "ipprotocol": "", "%ipprotocol": "any", "target": "192.0.2.99", "local-port": "22", "pass": "pass", "%pass": "Pass", "descr": "Everything to one computer"}),
	}
}

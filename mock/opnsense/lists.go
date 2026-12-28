// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense

import "fmt"

// lists are the answers about aliases and VPN connections.
func lists() map[string]any {
	n := 0
	alias := func(name, kind, content string, fields object) object {
		n++
		a := object{"uuid": fmt.Sprintf("00000000-0000-4000-9000-%012d", n), "enabled": "1", "name": name, "type": kind, "%type": kind, "path_expression": "", "proto": "", "interface": "", "counters": "0", "updatefreq": "", "content": content,
			"password": "", "username": "", "authtype": "", "expire": "", "categories": "", "current_items": "1", "last_updated": "", "description": "", "categories_uuid": list{}}
		for k, v := range fields {
			a[k] = v
		}
		return a
	}
	return map[string]any{
		"firewall/alias/search_item": list{
			alias("Web_ports", "port", "80\n443", object{"description": "for the shop"}),
			alias("Web_servers", "host", "198.51.100.10\n198.51.100.11", object{"current_items": "2", "last_updated": "2026-12-24T09:00:00"}),
			alias("Bad_hosts", "urltable", "https://list:not-asked-for-2@lists.example.com/bad.txt?key=not-asked-for-3", object{"username": "not-asked-for-4", "password": "not-asked-for-5", "current_items": "5120"}),
			alias("Off", "network", "", object{"enabled": "0", "current_items": ""}),
		},
		"ipsec/sessions/search_phase1": list{
			object{"name": "11111111-1111-4111-8111-111111111111", "phase1desc": "Branch", "connected": true, "remote-addrs": "203.0.113.50", "local-addrs": "203.0.113.2", "version": "IKEv2", "local-id": "203.0.113.2", "remote-id": "203.0.113.50", "local-class": "pre-shared key", "remote-class": "pre-shared key", "install-time": "3100", "bytes-in": 5000, "bytes-out": 7000, "packets-in": 10, "packets-out": 11, "routed": true},
			object{"name": "22222222-2222-4222-8222-222222222222", "phase1desc": "Nobody there", "connected": true, "remote-addrs": "203.0.113.51", "local-addrs": "203.0.113.2", "version": "IKEv2", "local-id": "203.0.113.2", "remote-id": "203.0.113.51", "local-class": "pre-shared key", "remote-class": "pre-shared key", "install-time": nil, "bytes-in": 0, "bytes-out": 0, "packets-in": 0, "packets-out": 0, "routed": true},
			object{"name": "from-a-file", "phase1desc": nil, "connected": false, "remote-addrs": "203.0.113.53", "local-addrs": "%any", "version": "IKEv1/2", "local-id": "203.0.113.2", "remote-id": "203.0.113.53", "local-class": "pre-shared key", "remote-class": "pre-shared key", "install-time": "3100", "bytes-in": 5000, "bytes-out": 0, "routed": true},
			object{"name": "con3", "phase1desc": nil, "connected": false, "remote-addrs": "203.0.113.52", "local-addrs": "203.0.113.2", "version": "IKEv1", "local-id": "203.0.113.2", "remote-id": "203.0.113.52", "local-class": "pre-shared key", "remote-class": "pre-shared key", "install-time": nil, "bytes-in": 0, "bytes-out": 0, "routed": true},
		},
		"openvpn/service/search_sessions": list{
			object{"id": "1_198.51.100.77:1194", "type": "server", "description": "Home office", "status": "ok", "is_client": true, "common_name": "pat", "virtual_address": "10.8.0.6", "virtual_ipv6_address": "", "real_address": "198.51.100.77:1194", "connected_since": "2026-12-24 08:00:00", "bytes_received": "1200", "bytes_sent": "3400"},
			object{"id": "1_192.0.2.200:40000", "type": "server", "description": "Home office", "status": "ok", "is_client": true, "common_name": "UNDEF", "virtual_address": "", "virtual_ipv6_address": "", "real_address": "192.0.2.200:40000", "connected_since": "2026-12-24 09:00:00", "bytes_received": "120", "bytes_sent": "340"},
			object{"id": "2", "type": "server", "description": "Suppliers", "status": "ok", "is_client": nil, "common_name": nil, "real_address": nil, "connected_since": nil, "bytes_received": nil, "bytes_sent": nil},
			object{"id": "3", "type": "client", "description": "To the hoster", "status": "connected", "real_address": "203.0.113.80", "bytes_received": "10", "bytes_sent": "20"},
			object{"id": "4", "type": "client", "description": "Old line", "status": nil},
			object{"id": "5", "type": "client", "description": "Tries", "status": "reconnecting"},
		},
		"wireguard/service/show": list{
			object{"if": "wg0", "type": "interface", "public-key": "not-asked-for-6", "listen-port": "51820", "endpoint": "51820", "status": "up", "name": "Phones", "ifname": "Phones", "peer-status": "offline"},
			object{"if": "wg0", "type": "peer", "public-key": "not-asked-for-7", "endpoint": "198.51.100.90:50000", "transfer-rx": 100, "transfer-tx": 200, "name": "alex", "ifname": "Phones", "latest-handshake-epoch": "2026-12-24 08:00:00", "peer-status": "online"},
			object{"if": "wg0", "type": "peer", "endpoint": "(none)", "transfer-rx": 0, "transfer-tx": 0, "name": "kim", "ifname": "Phones", "latest-handshake-epoch": nil, "peer-status": "offline"},
			object{"if": "wg0", "type": "peer", "endpoint": "198.51.100.91:50000", "transfer-rx": 5, "transfer-tx": 6, "name": "sam", "ifname": "Phones", "latest-handshake-epoch": "2026-12-23 08:00:00", "peer-status": "stale"},
		},
	}
}

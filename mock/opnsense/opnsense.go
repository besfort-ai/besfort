// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package opnsense is a small simulation of the OPNsense API for tests. It follows the public source
// of 26.7.11; all data is made up. A request that would change something is only counted.
package opnsense

import (
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"strings"
	"sync/atomic"
)

// Key is the first part of the API key the server knows.
const Key = "made-up-key-of-the-relay"

type (
	object = map[string]any
	list   = []any
)

// Server answers like one OPNsense firewall.
type Server struct {
	secret  string
	Answers map[string]any // by address below /api/. A test may change them.
	Refused map[string]int // status instead of an answer, as when a right is missing
	// SourceRules are the Source NAT rules that somebody made, and SourceMode is how the firewall makes such rules. It lists the ones
	// that somebody made only when the mode is hybrid or advanced. Without a mode it is automatic, as on a new firewall.
	SourceRules []map[string]any
	SourceMode  string
	Exact       bool         // send the answers as they are, also when a field is missing that every OPNsense sends
	Changes     atomic.Int64 // requests that would have changed something
}

// New makes a firewall with this many rules more than the usual ones.
func New(secret string, more int) *Server {
	all := answers()
	all["firewall/filter/search_rule"] = rules(more)
	all["firewall/d_nat/search_rule"] = forwards()
	maps.Copy(all, lists())
	return &Server{secret: secret, Answers: all, Refused: map[string]int{}}
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=UTF-8")
	say := func(status int, message string) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(object{"status": status, "message": message})
	}
	if key, secret, ok := r.BasicAuth(); !ok || key != Key || secret != s.secret {
		say(http.StatusUnauthorized, "Authentication Failed")
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/api/")
	if r.Method != http.MethodGet {
		s.Changes.Add(1)
		if strings.HasSuffix(path, "/apply") { // it loads the rules again, whoever asks
			_ = json.NewEncoder(w).Encode(object{"status": "OK\n\n"})
			return
		}
		say(http.StatusInternalServerError, "User relay denied for write access (user-config-readonly set)")
		return
	}
	answer, found := s.Answers[path]
	if path == sourceAt && !found {
		answer, found = s.sourceRules(), true
	}
	switch {
	case s.Refused[path] != 0:
		say(s.Refused[path], "Forbidden")
	case path == exportAt:
		w.Header().Set("Content-Type", "text/csv; charset=UTF-8")
		if text, ok := answer.(string); ok {
			_, _ = io.WriteString(w, text)
			return
		}
		s.export(w)
	case !found:
		say(http.StatusNotFound, "Endpoint not found")
	default:
		if rows, ok := answer.(list); ok {
			if !s.Exact {
				rows = whole(path, rows)
			}
			answer = cut(rows)
			if path == "firewall/filter/search_rule" && r.URL.Query().Get("show_all") == "" {
				answer = cut(withoutCounters(rows))
			}
		}
		_ = json.NewEncoder(w).Encode(answer)
	}
}

// always are the fields that every entry of a list has, with the value of one that has nothing to say.
var always = map[string]object{
	"interfaces/overview/interfaces_info": {"identifier": "", "description": "Unassigned Interface", "status": "down"},
	"ipsec/sessions/search_phase1":        {"name": "", "phase1desc": nil, "connected": false, "install-time": nil, "remote-addrs": "", "bytes-in": 0, "bytes-out": 0},
	"wireguard/service/show":              {"name": "", "ifname": "", "status": "up", "peer-status": "offline", "latest-handshake-epoch": nil, "endpoint": "(none)", "transfer-rx": 0, "transfer-tx": 0},
}

// assigned are those that an interface with a name in OPNsense has as well.
var assigned = object{"enabled": true, "addr4": "", "addr6": "", "link_type": "none", "link_typev6": "none"}

// whole adds what a test left out and OPNsense always sends.
func whole(path string, rows list) list {
	out, routes, quick, first := list{}, false, false, object(nil)
	for _, r := range rows {
		row, ok := r.(object)
		if !ok {
			return rows
		}
		one := maps.Clone(always[path])
		if path == "firewall/filter/search_rule" {
			if one = Rule(0, "400000", nil); row["legacy"] == true {
				one = Own(0, "400000", false, nil)
			}
			if row["legacy"] == true {
				quick = quick || row["quick"] != nil
			}
			for _, k := range []string{"uuid", "enabled", "action", "quick", "direction", "sort_order", "source_net", "destination_net", "is_automatic"} {
				delete(one, k) // what a rule does is for the test to say
			}
		}
		if one == nil {
			return rows
		}
		routes = routes || row["routes"] != nil
		if id := row["identifier"]; id != nil && id != "" {
			maps.Copy(one, assigned)
		}
		maps.Copy(one, row)
		if order, _ := one["sort_order"].(string); first == nil && one["legacy"] == true && order < "200000" {
			first = one
		}
		out = append(out, one)
	}
	if first != nil && !quick {
		first["quick"] = true // one of its own rules always says it, and these mean yes without the word
	}
	if path == "interfaces/overview/interfaces_info" && !routes && len(out) > 0 {
		out[0].(object)["routes"] = list{"127.0.0.1"} // a real one has lo0 in the list
	}
	return out
}

// cut is a list the way OPNsense sends one: at most 9,999 entries, and the number of all.
func cut(rows list) object {
	shown := rows[:min(len(rows), 9999)]
	return object{"total": len(rows), "rowCount": len(shown), "current": 1, "rows": shown}
}

func withoutCounters(rows list) list {
	out := list{}
	for _, r := range rows {
		one := object{}
		for k, v := range r.(object) {
			if k != "packets" && k != "bytes" && k != "evaluations" && k != "states" && k != "pf_rules" {
				one[k] = v
			}
		}
		out = append(out, one)
	}
	return out
}

func answers() map[string]any {
	network := func(id, name, device, addr string, fields object) object {
		n := object{"flags": list{"up", "running"}, "device": device, "status": "up", "identifier": id, "description": name, "enabled": true, "link_type": "static", "link_typev6": "none", "addr4": addr, "addr6": "", "vlan_tag": nil,
			"gateways": list{}, "routes": list{}, "macaddr": "00:53:00:00:00:01", "config": object{"if": device, "descr": name, "password": "not-asked-for-1"}}
		for k, v := range fields {
			n[k] = v
		}
		return n
	}
	return map[string]any{
		"diagnostics/system/system_information": object{"name": "fw.example.lan", "versions": list{"OPNsense 26.7.11p3-amd64", "FreeBSD 15.1-RELEASE-p8", "OpenSSL 3.5.4"}, "updates": "Click to check for updates."},
		"routes/gateway/status": object{"status": "ok", "items": list{
			object{"name": "WAN_GW", "address": "203.0.113.1", "status": "none", "loss": "0.0 %", "delay": "8.1 ms", "stddev": "0.4 ms", "monitor": "203.0.113.1", "status_translated": "Online"},
			object{"name": "LAN_GW", "address": "192.0.2.254", "status": "none", "loss": "~", "delay": "~", "stddev": "~", "monitor": "~", "status_translated": "Online"},
			object{"name": "LTE_GW", "address": "~", "status": "down", "loss": "100.0 %", "delay": "~", "stddev": "~", "monitor": "~", "status_translated": "Offline"},
		}},
		"interfaces/overview/interfaces_info": list{
			network("wan", "WAN", "vtnet0", "203.0.113.2/24", object{"gateways": list{"203.0.113.1"}, "routes": list{"default", "203.0.113.0/24"}}),
			network("lan", "LAN", "vtnet1", "192.0.2.1/24", object{"gateways": list{"192.0.2.254"}, "routes": list{"192.0.2.0/24"},
				"ipv4": list{object{"ipaddr": "192.0.2.1/24"}, object{"ipaddr": "192.0.2.3/24", "vhid": "1", "status": "MASTER"}}, "ipv6": list{object{"ipaddr": "fe80::1/64"}}}),
			network("opt1", "DMZ", "vlan01", "198.51.100.1/24", object{"vlan_tag": "20", "status": "no carrier", "addr6": "2001:db8:20::1/64", "ipv6": list{object{"ipaddr": "2001:db8:20::1/64"}}}),
			object{"flags": list{}, "device": "vtnet3", "status": "down", "identifier": "", "description": "Unassigned Interface", "ipv4": list{object{"ipaddr": "10.9.0.1", "subnetbits": 24, "tunnel": false}}},
		},
	}
}

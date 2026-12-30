// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortios

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
)

// defaults are the fields a FortiGate 7.4.14 sends with every entry, set or not, as far as the
// relay reads them. The values are FortiOS's own defaults.
var defaults = map[string]string{
	"/api/v2/cmdb/firewall/policy": `{"name":"","status":"enable","action":"deny","srcintf":[],"dstintf":[],"srcaddr":[],"dstaddr":[],"srcaddr6":[],"dstaddr6":[],
		"internet-service":"disable","internet-service-src":"disable","internet-service6":"disable","internet-service6-src":"disable","service":[],"users":[],"groups":[],"fsso-groups":[],
		"schedule":"","nat":"disable","logtraffic":"utm","utm-status":"disable","profile-type":"single","profile-group":"","av-profile":"","webfilter-profile":"","ips-sensor":"",
		"application-list":"","ssl-ssh-profile":"no-inspection","inspection-mode":"flow","srcaddr-negate":"disable","dstaddr-negate":"disable","service-negate":"disable",
		"match-vip":"enable","match-vip-only":"disable","policy-expiry":"disable","sgt-check":"disable","tos-mask":"0x00","reputation-minimum":0,"vlan-filter":"",
		"nat46":"disable","nat64":"disable","reputation-minimum6":0,"src-vendor-mac":[],"srcaddr6-negate":"disable","dstaddr6-negate":"disable",
		"internet-service-negate":"disable","internet-service-src-negate":"disable","internet-service6-negate":"disable","internet-service6-src-negate":"disable",
		"ztna-status":"disable","ztna-ems-tag":[],"ztna-ems-tag-secondary":[],"ztna-geo-tag":[],"ztna-device-ownership":"disable","comments":""}`,
	"/api/v2/cmdb/firewall/addrgrp":        `{"exclude":"disable","exclude-member":[]}`,
	"/api/v2/cmdb/firewall/addrgrp6":       `{"exclude":"disable","exclude-member":[]}`,
	"/api/v2/cmdb/firewall.service/custom": `{"tcp-portrange":"","udp-portrange":"","sctp-portrange":"","iprange":"0.0.0.0","fqdn":"","app-service-type":"disable"}`,
	"/api/v2/cmdb/system/interface":        `{"vdom":"root","alias":"","type":"vlan","role":"undefined","status":"up","mode":"static","ip":"0.0.0.0 0.0.0.0","allowaccess":"","description":"","secondary-IP":"disable","secondaryip":[],"ipv6":{"ip6-allowaccess":""}}`,
}

// newer are the fields that newer versions add to every entry, from the tables and change histories
// of Fortinet's command reference for 7.6.8 and 8.0.0. until is the first version without them again.
// Only what the relay's answers can depend on is here, and nothing that only some models have, such
// as policy-offload in 7.6.4.
var newer = []struct{ since, until, path, fields string }{
	{"v7.6.1", "", "/api/v2/cmdb/firewall/policy", `{"ztna-ems-tag-negate":"disable"}`},
	{"v7.6.4", "", "/api/v2/cmdb/firewall/policy", `{"internet-service-fortiguard":[],"internet-service-src-fortiguard":[],"internet-service6-fortiguard":[],"internet-service6-src-fortiguard":[]}`},
	{"v8.0.0", "", "/api/v2/cmdb/firewall/policy", `{"ztna-ems-tag6":[],"ztna-destination":[],"custom-tags":[],"fabric-policy":{"from":"","to":""},"fabric-object":"disable"}`},
	{"v8.0.0", "", "/api/v2/cmdb/system/zone", `{"fabric-object":"disable"}`},
	{"v8.0.0", "v8.0.1", "/api/v2/cmdb/firewall/policy", `{"fabric-object-source":"root","llm-profile":""}`},
	{"v8.0.1", "", "/api/v2/cmdb/firewall/policy", `{"ztna-ems-tag6-negate":"disable"}`},
}

// CheckVersion returns an error for anything but three numbers, such as v7.6.8. Only then is it
// clear which fields the version has.
func CheckVersion(v string) error {
	if _, ok := numbers(v); !ok {
		return fmt.Errorf("the version %q is not one such as 7.6.8", v)
	}
	return nil
}

func numbers(v string) (n [3]int, ok bool) {
	parts := strings.Split(strings.TrimPrefix(v, "v"), ".")
	for i, p := range parts {
		x, err := strconv.ParseUint(p, 10, 8)
		if len(parts) != len(n) || err != nil {
			return n, false
		}
		n[i] = int(x)
	}
	return n, true
}

// reaches reports whether v is the version first or a newer one.
func reaches(v, first string) bool {
	is, ok := numbers(v)
	want, _ := numbers(first)
	return ok && slices.Compare(is[:], want[:]) >= 0
}

// whole is what complete made of an answer.
type whole struct {
	version  string
	raw      json.RawMessage
	leaveOut []string
	answer   json.RawMessage
}

// whole is complete, but it keeps the last answer of each path, because most requests ask for the same thing again.
// The caller holds mu.
func (s *Server) whole(path string, raw json.RawMessage) json.RawMessage {
	last, ok := s.last[path]
	if !ok || last.version != s.Version || !bytes.Equal(last.raw, raw) || !slices.Equal(last.leaveOut, s.LeaveOut[path]) {
		last = whole{s.Version, bytes.Clone(raw), slices.Clone(s.LeaveOut[path]), complete(path, s.Version, raw, s.LeaveOut[path])}
		if s.last == nil {
			s.last = map[string]whole{}
		}
		s.last[path] = last
	}
	return last.answer
}

// complete adds what is missing in the entries, and then leaves out the fields of leaveOut.
// Anything that is no list of objects stays as it is.
func complete(path string, version string, raw json.RawMessage, leaveOut []string) json.RawMessage {
	base := map[string]any{}
	if d := defaults[path]; d != "" {
		_ = json.Unmarshal([]byte(d), &base)
	}
	for _, s := range newer {
		if s.path == path && reaches(version, s.since) && (s.until == "" || !reaches(version, s.until)) {
			_ = json.Unmarshal([]byte(s.fields), &base)
		}
	}
	lite := path == "/api/v2/cmdb/firewall.service/custom" && reaches(version, "v7.6.0")
	var entries []map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if len(base)+len(leaveOut) == 0 && !lite || dec.Decode(&entries) != nil || entries == nil {
		return raw
	}
	for i, e := range entries {
		if e == nil {
			return raw
		}
		entries[i] = maps.Clone(base)
		maps.Copy(entries[i], e)
		if lite && entries[i]["protocol"] == "TCP/UDP/SCTP" { // UDP-Lite has ports of its own since 7.6
			entries[i]["protocol"] = "TCP/UDP/UDP-Lite/SCTP"
			if entries[i]["udplite-portrange"] == nil {
				entries[i]["udplite-portrange"] = ""
			}
		}
		for _, f := range leaveOut {
			delete(entries[i], f)
		}
	}
	b, err := json.Marshal(entries)
	if err != nil {
		return raw
	}
	return b
}

// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/besfort-ai/besfort/connectors/fortigate"
	"github.com/besfort-ai/besfort/internal/config"
	"github.com/besfort-ai/besfort/internal/guard"
)

const listDevices, review = "list_devices", "review_firewall"

// object is an entry of the relay's answer.
type object = map[string]any

// entry is one entry of the FortiGate. It notes which of its fields the answer is about.
type entry struct {
	raw     object
	used    map[string]bool
	version string // of the FortiGate
}

func (e entry) get(name string) any { e.used[name] = true; return e.raw[name] }

func (e entry) text(name string) string {
	switch x := e.get(name).(type) {
	case string:
		return x
	case json.Number:
		return x.String()
	}
	return ""
}

// or is the text of a field, or what FortiOS means when it is empty. A field that is missing means nothing.
func (e entry) or(name, empty string) string {
	if e.raw[name] == nil {
		return ""
	}
	return cmp.Or(e.text(name), empty)
}

// missing are the fields that the FortiGate left out.
func (e entry) missing(names ...string) (out []any) {
	for _, n := range names {
		if e.raw[n] == nil {
			out = append(out, n)
		}
	}
	return out
}

// nameless is missing for lists of names: an entry without its name counts too.
func (e entry) nameless(names ...string) []any { return e.empty("name", names...) }

// empty is nameless for lists whose entries have their value in another field.
func (e entry) empty(key string, names ...string) (out []any) {
	for _, n := range names {
		list, _ := e.raw[n].([]any)
		if e.raw[n] == nil || slices.ContainsFunc(list, func(x any) bool { o, ok := x.(object); return ok && (o[key] == nil || o[key] == "") }) {
			out = append(out, n)
		}
	}
	return out
}

func (e entry) on(name string) bool { return e.text(name) == "enable" }

// names are the names of the objects in a list.
func (e entry) names(field string) []any { return e.each(field, "name") }

// number is nil when the FortiGate sent none.
func (e entry) number(name string) any {
	if n, err := strconv.ParseInt(e.text(name), 10, 64); err == nil {
		return n
	}
	return nil
}

// known is nil when the FortiGate didn't send the field that the value comes from.
func (e entry) known(field string, value any) any {
	if e.raw[field] == nil {
		return nil
	}
	return value
}

func (e entry) count(name string) int64 { n, _ := e.number(name).(int64); return n }

func (e entry) prefix(name string) string {
	ip, mask, ok := strings.Cut(e.text(name), " ")
	m := net.ParseIP(mask).To4()
	if !ok || m == nil {
		return e.text(name)
	}
	ones, bits := net.IPMask(m).Size()
	if bits == 0 { // no usual mask
		return e.text(name)
	}
	return ip + "/" + strconv.Itoa(ones)
}

func (e entry) time(name string) any {
	if n := e.count(name); n > 0 {
		return time.Unix(n, 0).UTC().Format(time.RFC3339)
	}
	return nil
}

// source says what a tool has to answer for each entry at one address of the FortiGate.
type source struct {
	path string
	want func(entry) object
}

// lists are the tools that answer with a list. They are written from what docs/tools.md
// promises and what FortiOS sends, without the code of the connector. Only the
// note about the version and the names of the known fields come from there.
var lists = []struct {
	tool    string
	sources []source
	key     string // the entries are sorted by it, or in the order of the FortiGate
}{
	{"list_interfaces", []source{{"cmdb/system/interface", func(e entry) object {
		var access []any
		for _, a := range strings.Fields(e.text("allowaccess")) {
			access = append(access, a)
		}
		ip := e.prefix("ip")
		if ip == "0.0.0.0/0" { // it has none
			ip = ""
		}
		left := e.missing("name", "type", "role", "status", "mode", "ip", "allowaccess", "vdom")
		words := func(part any, field string) (list []any, sent bool) {
			o, _ := part.(object)
			text, sent := o[field].(string)
			for _, w := range strings.Fields(text) {
				list = append(list, w)
			}
			return list, sent
		}
		access6, sent := words(e.get("ipv6"), "ip6-allowaccess")
		if !sent {
			left = append(left, "ip6-allowaccess")
		}
		var second []any
		if list, sent := e.get("secondaryip").([]any); e.text("secondary-IP") != "disable" {
			for _, x := range list {
				o, _ := x.(object)
				a := object{}
				names, there := words(x, "allowaccess")
				if sent = sent && there; names != nil { // the relay leaves out what is empty
					a["admin_access"] = names
				}
				if ip := (entry{raw: o, used: map[string]bool{}}).prefix("ip"); ip != "" && ip != "0.0.0.0/0" {
					a["address"] = ip
				}
				second = append(second, a)
			}
			if !sent {
				left = append(left, "secondaryip")
			}
		}
		return object{"not_sent": left, "admin_access_ipv6": access6, "second_addresses": second,
			"name": e.text("name"), "alias": e.text("alias"), "type": e.text("type"), "role": e.text("role"), "status": e.text("status"), "mode": e.text("mode"),
			"address": ip, "admin_access": access, "vdom": e.text("vdom"), "description": e.text("description")}
	}}}, ""},
	{"list_firewall_rules", []source{{"cmdb/firewall/policy", policy}}, ""},
	{"get_firewall_rule_hits", []source{{"monitor/firewall/policy", func(e entry) object {
		needed := []string{"policyid", "hit_count", "bytes", "active_sessions"}
		if e.count("hit_count") > 0 {
			needed = append(needed, "first_used", "last_used")
		}
		return object{"not_sent": e.missing(needed...), "id": e.number("policyid"), "hit_count": e.number("hit_count"), "bytes": e.number("bytes"), "active_sessions": e.number("active_sessions"),
			"first_used": e.time("first_used"), "last_used": e.time("last_used")}
	}}}, "id"},
	{"list_address_objects", []source{{"cmdb/firewall/address", address}, {"cmdb/firewall/addrgrp", addressGroup}}, ""},
	{"list_service_objects", []source{{"cmdb/firewall.service/custom", service}, {"cmdb/firewall.service/group", group}}, ""},
	{"list_nat_rules", []source{{"cmdb/firewall/vip", forward(false)}, {"cmdb/firewall/vipgrp", natGroup(false)}, {"cmdb/firewall/ippool", pool(false)},
		{"cmdb/firewall/vip6", forward(true)}, {"cmdb/firewall/vipgrp6", natGroup(true)}, {"cmdb/firewall/ippool6", pool(true)}}, ""},
	{"list_vpn_tunnels", []source{{"monitor/vpn/ipsec", tunnel}}, ""},
}

func policy(e entry) object {
	left := slices.Concat(e.nameless("srcintf", "dstintf", "srcaddr", "dstaddr", "srcaddr6", "dstaddr6", "service", "users", "groups", "fsso-groups"),
		e.missing("policyid", "status", "action", "srcaddr-negate", "dstaddr-negate", "service-negate", "internet-service", "internet-service-src",
			"schedule", "nat", "logtraffic", "utm-status", "ssl-ssh-profile", "inspection-mode",
			"av-profile", "webfilter-profile", "ips-sensor", "application-list", "profile-type", "profile-group"),
		e.missing(fortigate.LimitFields(e.version)...))
	if e.text("action") == "accept" { // it means something only in a policy that blocks
		left = slices.DeleteFunc(left, func(f any) bool { return f == "match-vip" })
	}
	p := object{"not_sent": left,
		"id": e.number("policyid"), "name": e.text("name"), "enabled": e.known("status", e.text("status") != "disable"), "action": e.or("action", "deny"),
		"from": e.names("srcintf"), "to": e.names("dstintf"), "sources": e.names("srcaddr"), "destinations": e.names("dstaddr"),
		"sources6": e.names("srcaddr6"), "destinations6": e.names("dstaddr6"), "services": e.names("service"), "users": slices.Concat(e.names("users"), e.names("groups"), e.names("fsso-groups")),
		"ssl_inspection": e.text("ssl-ssh-profile"), "inspection_mode": e.text("inspection-mode"), "schedule": e.text("schedule"), "nat": e.known("nat", e.on("nat")), "logging": e.or("logtraffic", "utm"), "comment": e.text("comments")}
	group := e.text("profile-type") == "group"
	if group { // the group's profiles count, not the policy's own
		p["ssl_inspection"] = nil
	}
	for _, f := range []string{"srcaddr", "dstaddr", "service", "srcaddr6", "dstaddr6", "internet-service", "internet-service-src", "internet-service6", "internet-service6-src"} {
		if e.on(f + "-negate") {
			p["negated"] = true
		}
	}
	services := func(f string) (all []any) {
		for _, x := range []string{f + "-name", f + "-custom", f + "-group", f + "-custom-group", f + "-fortiguard", strings.Replace(f, "internet", "network", 1) + "-dynamic"} {
			all = append(all, e.names(x)...)
		}
		return all
	}
	if e.on("internet-service") {
		p["internet_services"] = orElse(services("internet-service"), "(internet service)")
	}
	if e.on("internet-service-src") {
		p["source_internet_services"] = orElse(services("internet-service-src"), "(internet service)")
	}
	var limits []any // by name
	limit := func(f string, set bool, values ...any) {
		text := f
		for i, v := range values {
			text += []string{": ", ", "}[min(i, 1)] + fmt.Sprint(v)
		}
		if set || len(values) > 0 {
			limits = append(limits, text)
		}
	}
	fabric, _ := e.get("fabric-policy").(object)
	var ends []any
	for _, f := range slices.Sorted(maps.Keys(fabric)) {
		if v, _ := fabric[f].(string); v != "" && (f == "from" || f == "to") {
			ends = append(ends, f+" "+v)
		} else if !nothing(fabric[f]) {
			ends = append(ends, f)
		}
	}
	limit("fabric-policy", false, ends...)
	limit("internet-service6", e.on("internet-service6"), services("internet-service6")...)
	limit("internet-service6-src", e.on("internet-service6-src"), services("internet-service6-src")...)
	if e.text("match-vip") == "disable" && p["action"] == "deny" {
		limit("match-vip", true, "disable")
	}
	limit("match-vip-only", e.on("match-vip-only"))
	limit("nat46", e.on("nat46"))
	limit("nat64", e.on("nat64"))
	for _, f := range []string{"reputation-minimum", "reputation-minimum6"} {
		if n := e.count(f); n > 0 {
			limit(f, true, append([]any{n}, some(e.text(strings.Replace(f, "minimum", "direction", 1)))...)...)
		}
	}
	ids := func(f string) (all []any) {
		list, _ := e.get(f).([]any)
		for _, x := range list {
			all = append(all, x.(object)["id"])
		}
		return all
	}
	// not marks the first value when the policy is for everything else.
	not := func(on bool, values []any) []any {
		if on && len(values) > 0 {
			values[0] = fmt.Sprint("not ", values[0])
		}
		return values
	}
	if tags := ids("sgt"); e.on("sgt-check") {
		limit("sgt-check", true, tags...)
	}
	limit("src-vendor-mac", false, ids("src-vendor-mac")...)
	if m, tos := e.text("tos-mask"), e.text("tos"); m != "" && m != "0x00" {
		limit("tos-mask", true, not(e.on("tos-negate"), []any{tos, "mask " + m})...)
	}
	if v := e.text("vlan-filter"); v != "" {
		limit("vlan-filter", true, v)
	}
	limit("ztna-destination", false, e.names("ztna-destination")...)
	limit("ztna-device-ownership", e.on("ztna-device-ownership"))
	tags := 0
	for _, f := range []string{"ztna-ems-tag", "ztna-ems-tag-secondary", "ztna-ems-tag6", "ztna-geo-tag"} {
		names := e.names(f)
		if f != "ztna-geo-tag" {
			tags += len(names)
		}
		limit(f, false, not(e.on(f+"-negate"), names)...)
	}
	if logic := some(e.text("ztna-tags-match-logic")); tags > 1 {
		limit("ztna-tags-match-logic", false, logic...)
	}
	for _, f := range slices.Sorted(maps.Keys(e.raw)) { // nobody knows what these do, so they count as limits
		if v := e.raw[f]; !fortigate.KnownPolicyField(f) && !nothing(v) {
			e.used[f] = true
			limit(f, true)
		}
	}
	p["other_limits"] = limits
	if e.on("policy-expiry") {
		p["expires"] = cmp.Or(e.text("policy-expiry-date"), "(date unknown)")
		if n, err := strconv.ParseInt(e.text("policy-expiry-date-utc"), 10, 64); err == nil && n > 0 && e.text("policy-expiry-date") == "" {
			p["expires"] = time.Unix(n, 0).UTC().Format("2006-01-02 15:04:05 UTC")
		}
	}
	if e.on("utm-status") {
		if group {
			p["profile_group"] = e.text("profile-group")
		}
		var profiles []any
		for _, f := range []string{"av-profile", "webfilter-profile", "ips-sensor", "application-list", "dnsfilter-profile", "emailfilter-profile", "file-filter-profile", "dlp-profile", "videofilter-profile",
			"waf-profile", "icap-profile", "voip-profile", "ips-voip-filter", "ssh-filter-profile", "cifs-profile", "casb-profile", "sctp-filter-profile", "diameter-filter-profile", "virtual-patch-profile"} {
			if s := e.text(f); s != "" && !group {
				profiles = append(profiles, s)
			}
		}
		p["security_profiles"] = profiles
		if len(profiles) == 0 && (!group || e.text("profile-group") == "") {
			p["no_profile_chosen"] = true
		}
	}
	return p
}

// some is a list with the text, or an empty one.
func some(text string) []any {
	if text == "" {
		return nil
	}
	return []any{text}
}

func orElse(list []any, text string) []any {
	if len(list) == 0 {
		return []any{text}
	}
	return list
}

func address(e entry) object {
	needed := map[string][]string{"": {"subnet"}, "ipmask": {"subnet"}, "iprange": {"start-ip", "end-ip"}, "geography": {"country"}, "fqdn": {"fqdn"}, "wildcard": {"wildcard"}}
	a := object{"name": e.text("name"), "kind": e.text("type"), "interface": e.text("associated-interface"), "comment": e.text("comment")}
	if e.raw["type"] == nil {
		a["not_sent"] = e.missing("name", "type")
		return a
	}
	a["not_sent"] = e.missing(append([]string{"name", "type"}, needed[e.text("type")]...)...)
	switch e.text("type") {
	case "", "ipmask":
		a["kind"], a["address"] = "subnet", e.prefix("subnet")
	case "iprange":
		a["kind"] = "range"
		if e.missing("start-ip", "end-ip") == nil {
			a["address"] = e.text("start-ip") + "-" + e.text("end-ip")
		}
	case "geography":
		a["kind"], a["address"] = "country", e.text("country")
	case "fqdn", "wildcard":
		a["address"] = e.text(e.text("type"))
	}
	return a
}

func group(e entry) object {
	return object{"not_sent": append(e.missing("name"), e.nameless("member")...), "name": e.text("name"), "kind": "group", "members": e.names("member"), "comment": e.text("comment")}
}

// addressGroup is a group that can leave some of its members out again.
func addressGroup(e entry) object {
	g := group(e)
	left := g["not_sent"].([]any)
	if e.on("exclude") {
		g["excluded_members"], left = e.names("exclude-member"), append(left, e.nameless("exclude-member")...)
	} else if e.text("exclude") != "disable" {
		left = append(left, "exclude")
	}
	g["not_sent"] = left
	return g
}

func natGroup(six bool) func(entry) object {
	return func(e entry) object {
		left := append(e.missing("name"), e.nameless("member")...)
		if !six {
			left = append(left, e.missing("interface")...)
		}
		return object{"kind": "group", "not_sent": left, "name": e.text("name"), "interfaces": some(e.text("interface")), "members": e.names("member"), "comment": e.text("comments")}
	}
}

func pool(six bool) func(entry) object {
	return func(e entry) object {
		p := object{"kind": "pool", "name": e.text("name"), "type": e.text("type"), "comment": e.text("comments"), "not_sent": e.missing("name", "startip", "endip")}
		if !six {
			p["not_sent"] = append(e.missing("name", "startip", "endip"), e.missing("type")...)
		}
		if first, last := e.text("startip"), e.text("endip"); first == last {
			p["outside"] = some(first)
		} else if e.missing("startip", "endip") == nil {
			p["outside"] = some(first + "-" + last)
		}
		return p
	}
}

// each gives one value of every object in a list.
func (e entry) each(field, value string) (all []any) {
	list, _ := e.get(field).([]any)
	for _, x := range list {
		if o, ok := x.(object); ok && o[value] != nil && o[value] != "" {
			all = append(all, o[value])
		}
	}
	return all
}

// addresses are a list of ranges, or one text, as for IPv6.
func (e entry) addresses(field string) []any {
	if text, ok := e.get(field).(string); ok {
		return some(text)
	}
	return e.each(field, "range")
}

// targets takes out what stands for "no target".
func targets(all []any) (out []any) {
	for _, x := range all {
		if x != "::" && x != "0.0.0.0" {
			out = append(out, x)
		}
	}
	return out
}

func forward(six bool) func(entry) object {
	return func(e entry) object {
		kind := e.text("type")
		f := object{"kind": "forward", "name": e.text("name"), "type": kind, "interfaces": some(e.text("extintf")), "services": e.names("service"),
			"only_from": e.addresses("src-filter"), "only_via": e.each("srcintf-filter", "interface-name"), "comment": e.text("comment")}
		left := append(e.missing("name", "type"), e.empty("range", "src-filter")...)
		if !six {
			left = append(left, append(e.missing("status", "extintf"), append(e.nameless("service"), e.empty("interface-name", "srcintf-filter")...)...)...)
			f["enabled"] = e.known("status", e.text("status") != "disable")
		}
		if list, _ := e.get("extaddr").([]any); len(list) > 0 {
			f["outside"], left = e.names("extaddr"), append(left, e.nameless("extaddr")...)
		} else {
			f["outside"] = some(e.text("extip"))
			if unknown := e.missing("extaddr"); !six && len(unknown) > 0 {
				left = append(left, unknown...)
				if e.text("extip") == "0.0.0.0" {
					f["outside"] = some("")
				}
			}
			left = append(left, e.missing("extip")...)
		}
		if kind == "server-load-balance" || kind == "access-proxy" {
			f["protocol"], left = e.text("server-type"), append(left, e.missing("server-type")...)
			if f["protocol"] != "ip" {
				f["outside_ports"], left = e.text("extport"), append(left, e.missing("extport")...)
			}
			if kind == "server-load-balance" {
				list, all := e.servers(six)
				if f["servers"] = list; !all || e.raw["realservers"] == nil {
					left = append(left, "realservers")
				}
			}
			f["not_sent"] = left
			return f
		}

		// Each kind of target: the switch for it, where it stands and what the relay calls it.
		type target struct{ on, address, port, shown string }
		usual, cross := target{"nat44", "mappedip", "mappedport", "inside"}, target{"nat46", "ipv6-mappedip", "ipv6-mappedport", "inside_ipv6"}
		if six {
			usual.on, cross = "nat66", target{"nat64", "ipv4-mappedip", "ipv4-mappedport", "inside_ipv4"}
		}
		var used []target
		if kind == "fqdn" {
			f["inside"], left = some(e.text("mapped-addr")), append(left, e.missing("mapped-addr")...)
			used = append(used, usual)
		} else {
			left = append(left, e.missing(usual.on, cross.on)...)
			if e.text(usual.on) != "disable" {
				f["inside"], left = targets(e.addresses("mappedip")), append(left, e.empty("range", "mappedip")...)
				used = append(used, usual)
			}
			if e.on(cross.on) {
				used = append(used, cross)
				if six {
					left = append(left, e.missing("embedded-ipv4-address")...)
				}
				if six && e.on("embedded-ipv4-address") {
					f[cross.shown] = some("the last 32 bits of the outside address")
				} else {
					f[cross.shown], left = targets(some(e.text(cross.address))), append(left, e.missing(cross.address)...)
				}
			}
		}
		left = append(left, e.missing("portforward")...)
		if e.on("portforward") {
			f["protocol"], left = e.text("protocol"), append(left, e.missing("protocol")...)
			if f["protocol"] != "icmp" {
				f["outside_ports"], left = e.text("extport"), append(left, e.missing("extport")...)
				for _, t := range used {
					f[t.shown+"_ports"], left = e.text(t.port), append(left, e.missing(t.port)...)
				}
			}
		}
		f["not_sent"] = left
		return f
	}
}

// servers also says whether each of them has its address, its port and its status.
func (e entry) servers(six bool) (servers []any, all bool) {
	all = true
	list, _ := e.get("realservers").([]any)
	for _, x := range list {
		o, _ := x.(object)
		s := entry{raw: o, used: map[string]bool{}}
		one, field := object{}, "ip"
		if kind := s.text("type"); kind == "address" {
			field = "address"
		} else if kind == "" && !six { // nobody knows which of the two fields counts
			field = ""
		}
		if known := targets(some(s.text(field))); known != nil {
			one["address"] = known[0]
		}
		if s.count("port") > 0 {
			one["port"] = s.text("port")
		}
		if status := s.text("status"); status != "" {
			one["status"] = status
		}
		all = all && one["address"] != nil && s.number("port") != nil && one["status"] != nil
		servers = append(servers, one)
	}
	return servers, all
}

func service(e entry) object {
	s := object{"name": e.text("name"), "kind": "service", "protocol": e.text("protocol"), "tcp": e.text("tcp-portrange"), "udp": e.text("udp-portrange"),
		"sctp": e.text("sctp-portrange"), "udp_lite": e.text("udplite-portrange"), "category": e.text("category"), "comment": e.text("comment")}
	number, kind, code := e.number("protocol-number"), e.number("icmptype"), e.number("icmpcode")
	var to []any
	if r := e.text("iprange"); r != "" && r != "0.0.0.0" { // the default
		to = append(to, r)
	}
	if n := e.text("fqdn"); n != "" {
		to = append(to, n)
	}
	s["only_to"] = to
	if t := e.text("app-service-type"); t != "" && t != "disable" {
		s["by_application"] = true
	}
	left := e.missing("name", "protocol")
	switch p, _ := s["protocol"].(string); {
	case p == "IP":
		left = append(left, e.missing("protocol-number")...)
	case strings.HasPrefix(p, "ICMP"):
		left = append(left, e.missing("icmptype")...)
		if kind != nil {
			left = append(left, e.missing("icmpcode")...)
		}
	case strings.HasPrefix(p, "TCP"):
		left = append(left, e.missing("tcp-portrange", "udp-portrange", "sctp-portrange")...)
		if strings.Contains(p, "UDP-Lite") {
			left = append(left, e.missing("udplite-portrange")...)
		}
	}
	s["not_sent"] = left
	switch s["protocol"] { // the FortiGate sends these fields for others too, where they mean nothing
	case "IP":
		s["protocol_number"] = number
	case "ICMP", "ICMP6":
		s["icmp_type"], s["icmp_code"] = kind, code
	}
	return s
}

func tunnel(e entry) object {
	var selectors []any
	up, state, left := 0, "down", e.missing("name", "rgwy", "incoming_bytes", "outgoing_bytes", "proxyid")
	list, _ := e.get("proxyid").([]any)
	for _, x := range list {
		o, _ := x.(object)
		s := entry{raw: o, used: map[string]bool{}}
		selectors = append(selectors, object{"name": s.text("p2name"), "status": s.text("status")})
		if s.text("status") == "up" {
			up++
		}
		for _, f := range s.missing("p2name", "status") {
			if !slices.Contains(left, f) {
				left = append(left, f)
			}
		}
	}
	if up > 0 {
		state = "partly up"
		if up == len(list) {
			state = "up"
		}
	}
	var count any = up
	if slices.Contains(left, any("status")) || slices.Contains(left, any("proxyid")) {
		state, count = "unknown", nil
	}
	return object{"not_sent": left, "name": e.text("name"), "remote_gateway": e.text("rgwy"), "status": state, "up_selectors": count, "selectors": selectors,
		"bytes_in": e.number("incoming_bytes"), "bytes_out": e.number("outgoing_bytes")}
}

// counters go on while the comparison runs. A value between the one before and the one after
// is right.
var counters = map[string]bool{"hit_count": true, "bytes": true, "first_used": true, "last_used": true, "bytes_in": true, "bytes_out": true}

// live values go up and down: sessions, and the state of a tunnel. When anything in the list
// changed, nobody can tell what was right in between.
func live(field string, entry object) bool {
	_, tunnel := entry["up_selectors"]
	return field == "active_sessions" || tunnel && (field == "status" || field == "up_selectors" || field == "selectors")
}

// seen is what one look found.
type seen struct {
	different []string // the places
	unclear   int      // values that moved, so nobody can tell whether the relay is right
	unread    []string // addresses of the FortiGate whose values the key may not read
}

type report struct {
	seen
	out        io.Writer
	fields     int    // that were compared
	onPurpose  int    // changed by the check of the relay that removes secrets
	moved      bool   // the list changed while the relay was asked, or minutes went by
	missing    bool   // the FortiGate left out a field that the relay needs
	version    string // what the answers have to say about its version of FortiOS
	zonesNoted bool   // list_interfaces has to say that some zones are not known
	refused    int    // tools whose addresses the key may not read
}

func (r *report) differ(format string, args ...any) {
	text := fmt.Sprintf(format, args...)
	place, _, _ := strings.Cut(text, ": ")
	r.different = append(r.different, place)
	fmt.Fprintln(r.out, "  DIFFERENT", text)
}

func quote(v any) string { b, _ := json.Marshal(v); return string(b) }

// plain is how a value looks after the way through JSON. Empty lists and texts are left out
// of the relay's answers, so they count as nothing.
func plain(v any) any {
	var out any
	dec := json.NewDecoder(strings.NewReader(quote(v)))
	dec.UseNumber()
	_ = dec.Decode(&out)
	if s, ok := out.(string); ok && s == "" {
		return nil
	}
	if l, ok := out.([]any); ok && len(l) == 0 {
		return nil
	}
	return out
}

// object compares one entry. after is what the FortiGate said the second time.
func (r *report) object(where string, got, before, after object) {
	all := object{}
	maps.Copy(all, got)
	maps.Copy(all, before)
	for _, k := range slices.Sorted(maps.Keys(all)) {
		r.fields++
		g, w, l := plain(got[k]), plain(before[k]), plain(after[k])
		clean := cleaned(w)
		switch {
		case !reflect.DeepEqual(clean, w): // then only the cleaned value is right
			if !reflect.DeepEqual(g, clean) {
				r.differ("%s, %s: the relay did not remove what it has to remove", where, k)
				continue
			}
			r.onPurpose++
			fmt.Fprintf(r.out, "  removed on purpose: %s, %s\n", where, k)
		case reflect.DeepEqual(g, w), reflect.DeepEqual(g, cleaned(l)), counters[k] && between(g, w, l):
		case live(k, before) && g != nil && r.moved:
			r.unclear++
			fmt.Fprintf(r.out, "  can't tell: %s, %s: the relay says %s, the FortiGate %s before and %s after\n", where, k, quote(g), quote(w), quote(l))
		case counters[k] && startedAgain(g, w, l):
			r.unclear++
			fmt.Fprintf(r.out, "  can't tell: %s, %s: the relay says %s, and the counter of the FortiGate started again, with %s before and %s after\n", where, k, quote(g), quote(w), quote(l))
		default:
			r.differ("%s, %s: the relay says %s, the FortiGate %s", where, k, quote(g), quote(w))
		}
	}
}

// cleaned is what the relay's own check makes of a value.
func cleaned(v any) any {
	res, err := guard.Check(v, 1<<30)
	if err != nil {
		return nil
	}
	return plain(json.RawMessage(res.JSON))
}

// number is the value of a counter, or of the time of a first or last use.
func number(x any) (n int64) {
	switch t := x.(type) {
	case json.Number:
		n, _ = t.Int64()
	case string:
		at, _ := time.Parse(time.RFC3339, t)
		n = at.Unix()
	}
	return n
}

// startedAgain reports whether the counter went back from a to b, so that v can be from before that
// or from after it. How far it got before, nobody knows, so a wrong number can look the same.
func startedAgain(v, a, b any) bool {
	return v != nil && a != nil && b != nil && number(b) < number(a) && (number(v) >= number(a) || number(v) <= number(b))
}

// between reports whether v is right when the counter was a before and b after.
func between(v, a, b any) bool {
	switch { // no counter is not the same as zero
	case v == nil:
		return a == nil || b == nil
	case b == nil:
		return false
	case a == nil:
		return number(v) <= number(b)
	}
	return number(v) >= number(a) && number(v) <= number(b)
}

// routeLookup asks for the route to an address of the internet, which is the default route.
const routeLookup = "monitor/router/lookup?destination=8.8.8.8"

// noRoleWAN reports whether the default route has to show the way to the internet: no interface has the role WAN, and
// SD-WAN has no member. When SD-WAN can't be read, nobody knows that.
func noRoleWAN(all map[string]*reading) bool {
	i := all["cmdb/system/interface"]
	if !i.read() || refusedList(all, "cmdb/system/sdwan") || slices.ContainsFunc(i.entries, func(o object) bool { return o["role"] == "wan" }) {
		return false
	}
	return !slices.ContainsFunc(all["cmdb/system/sdwan"].entries, func(o object) bool {
		members, _ := o["members"].([]any)
		return len(members) > 0
	})
}

// defaultWay is the interface that counts as the internet because of the default route, or nothing.
func defaultWay(all map[string]*reading) string {
	route := all[routeLookup]
	if route == nil || !route.read() || len(route.entries) != 1 || route.entries[0]["network"] != "0.0.0.0/0" || route.entries[0]["success"] == false {
		return ""
	}
	vdom := all["cmdb/firewall/policy"].whole["vdom"]
	here := func(v any) bool { return unset(vdom) || unset(v) || v == vdom }
	name, _ := route.entries[0]["interface"].(string)
	if name == "" || !here(route.whole["vdom"]) || !slices.ContainsFunc(all["cmdb/system/interface"].entries, func(o object) bool {
		kind, _ := o["type"].(string)
		return o["name"] == name && o["status"] == "up" && here(o["vdom"]) && !slices.Contains([]string{"", "tunnel", "loopback", "vdom-link"}, kind)
	}) {
		return ""
	}
	return name
}

// everything reads each address once, and the route only when it is needed.
func everything(ctx context.Context, d *device) (map[string]*reading, error) {
	all := map[string]*reading{}
	paths := []string{"monitor/system/status", "cmdb/system/zone", "cmdb/system/sdwan", "cmdb/firewall/address6", "cmdb/firewall/addrgrp6", adminRules} // no source of a tool below, but the review reads the last five, and list_interfaces the zones
	for _, l := range lists {
		for _, s := range l.sources {
			paths = append(paths, s.path)
		}
	}
	read := func(path string) error {
		r, err := d.read(ctx, path)
		if err != nil {
			return err
		}
		if r.status == http.StatusUnauthorized { // each further try brings the FortiGate closer to blocking this address
			return errors.New("the FortiGate refused the key with HTTP 401, so nothing was compared")
		}
		all[path] = r
		return nil
	}
	for _, p := range paths {
		if err := read(p); err != nil {
			return nil, err
		}
	}
	if noRoleWAN(all) {
		if err := read(routeLookup); err != nil {
			return nil, err
		}
	}
	return all, nil
}

var errChanged = errors.New("the FortiGate's list got longer or shorter while it was read, or was needed or refused only a part of the time, so it can't be compared; try again")

var errMoves = errors.New("no look was without a difference or a value that moved, and no difference was there in every look, so nobody can tell whether the relay is right; try again when the FortiGate has less to do")

// again compares up to three times. The FortiGate goes on working while it is read, so only what
// differs every time counts, and the two are the same only after a look in which nothing differed or
// moved, and the FortiGate refused nothing. once is for answers that are there already.
func again(out io.Writer, once bool, look func(io.Writer) (seen, error)) (int, error) {
	var always []string
	for i, looks := 0, 0; ; i++ {
		var text strings.Builder
		found, err := look(&text)
		places := found.different
		if errors.Is(err, errChanged) && !once && i < 5 {
			continue
		}
		clean := len(places) == 0 && found.unclear == 0
		if looks++; looks > 1 {
			places = slices.DeleteFunc(places, func(p string) bool { return !slices.Contains(always, p) })
		}
		if always = places; err == nil && !clean && !once && looks < 3 {
			continue
		}
		fmt.Fprint(out, text.String())
		if looks > 1 {
			fmt.Fprintf(out, "%d looks, because values move. Only what was different every time counts: %s\n", looks, cmp.Or(strings.Join(always, "; "), "nothing"))
		}
		if len(found.unread) > 0 {
			fmt.Fprintf(out, "Not compared, because the FortiGate refused or left out these values: %s\n", strings.Join(found.unread, ", "))
		}
		switch {
		case err != nil || len(always) > 0:
		case !clean:
			err = errMoves
		case len(found.unread) > 0:
			err = fmt.Errorf("the FortiGate refused these values, so not everything was compared: %s; everything else is the same", strings.Join(found.unread, ", "))
		}
		return len(always), err
	}
}

// compare compares everything once.
func compare(ctx context.Context, out io.Writer, d *device, ask asker, findings string) (seen, error) {
	before, err := everything(ctx, d)
	if err != nil {
		return seen{}, err
	}
	type answer struct {
		pages  []string
		failed string
	}
	answers := map[string]answer{}
	tools := []string{listDevices, "get_device_status", review}
	for _, l := range lists {
		tools = append(tools, l.tool)
	}
	for _, t := range tools {
		var a answer
		if a.pages, a.failed, err = ask(ctx, t); err != nil {
			return seen{}, err
		}
		if a.failed == "" && (len(a.pages) == 0 || slices.Contains(a.pages, "")) {
			return seen{}, fmt.Errorf("the answer of %s is empty", t)
		}
		for _, p := range a.pages {
			if o, _ := plain(json.RawMessage(p)).(object); o["truncated"] == true {
				return seen{}, fmt.Errorf("the answer of %s is larger than max_result_kb in the relay's config file allows, so it can't be compared", t)
			}
		}
		answers[t] = a
	}
	after, err := everything(ctx, d)
	if err != nil {
		return seen{}, err
	}
	r := &report{out: out}
	both := maps.Clone(before)
	maps.Copy(both, after)
	for _, path := range slices.Sorted(maps.Keys(both)) {
		// The route is in only one of the two when the role of an interface or the members of SD-WAN changed in between.
		if before[path] == nil || after[path] == nil || refusedList(before, path) != refusedList(after, path) {
			return seen{}, fmt.Errorf("%s: %w", path, errChanged)
		}
		if refusedList(before, path) {
			r.unread = append(r.unread, path)
		}
	}

	// refused is about a tool whose address the key may not read. The tool has to say so.
	refused := func(tool string, paths ...string) bool {
		a := answers[tool]
		for _, p := range paths {
			if before[p].limited {
				if !strings.Contains(a.failed, "may not read") {
					r.differ("%s: the FortiGate sent wrong values, because the key may not read them, the relay says %q", tool, a.failed)
				}
				fmt.Fprintf(out, "%s: the key may not read it\n", tool)
				r.refused++
				return true
			}
			if s := before[p].status; s != 200 {
				if !strings.Contains(a.failed, "HTTP "+strconv.Itoa(s)) {
					r.differ("%s: the FortiGate refuses with HTTP %d, the relay says %q", tool, s, a.failed)
				}
				fmt.Fprintf(out, "%s: refused by the FortiGate with HTTP %d\n", tool, s)
				r.refused++
				return true
			}
		}
		if a.failed != "" {
			r.differ("%s: the FortiGate answers, the relay says %q", tool, a.failed)
		}
		return a.failed != ""
	}
	one := func(tool string) object {
		var o object
		if p := answers[tool].pages; len(p) > 0 {
			o, _ = plain(json.RawMessage(p[0])).(object)
		}
		return o
	}

	if !refused(listDevices) {
		list, _ := plain(json.RawMessage(answers[listDevices].pages[0])).([]any)
		if len(list) != len(d.all) {
			r.differ("%s: the relay has %d entries, the config file %d", listDevices, len(list), len(d.all))
		}
		all := slices.SortedFunc(slices.Values(d.all), func(a, b config.FortiGate) int { return cmp.Compare(a.Name, b.Name) }) // the relay lists them by name
		for i, f := range all[:min(len(list), len(all))] {
			u, err := url.Parse(f.URL)
			if err != nil {
				return seen{}, err
			}
			got, _ := list[i].(object)
			want := object{"name": f.Name, "type": "FortiGate", "kind": "firewall", "url": u.Scheme + "://" + u.Host, "vdom": f.VDOM}
			r.object(fmt.Sprintf("%s, entry %d", listDevices, i+1), got, want, want)
		}
		fmt.Fprintf(out, "%s: %d entries compared\n", listDevices, len(d.all))
	}
	const status = "monitor/system/status"
	var version string // every answer names it, and the key may not read each of them
	for _, path := range append([]string{status}, slices.Sorted(maps.Keys(before))...) {
		if version == "" {
			version, _ = before[path].whole["version"].(string)
		}
	}
	r.version = fortigate.VersionNote(version)
	if t := "get_device_status"; !refused(t, status) {
		w, e := entry{raw: before[status].whole, used: map[string]bool{}}, entry{raw: before[status].entries[0], used: map[string]bool{}}
		named, _ := before[status].whole["version"].(string)
		support := fortigate.SupportOf(named, time.Now())
		want := object{"device": d.Name, "hostname": e.text("hostname"), "model": cmp.Or(strings.TrimSpace(e.text("model_name")+" "+e.text("model_number")), e.text("model")),
			"version_note": r.version, "firmware": w.text("version"), "certificate_ends": d.ends.Load(), "certificate_note": d.shown.Certificate(time.Now(), d.PinSHA256 != "").CertificateNote,
			"firmware_support": object{"regular_fixes_until": support.FixesUntil, "support_until": support.Until, "note": support.Note},
			"build":            w.count("build"), "serial": w.text("serial"), "vdom": w.text("vdom")}
		for _, k := range [][2]string{{"hostname", "hostname"}, {"model", "model"}, {"serial", "serial"}, {"firmware", "version"}, {"build", "build"}} {
			if want[k[0]] == "" || want[k[0]] == int64(0) {
				left, _ := want["not_sent"].([]any)
				want["not_sent"] = append(left, k[1])
			}
		}
		r.object(t, one(t), want, want)
		fmt.Fprintf(out, "%s: compared\n", t)
	}
	incomplete := func(entries any, names ...string) bool {
		list, _ := entries.([]any)
		return slices.ContainsFunc(list, func(x any) bool {
			o, _ := x.(object)
			return slices.ContainsFunc(names, func(n string) bool { return o[n] == nil || o[n] == "" })
		})
	}
	for _, z := range before["cmdb/system/zone"].entries {
		r.missing = r.missing || z["name"] == nil || z["interface"] == nil || incomplete(z["interface"], "interface-name")
	}
	for _, s := range before["cmdb/system/sdwan"].entries {
		r.missing = r.missing || incomplete(s["members"], "interface", "zone")
	}
	for _, p := range before[adminRules].entries {
		r.missing = r.missing || p["status"] == nil || p["apply-to"] == nil
	}
	for _, l := range lists {
		var paths []string
		for _, s := range l.sources {
			paths = append(paths, s.path)
		}
		if refused(l.tool, paths...) {
			continue
		}
		var want, second []object
		left := map[string]bool{}
		for _, s := range l.sources {
			for _, x := range before[s.path].entries {
				e := entry{x, map[string]bool{}, version}
				want = append(want, s.want(e))
				r.missing = r.missing || plain(want[len(want)-1]["not_sent"]) != nil
				for k, v := range x {
					if !e.used[k] && !unset(v) {
						left[k] = true
					}
				}
			}
			for _, x := range after[s.path].entries {
				second = append(second, s.want(entry{x, map[string]bool{}, version}))
			}
		}
		if l.key != "" {
			by := func(a, b object) int { x, _ := a[l.key].(int64); y, _ := b[l.key].(int64); return cmp.Compare(x, y) }
			slices.SortStableFunc(want, by)
			slices.SortStableFunc(second, by)
		}
		if l.tool == "list_interfaces" {
			r.zonesNoted = inZones(want, before)
			inZones(second, after)
		}
		got := r.items(l.tool, d.Name, "items", len(want), answers[l.tool].pages)
		if len(second) != len(want) {
			return seen{}, fmt.Errorf("%s: %w", l.tool, errChanged)
		}
		if len(got) != len(want) {
			r.differ("%s: the relay has %d entries, the FortiGate %d", l.tool, len(got), len(want))
			continue
		}
		r.moved = d.late || quote(want) != quote(second)
		for i := range want {
			r.object(fmt.Sprintf("%s, entry %d", l.tool, i+1), got[i], want[i], second[i])
		}
		fmt.Fprintf(out, "%s: %d entries compared\n", l.tool, len(want))
		if len(left) > 0 {
			fmt.Fprintf(out, "  set on the FortiGate, but not in the answer: %s\n", strings.Join(slices.Sorted(maps.Keys(left)), ", "))
		}
	}
	needed := []string{status, "cmdb/firewall/policy"}
	if i := before["cmdb/system/interface"]; i.status != 200 && i.status != 403 {
		needed = append(needed, "cmdb/system/interface") // without a right the review goes on, after another error it doesn't
	}
	if !refused(review, needed...) {
		r.review(d.Name, before, answers[review].pages, findings)
		r.open(ctx, before, answers[review].pages)
	} else if findings != "" {
		r.differ("%s: there is no review, so the expected findings were not checked", review)
	}
	fmt.Fprintf(out, "%d fields compared, %d different, %d removed on purpose, %d of %d tools refused by the FortiGate\n", r.fields, len(r.different), r.onPurpose, r.refused, len(tools))
	if r.refused == len(tools)-1 { // only the list of devices needs no answer of the FortiGate
		return r.seen, errors.New("the FortiGate refused everything, so nothing about it was compared")
	}
	return r.seen, nil
}

// noSDWAN reports whether the FortiGate sent no zone of SD-WAN, not even its own. That is how it
// refuses them, without an error. Without the zones or the members nobody can tell either.
func noSDWAN(before map[string]*reading) bool {
	e := before["cmdb/system/sdwan"].entries
	return len(e) == 1 && (e[0]["zone"] == nil || e[0]["members"] == nil || reflect.DeepEqual(e[0]["zone"], []any{}))
}

// nothing is unset with the values that FortiOS sends for "not set" too: empty text, 0x00, and
// a part with only such values.
func nothing(v any) bool {
	if part, ok := v.(object); ok {
		for _, one := range part {
			if !nothing(one) {
				return false
			}
		}
		return true
	}
	return unset(v) || strings.Trim(strings.TrimPrefix(fmt.Sprint(v), "0x"), "0") == ""
}

// refusedList reports whether the FortiGate refused what is at this path, with an error or in its
// other way: every FortiGate has address objects of its own, so none at all means the same.
func refusedList(before map[string]*reading, path string) bool {
	switch r := before[path]; path {
	case "cmdb/system/sdwan":
		return !r.read() || noSDWAN(before)
	case "cmdb/firewall/address", "cmdb/firewall/address6":
		return !r.read() || len(r.entries) == 0
	default:
		return !r.read()
	}
}

// unset reports whether a field has no value of its own.
func unset(v any) bool {
	switch x := plain(v).(type) {
	case nil:
		return true
	case string:
		return x == "disable"
	case json.Number:
		return x == "0"
	case bool:
		return !x
	case object:
		return len(x) == 0
	}
	return false
}

// items puts the pages of an answer together and checks what they say about themselves.
func (r *report) items(tool, name, field string, total int, pages []string) (all []object) {
	list := make([]object, len(pages))
	for i, p := range pages {
		list[i], _ = plain(json.RawMessage(p)).(object)
	}
	offset := func(o object) int64 { return entry{raw: o, used: map[string]bool{}}.count("offset") }
	slices.SortFunc(list, func(a, b object) int { return cmp.Compare(offset(a), offset(b)) })
	for _, p := range list {
		start := len(all)
		items, _ := p[field].([]any)
		for _, x := range items {
			o, _ := x.(object)
			all = append(all, o)
		}
		own := object{"device": p["device"], "total": p["total"], "offset": p["offset"], "more": p["more"], "version_note": p["version_note"], "zones_note": p["zones_note"] != nil}
		want := object{"device": name, "total": total, "offset": start, "more": len(all) < total, "version_note": r.version, "zones_note": tool == "list_interfaces" && r.zonesNoted}
		r.object(tool, own, want, want)
	}
	return all
}

// inZones adds to each interface the zones it is in, those outside SD-WAN first. It reports
// whether the relay has to say that some of them are not known.
func inZones(interfaces []object, all map[string]*reading) (unknown bool) {
	const zone, sdwan = "cmdb/system/zone", "cmdb/system/sdwan"
	unknown = refusedList(all, zone) || refusedList(all, sdwan)
	in := map[string][]any{}
	add := func(kind map[string][]string) {
		for _, z := range slices.Sorted(maps.Keys(kind)) {
			for _, i := range kind[z] {
				if z == "" || i == "" {
					unknown = true
				} else if !slices.Contains(in[i], any(z)) {
					in[i] = append(in[i], z)
				}
			}
		}
	}
	text := func(o object, field string) string { s, _ := o[field].(string); return s }
	outside, inside := map[string][]string{}, map[string][]string{}
	if !refusedList(all, zone) {
		for _, z := range all[zone].entries {
			members, sent := z["interface"].([]any)
			if !sent {
				unknown = true
			}
			for _, m := range members {
				o, _ := m.(object)
				outside[text(z, "name")] = append(outside[text(z, "name")], text(o, "interface-name"))
			}
		}
	}
	if !refusedList(all, sdwan) {
		for _, s := range all[sdwan].entries {
			members, _ := s["members"].([]any)
			for _, m := range members {
				o, _ := m.(object)
				inside[text(o, "zone")] = append(inside[text(o, "zone")], text(o, "interface"))
			}
		}
	}
	add(outside)
	add(inside)
	read := text(all[zone].whole, "vdom") // the zones are from this VDOM, the interfaces can be from others
	for _, i := range interfaces {
		i["zones"] = in[text(i, "name")]
		unknown = unknown || i["vdom"] != "" && i["vdom"] != read
	}
	return unknown
}

// review checks what the review says about the device and about itself. What it has to find
// is known only to the person who made the rules.
func (r *report) review(name string, before map[string]*reading, pages []string, expected string) {
	var first struct {
		Total  int
		Checks []struct{ ID string }
		Notes  []string
		Gaps   []struct{ ID, Reason string } `json:"not_checked"`
	}
	if err := json.Unmarshal([]byte(pages[0]), &first); err != nil {
		r.differ("%s: %v", review, err)
		return
	}
	found := r.items(review, name, "findings", first.Total, pages)
	policies := before["cmdb/firewall/policy"].entries
	counted := map[string]bool{}
	for _, h := range before["monitor/firewall/policy"].entries {
		e := entry{raw: h, used: map[string]bool{}}
		counted[e.text("policyid")] = e.number("hit_count") != nil
	}
	hidden := map[string]bool{} // the use of a policy that never applies is not checked
	for _, f := range found {
		if f["id"] == "FGT-006" {
			hidden[fmt.Sprint(f["policy_id"])] = true
		}
	}
	unnamed := map[any]bool{} // policies without a number and interfaces without a name
	for i, o := range before["cmdb/system/interface"].entries {
		unnamed[fmt.Sprintf("interface at place %d of the list", i+1)] = o["name"] == nil
	}
	on, without, labels, allCounted := 0, map[string]bool{}, map[string]string{}, before["monitor/firewall/policy"].read()
	for i, p := range policies {
		e := entry{raw: p, used: map[string]bool{}}
		for _, f := range []string{"status", "policyid"} {
			without[f] = without[f] || p[f] == nil
		}
		id, label := e.text("policyid"), ""
		if id == "" {
			label = fmt.Sprintf("policy at place %d of the list", i+1)
		} else {
			label = "policy " + id
		}
		if n := e.text("name"); n != "" {
			label += " (" + n + ")"
		}
		if id == "" {
			unnamed[label], unnamed[leadsTo(p)] = true, true
		} else {
			labels[id] = label
		}
		if e.or("status", "enable") != "disable" && e.raw["status"] != nil {
			on++
			allCounted = allCounted && (id == "" || counted[id] || hidden[id])
		}
	}
	var enabled any // nothing says how many when one status is missing
	if !without["status"] {
		enabled = on
	}
	counts, byRule, byID := object{"high": 0, "medium": 0, "low": 0, "info": 0}, object{}, map[string]int{}
	var list []string // each finding with what it is about
	add := func(m object, k any) { s, _ := k.(string); n, _ := m[s].(int); m[s] = n + 1 }
	for i, f := range found {
		if ranks := []any{"high", "medium", "low", "info"}; i > 0 && slices.Index(ranks, f["severity"]) < slices.Index(ranks, found[i-1]["severity"]) {
			r.differ("%s: finding %d is worse than the one before, but the worst come first", review, i+1)
		}
		add(counts, f["severity"])
		add(byRule, f["rule"])
		id, _ := f["id"].(string)
		byID[id]++
		where, want := fmt.Sprintf("%s, finding %d", review, i+1), ""
		short := fmt.Sprintf("policy %v", f["policy_id"])
		if ifc, ok := f["interface"].(string); ok {
			short = "interface " + ifc
			if i := before["cmdb/system/interface"]; i.limited || !slices.ContainsFunc(i.entries, func(o object) bool { return o["name"] == ifc }) {
				r.differ("%s: the FortiGate has no interface %s", where, ifc)
			}
			want = short
		} else if id == "FGT-012" {
			short, want = "password policy", "password policy"
		} else if several, ok := f["policies"].([]any); ok { // one for all policies that lead to the same place
			short, want = "policies", r.wayOut(where, policies, several)
			for i, n := range several {
				short += map[bool]string{true: " ", false: "+"}[i == 0] + fmt.Sprint(n)
			}
		} else {
			want = cmp.Or(labels[fmt.Sprint(f["policy_id"])], "a policy or an interface of the FortiGate")
		}
		list = append(list, fmt.Sprintf("%v %v %s", f["id"], f["severity"], short))
		if f["object"] != plain(cleaned(want)) && (f["policy_id"] != nil || f["interface"] != nil || f["policies"] != nil || id == "FGT-012" || !unnamed[f["object"]]) {
			r.differ("%s: it is about %v, but should be about %s", where, f["object"], want)
		}
	}
	if missing, known := noPasswordRules(before); known && missing != (byID["FGT-012"] == 1) {
		r.differ("%s: %d findings about the password policy, but the FortiGate says something else", review, byID["FGT-012"])
	}
	var explained []string
	for _, c := range first.Checks {
		explained = append(explained, c.ID)
	}
	got, _ := plain(json.RawMessage(pages[0])).(object)
	whole, system := before["monitor/system/status"].whole, before["monitor/system/status"].entries[0]
	keys := []string{"hostname", "firmware", "policies_reviewed", "policies_enabled", "hit_counters_read", "counts", "counts_by_rule"}
	want := object{"hostname": system["hostname"], "firmware": whole["version"], "policies_reviewed": len(policies), "policies_enabled": enabled,
		"hit_counters_read": allCounted && !without["policyid"], "counts": counts, "counts_by_rule": byRule, "checks": slices.Sorted(maps.Keys(byID))}
	own := object{"checks": slices.Sorted(slices.Values(explained))}
	for _, k := range keys {
		own[k] = got[k]
	}
	r.object(review, own, want, want)

	slices.Sort(list)
	fmt.Fprintf(r.out, "%s: %d policies, findings: %s\n", review, len(policies), cmp.Or(strings.Join(list, ", "), "none"))
	if expected == "" {
		fmt.Fprintln(r.out, "  nothing says what has to be found, so whether these are the right ones is not checked")
	} else {
		due := slices.Sorted(slices.Values(strings.Split(expected, ", ")))
		if expected == "none" {
			due = nil
		}
		if !slices.Equal(list, due) {
			r.differ("%s: expected were the findings %s", review, expected)
		}
	}
	var open []string
	for _, g := range first.Gaps {
		if !strings.HasPrefix(g.Reason, "Not judged: ") && (!r.missing || !strings.HasPrefix(g.Reason, "The FortiGate left out")) {
			open = append(open, g.ID)
		}
		fmt.Fprintf(r.out, "  not checked: %s, %s\n", g.ID, g.Reason)
	}
	due := leftOut(before, allCounted)
	if !slices.Equal(slices.Sorted(slices.Values(open)), due) {
		r.differ("%s: it has to name as not checked: %s", review, cmp.Or(strings.Join(due, ", "), "none"))
	}
	for _, n := range first.Notes {
		fmt.Fprintf(r.out, "  note: %s\n", n)
	}
}

// wayOut says what a finding about several policies is about: the interfaces that each of them
// leads to.
func (r *report) wayOut(where string, policies []object, numbers []any) (out string) {
	for i, n := range numbers {
		at := slices.IndexFunc(policies, func(p object) bool {
			e := entry{raw: p, used: map[string]bool{}}
			return e.text("policyid") == fmt.Sprint(n)
		})
		if at < 0 {
			r.differ("%s: the FortiGate has no policy %v", where, n)
			continue
		}
		if one := leadsTo(policies[at]); i == 0 {
			out = one
		} else if one != out {
			r.differ("%s: policy %v is not one of the %s", where, n, out)
		}
	}
	return out
}

// leadsTo is what a finding about several policies calls the place where this one leads.
func leadsTo(policy object) string {
	e := entry{raw: policy, used: map[string]bool{}}
	var to []string
	for _, name := range e.names("dstintf") {
		to = append(to, fmt.Sprint(name))
	}
	slices.Sort(to)
	return "policies to " + strings.Join(to, ",")
}

const adminRules = "cmdb/system/password-policy"

// noPasswordRules says whether the FortiGate has no rules for the passwords of its admins, as far as
// what it sent tells.
func noPasswordRules(before map[string]*reading) (missing, known bool) {
	if p := before[adminRules]; p.read() && len(p.entries) == 1 {
		whom, _ := p.entries[0]["apply-to"].(string)
		switch p.entries[0]["status"] {
		case "disable":
			return true, true
		case "enable":
			whose := strings.Fields(whom)
			if slices.Contains(whose, "admin-password") {
				return false, true
			}
			only := slices.Equal(whose, []string{"ipsec-preshared-key"}) // with a value nobody knows here, the review can't say it either
			return only, only
		}
	}
	return false, false
}

// leftOut are the checks that the review can't do, or not completely, with what the FortiGate sent.
func leftOut(before map[string]*reading, allCounted bool) []string {
	out := map[string]bool{}
	add := func(ids ...string) {
		for _, id := range ids {
			out[id] = true
		}
	}
	if len(before["cmdb/firewall/policy"].entries) == 0 {
		add("FGT-001", "FGT-002", "FGT-003", "FGT-004", "FGT-005", "FGT-006", "FGT-007", "FGT-008", "FGT-009", "FGT-011")
	}
	if !before[adminRules].read() {
		add("FGT-012")
	}
	i := before["cmdb/system/interface"]
	if !i.read() || defaultWay(before) == "" && !slices.ContainsFunc(i.entries, func(o object) bool { return o["role"] == "wan" || o["role"] == nil }) {
		add("FGT-002", "FGT-003", "FGT-005", "FGT-010", "FGT-011")
	}
	if refusedList(before, "cmdb/system/zone") || refusedList(before, "cmdb/system/sdwan") {
		add("FGT-002", "FGT-003", "FGT-005", "FGT-011")
	}
	// The review looks inside the address objects that a policy names, for each version of IP.
	for _, ip := range []string{"", "6"} {
		named := slices.ContainsFunc(before["cmdb/firewall/policy"].entries, func(p object) bool {
			e := entry{raw: p, used: map[string]bool{}}
			return slices.ContainsFunc(append(e.names("srcaddr"+ip), e.names("dstaddr"+ip)...), func(n any) bool { return n != "all" && n != "none" })
		})
		if named && (refusedList(before, "cmdb/firewall/address"+ip) || refusedList(before, "cmdb/firewall/addrgrp"+ip)) {
			add("FGT-001", "FGT-002", "FGT-003", "FGT-011")
			if len(before["cmdb/firewall/policy"].entries) > 1 {
				add("FGT-006") // the only one that compares policies with each other
			}
		}
	}
	if !allCounted {
		add("FGT-007", "FGT-008")
	}
	return slices.Sorted(maps.Keys(out))
}

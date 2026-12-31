// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/besfort-ai/besfort/internal/rules"
)

// otherLimits are the fields that make a policy apply to less than its interfaces, addresses,
// services and users say. Those that translate between IPv4 and IPv6 are here too: Fortinet's guide
// has "all" in the lists they don't use. From Fortinet's command reference for FortiOS 7.4, 7.6 and 8.0.
var otherLimits = []string{
	"fabric-policy", "internet-service6", "internet-service6-src", "match-vip", "match-vip-only", "nat46", "nat64", "reputation-minimum", "reputation-minimum6", "sgt-check", "src-vendor-mac",
	"tos-mask", "vlan-filter", "ztna-destination", "ztna-device-ownership", "ztna-ems-tag", "ztna-ems-tag-secondary", "ztna-ems-tag6", "ztna-geo-tag",
}

// alsoAddresses are the fields of a policy that name address objects besides its lists of addresses.
// From Fortinet's description of the policy for its Ansible collection.
var alsoAddresses = []string{"ztna-ems-tag", "ztna-ems-tag-secondary", "ztna-geo-tag", "ztna-ems-tag6", "rtp-addr"}

// LimitFields are the fields that a FortiGate with this version sends with every policy, and that
// can make the policy apply to less. When one is missing, nobody knows how open the policy is.
// Before 7.4 some of them may not exist, so none is expected there.
func LimitFields(version string) []string {
	if m := versionText.FindStringSubmatch(version); m != nil && older(m[1], madeFor) {
		return nil
	}
	// A tested FortiGate leaves these out when they are not set, or doesn't know them yet.
	sometimes := []string{"fabric-policy", "ztna-destination", "ztna-ems-tag6"}
	fields := slices.DeleteFunc(slices.Clone(otherLimits), func(f string) bool { return slices.Contains(sometimes, f) })
	return append(fields, "srcaddr6-negate", "dstaddr6-negate", "internet-service-negate", "internet-service-src-negate",
		"internet-service6-negate", "internet-service6-src-negate", "policy-expiry")
}

// KnownPolicyField reports whether the relay knows what a field of a policy does.
func KnownPolicyField(name string) bool {
	return slices.Contains(knownFields, name) || slices.Contains(otherLimits, name)
}

// knownFields are the other fields of a policy in Fortinet's command reference for FortiOS 7.4, 7.6
// and 8.0, and in the answers of a FortiGate 7.4.14. They limit nothing, or the relay reads them
// already. A field that stands in neither list counts as a limit: nobody checked what it does.
//
//nolint:misspell // one name has the British spelling, and it is FortiOS's own
var knownFields = strings.Fields(`
action anti-replay app-monitor application-list auth-cert auth-path auth-redirect-addr auto-asic-offload av-profile block-notification
captive-portal-exempt capture-packet casb-profile cgn-resource-quota cgn-session-quota cifs-profile comments custom-log-fields custom-tags decrypted-traffic-mirror delay-tcp-npu-session
diameter-filter-profile diffserv-copy diffserv-forward diffserv-reverse diffservcode-forward diffservcode-rev disclaimer dlp-profile dnsfilter-profile
dsri dstaddr dstaddr-negate dstaddr6 dstaddr6-negate dstintf dynamic-shaping email-collect emailfilter-profile fabric-force-sync fabric-object fabric-object-source fec
file-filter-profile firewall-session-dirty fixedport fsso-agent-for-ntlm fsso-groups geoip-anycast geoip-match global-label groups
http-policy-redirect icap-profile identity-based-route inbound inspection-mode internet-service internet-service-custom internet-service-custom-group
internet-service-fortiguard internet-service-group internet-service-name internet-service-negate internet-service-src internet-service-src-custom
internet-service-src-custom-group internet-service-src-fortiguard internet-service-src-group internet-service-src-name internet-service-src-negate
internet-service6-custom internet-service6-custom-group internet-service6-fortiguard internet-service6-group internet-service6-name
internet-service6-negate internet-service6-src-custom internet-service6-src-custom-group internet-service6-src-fortiguard internet-service6-src-group
internet-service6-src-name internet-service6-src-negate ip-version-type ippool ips-sensor ips-voip-filter label llm-profile log-http-transaction logtraffic
logtraffic-start name nat natinbound natip natoutbound network-service-dynamic network-service-src-dynamic np-acceleration ntlm
ntlm-enabled-browsers ntlm-guest outbound passive-wan-health-measurement pcp-inbound pcp-outbound pcp-poolname per-ip-shaper permit-any-host
permit-stun-host policy-behaviour-type policy-expiry policy-expiry-date policy-expiry-date-utc policy-offload policyid poolname poolname6 port-preserve port-random
profile-group profile-protocol-options profile-type q_origin_key radius-ip-auth-bypass radius-mac-auth-bypass redirect-url replacemsg-override-group
reputation-direction reputation-direction6 rtp-addr rtp-nat schedule schedule-timeout sctp-filter-profile send-deny-packet service service-negate
session-ttl sgt skip-vrf-match srcaddr srcaddr-negate srcaddr6 srcaddr6-negate srcintf ssh-filter-profile ssh-policy-redirect ssl-ssh-profile status
tcp-mss-receiver tcp-mss-sender tcp-session-without-syn telemetry-profile timeout-send-rst tos tos-negate traffic-shaper traffic-shaper-reverse users
utm-status uuid uuid-idx videofilter-profile virtual-patch-profile vlan-cos-fwd vlan-cos-rev voip-profile vpntunnel waf-profile wanopt
wanopt-detection wanopt-passive-opt wanopt-peer wanopt-profile wccp webcache webcache-https webfilter-profile webproxy-forward-server webproxy-profile
ztna-ems-tag-negate ztna-ems-tag6-negate ztna-policy-redirect ztna-status ztna-tags-match-logic`)

// limits fills in what else limits the policy. The version is the FortiGate's.
func limits(all map[string]any, version string, out *Policy) {
	on := func(field string) bool { return all[field] == "enable" }
	services := func(kind string) (names []string) {
		if !on(kind) {
			return nil
		}
		for _, end := range []string{"-name", "-custom", "-group", "-custom-group", "-fortiguard"} {
			more := values(all[kind+end])
			names = append(names, more...)
			out.ownServices = out.ownServices || len(more) > 0 && (strings.Contains(end, "custom") || end == "-group")
		}
		more := values(all[strings.Replace(kind, "internet", "network", 1)+"-dynamic"])
		out.ownServices = out.ownServices || len(more) > 0
		return append(names, more...)
	}
	for kind, list := range map[string]*[]string{"internet-service": &out.InternetServices, "internet-service-src": &out.SourceServices} {
		if *list = services(kind); on(kind) && len(*list) == 0 {
			*list, out.unsaid = []string{rules.Unnamed}, true
		}
	}
	for _, field := range otherLimits {
		if field == "match-vip" { // a policy that blocks can leave out traffic to virtual IPs
			if out.Action == "deny" && all[field] == "disable" {
				out.OtherLimits = append(out.OtherLimits, "match-vip: disable")
			}
			continue
		}
		v, negate := values(all[field]), field+"-negate"
		switch {
		case field == "fabric-policy": // a part of its own, always sent and mostly with nothing in it
			part, _ := all[field].(map[string]any)
			for _, name := range slices.Sorted(maps.Keys(part)) {
				names := values(part[name])
				if s, _ := part[name].(string); s != "" { // also "0" or "disable" can be a name
					names = []string{s}
				}
				if (name == "from" || name == "to") && len(names) > 0 {
					v = append(v, name+" "+strings.Join(names, ", "))
				} else if filled(part[name]) {
					v, out.unsaid = append(v, name), true
				}
			}
		case field == "sgt-check" && on(field):
			v = values(all["sgt"])
			out.unsaid = out.unsaid || len(v) == 0
		case field == "tos-mask" && len(v) > 0: // the mask says which bits of tos count
			tos, sent := all["tos"].(string)
			v, negate, out.unsaid = []string{tos, "mask " + v[0]}, "tos-negate", out.unsaid || !sent || all["tos-negate"] == nil
		case strings.HasPrefix(field, "reputation-minimum") && len(v) > 0: // of the source or of the destination
			if s, _ := all[strings.Replace(field, "minimum", "direction", 1)].(string); s != "" {
				v = append(v, s)
			} else {
				out.unsaid = true
			}
		case on(field):
			v = services(field)
			if list := map[string]*[]string{"internet-service6-src": &out.from6, "internet-service6": &out.to6}[field]; list != nil {
				if *list = v; len(v) == 0 {
					*list, out.unsaid = []string{rules.Unnamed}, true
				}
			}
		}
		if len(v) > 0 {
			not := ""
			if on(negate) && !strings.HasPrefix(field, "internet-service6") { // those stand under negated
				not = "not "
			}
			out.OtherLimits = append(out.OtherLimits, field+": "+not+strings.Join(v, ", "))
		} else if filled(all[field]) {
			out.OtherLimits, out.unsaid = append(out.OtherLimits, field), out.unsaid || !on(field)
		}
	}
	if tags := len(values(all["ztna-ems-tag"])) + len(values(all["ztna-ems-tag-secondary"])) + len(values(all["ztna-ems-tag6"])); tags > 1 {
		if s, _ := all["ztna-tags-match-logic"].(string); s != "" {
			out.OtherLimits = append(out.OtherLimits, "ztna-tags-match-logic: "+s)
		} else {
			out.unsaid = true
		}
	}
	part, _ := all["fabric-policy"].(map[string]any)
	out.unsaid = out.unsaid || nameless(part["from"]) || nameless(part["to"])
	for field, v := range all {
		if (slices.Contains(otherLimits, field) || field == "sgt" || strings.HasPrefix(field, "internet-service") || strings.HasPrefix(field, "network-service")) && nameless(v) {
			out.unsaid = true
		}
	}
	for _, field := range slices.Sorted(maps.Keys(all)) {
		if !KnownPolicyField(field) && filled(all[field]) {
			out.OtherLimits, out.unsaid = append(out.OtherLimits, field), true // without the value, which could be a secret
		}
	}
	since := map[string]string{"ztna-ems-tag-negate": "7.6.1", "ztna-ems-tag6-negate": "8.0.1"} // the other fields have no such switch
	for _, field := range alsoAddresses {
		if (&entry[struct{}]{all: all}).nameless(field) {
			out.alsoUnclear = append(out.alsoUnclear, field)
		}
		if v := values(all[field]); len(v) > 0 {
			if out.alsoNames == nil {
				out.alsoNames = map[string][]string{}
			}
			out.alsoNames[field] = v
			if on(field + "-negate") {
				out.alsoNegated = append(out.alsoNegated, field)
			}
			if first := since[field+"-negate"]; first != "" && all[field+"-negate"] == nil && !before(version, first[:3], int(first[4]-'0')) {
				out.alsoUnclear, out.unsaid = append(out.alsoUnclear, field+"-negate"), true
			}
		}
	}
	if on("rtp-nat") && out.alsoNames["rtp-addr"] == nil { // for calls to which addresses?
		out.alsoUnclear = append(out.alsoUnclear, "rtp-addr")
	}
	for _, field := range []string{"srcaddr", "dstaddr", "service", "srcaddr6", "dstaddr6", "internet-service", "internet-service-src", "internet-service6", "internet-service6-src"} {
		if on(field + "-negate") {
			out.Negated, out.negatedLists = true, append(out.negatedLists, field)
		}
	}
	if before(version, "7.2", 1) { // one switch for IPv4 and IPv6, says Fortinet's command reference up to 7.2.0
		for _, field := range []string{"srcaddr", "dstaddr"} {
			if on(field + "-negate") {
				out.negatedLists = append(out.negatedLists, field+"6")
			}
		}
	}
	if on("policy-expiry") {
		out.Expires = "(date unknown)"
		if v := values(all["policy-expiry-date-utc"]); len(v) > 0 {
			if n, err := strconv.ParseInt(v[0], 10, 64); err == nil && n > 0 && n <= lastTime {
				out.ends = time.Unix(n, 0).UTC()
				out.Expires = out.ends.Format("2006-01-02 15:04:05 UTC")
			}
		}
		if v := values(all["policy-expiry-date"]); len(v) > 0 {
			out.Expires = v[0]
		}
	}
}

// values are the names in a list, or the value itself. Nothing for a field that is not set.
func values(v any) []string {
	switch x := v.(type) {
	case []any:
		var all []string
		for _, e := range x {
			if o, ok := e.(map[string]any); ok {
				for _, key := range []string{"name", "id"} {
					if s := fmt.Sprint(o[key]); o[key] != nil && s != "" {
						all = append(all, s)
						break
					}
				}
			}
		}
		return all
	case string, json.Number:
		s := fmt.Sprint(x)
		if slices.Contains([]string{"disable", "enable"}, s) || strings.Trim(strings.TrimPrefix(s, "0x"), "0") == "" { // 0 and 0x00 are not set
			return nil
		}
		return []string{s}
	}
	return nil
}

// nameless reports whether a list has an entry that values leaves out.
func nameless(v any) bool {
	list, _ := v.([]any)
	return len(values(v)) < len(list)
}

// filled reports whether a field has a value that says something.
func filled(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case []any:
		return len(x) > 0
	case map[string]any:
		for _, one := range x {
			if filled(one) {
				return true
			}
		}
		return false
	}
	return v == "enable" || len(values(v)) > 0
}

// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortios

import (
	"encoding/json"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
)

const onePolicy = "/api/v2/cmdb/firewall/policy/"

// Changeable is a FortiGate with a second key that may change its policies.
type Changeable struct {
	*Server
	Key string // the key for changes
	// Before is called ahead of each request with this key. When it returns false, the line breaks there.
	Before func(r *http.Request) bool
	// After is called when a change is done and not yet answered. When it returns false, nobody gets the answer.
	After func() bool
	// Refuse is the status that a change gets in place of being done.
	Refuse int

	mu    sync.Mutex
	Rules map[int]map[string]any
	Puts  []string // the body of each change that arrived
}

// Edit changes a policy as another admin would.
func (c *Changeable) Edit(number int, fields map[string]any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	maps.Copy(c.Rules[number], fields)
}

// Remove takes a field out of a policy, as if this version didn't have it.
func (c *Changeable) Remove(number int, field string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.Rules[number], field)
}

// Rule is a copy of a policy as it is now.
func (c *Changeable) Rule(number int) map[string]any {
	c.mu.Lock()
	defer c.mu.Unlock()
	return maps.Clone(c.Rules[number])
}

// Changes are the bodies of the changes that arrived.
func (c *Changeable) Changes() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.Puts)
}

// ServeHTTP implements http.Handler.
func (c *Changeable) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	number, one := strings.CutPrefix(r.URL.Path, onePolicy)
	if !one || r.Header.Get("Authorization") != "Bearer "+c.Key {
		c.Server.ServeHTTP(w, r)
		return
	}
	if c.Before != nil && !c.Before(r) {
		panic(http.ErrAbortHandler)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	n, _ := strconv.Atoi(number)
	rule := c.Rules[n]
	if rule == nil {
		writeStatus(w, http.StatusNotFound)
		return
	}
	switch r.Method {
	case http.MethodGet:
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"http_method": "GET", "results": []any{rule}, "vdom": r.URL.Query().Get("vdom"), "version": c.Version, "status": "success", "http_status": 200})
	case http.MethodPut:
		var fields map[string]any
		if json.NewDecoder(r.Body).Decode(&fields) != nil {
			writeStatus(w, http.StatusBadRequest)
			return
		}
		b, _ := json.Marshal(fields)
		c.Puts = append(c.Puts, string(b))
		if c.Refuse != 0 {
			writeStatus(w, c.Refuse)
			return
		}
		maps.Copy(rule, fields)
		if c.After != nil && !c.After() {
			panic(http.ErrAbortHandler)
		}
		writeStatus(w, http.StatusOK)
	default:
		writeStatus(w, http.StatusMethodNotAllowed)
	}
}

// Policy is a rule with all the fields that a FortiGate 7.4.14 sends, empty where fields doesn't say what is in them.
func Policy(fields map[string]any) map[string]any {
	all := map[string]any{}
	for _, name := range strings.Fields(policyTexts) {
		all[name] = ""
	}
	for _, name := range strings.Fields(policyNumbers) {
		all[name] = 0
	}
	for _, name := range strings.Fields(policyLists) {
		all[name] = []any{}
	}
	maps.Copy(all, fields)
	return all
}

const (
	policyNumbers = `policyid q_origin_key reputation-minimum reputation-minimum6 tcp-mss-receiver tcp-mss-sender uuid-idx vlan-cos-fwd vlan-cos-rev`
	policyLists   = `
custom-log-fields dstaddr dstaddr6 dstintf fsso-groups groups internet-service-custom internet-service-custom-group internet-service-group
internet-service-name internet-service-src-custom internet-service-src-custom-group internet-service-src-group internet-service-src-name
internet-service6-custom internet-service6-custom-group internet-service6-group internet-service6-name internet-service6-src-custom
internet-service6-src-custom-group internet-service6-src-group internet-service6-src-name network-service-dynamic network-service-src-dynamic
ntlm-enabled-browsers pcp-poolname poolname poolname6 rtp-addr service sgt src-vendor-mac srcaddr srcaddr6 srcintf users ztna-ems-tag
ztna-ems-tag-secondary ztna-geo-tag`
	//nolint:misspell // one name has the British spelling, and it is FortiOS's own
	policyTexts = `
action anti-replay application-list auth-cert auth-path auth-redirect-addr auto-asic-offload av-profile block-notification captive-portal-exempt
capture-packet casb-profile cifs-profile comments decrypted-traffic-mirror delay-tcp-npu-session diameter-filter-profile diffserv-copy
diffserv-forward diffserv-reverse diffservcode-forward diffservcode-rev disclaimer dlp-profile dnsfilter-profile dsri dstaddr-negate dstaddr6-negate
dynamic-shaping email-collect emailfilter-profile fec file-filter-profile firewall-session-dirty fixedport fsso-agent-for-ntlm geoip-anycast
geoip-match global-label http-policy-redirect icap-profile identity-based-route inbound inspection-mode internet-service internet-service-negate
internet-service-src internet-service-src-negate internet-service6 internet-service6-negate internet-service6-src internet-service6-src-negate
ip-version-type ippool ips-sensor ips-voip-filter label logtraffic logtraffic-start match-vip match-vip-only name nat nat46 nat64 natinbound natip
natoutbound ntlm ntlm-guest outbound passive-wan-health-measurement pcp-inbound pcp-outbound per-ip-shaper permit-any-host permit-stun-host
policy-behaviour-type policy-expiry policy-expiry-date-utc port-preserve profile-group profile-protocol-options profile-type radius-mac-auth-bypass
redirect-url replacemsg-override-group reputation-direction reputation-direction6 rtp-nat schedule schedule-timeout sctp-filter-profile
send-deny-packet service-negate session-ttl sgt-check srcaddr-negate srcaddr6-negate ssh-filter-profile ssh-policy-redirect ssl-ssh-profile status
tcp-session-without-syn timeout-send-rst tos tos-mask tos-negate traffic-shaper traffic-shaper-reverse utm-status uuid videofilter-profile
virtual-patch-profile vlan-filter voip-profile vpntunnel waf-profile wanopt wanopt-detection wanopt-passive-opt wanopt-peer wanopt-profile wccp
webcache webcache-https webfilter-profile webproxy-forward-server webproxy-profile ztna-device-ownership ztna-policy-redirect ztna-status
ztna-tags-match-logic`
)

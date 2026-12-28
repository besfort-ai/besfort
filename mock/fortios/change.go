// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortios

import (
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
)

const allPolicies = "/api/v2/cmdb/firewall/policy"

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
	Order []int    // the numbers of the rules as they stand in the list. Empty is by number
	Puts  []string // the body of each change that arrived, and for one without a body its method and address
	// Names are the objects that are there. A rule that names another one is refused. Empty takes everything.
	Names []string
}

// order is the list as it is now.
func (c *Changeable) order() []int {
	if c.Order == nil {
		c.Order = slices.Sorted(maps.Keys(c.Rules))
	}
	return c.Order
}

// Numbers are the rules in their order.
func (c *Changeable) Numbers() []int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.order())
}

// Move puts a rule right before another one, or for 0 at the end, as another admin would.
func (c *Changeable) Move(number, before int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.move(number, before)
}

func (c *Changeable) move(number, before int) {
	c.Order = slices.DeleteFunc(c.order(), func(n int) bool { return n == number })
	at := slices.Index(c.Order, before)
	if at < 0 {
		at = len(c.Order)
	}
	c.Order = slices.Insert(c.Order, at, number)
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
	number, one := strings.CutPrefix(r.URL.Path, allPolicies+"/")
	if !one && r.URL.Path != allPolicies || r.Header.Get("Authorization") != "Bearer "+c.Key {
		c.Server.ServeHTTP(w, r)
		return
	}
	if c.Before != nil && !c.Before(r) {
		panic(http.ErrAbortHandler)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	n, _ := strconv.Atoi(number)
	if one && c.Rules[n] == nil {
		writeStatus(w, http.StatusNotFound)
		return
	}
	q := r.URL.Query()
	if r.Method == http.MethodGet {
		var found []any
		for _, k := range c.order() {
			if !one || k == n {
				found = append(found, c.Rules[k])
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"http_method": "GET", "results": found, "vdom": q.Get("vdom"), "version": c.Version, "status": "success", "http_status": 200})
		return
	}
	var fields map[string]any
	b, _ := io.ReadAll(r.Body)
	if len(b) != 0 && json.Unmarshal(b, &fields) != nil {
		writeStatus(w, http.StatusBadRequest)
		return
	}
	if b, _ = json.Marshal(fields); fields == nil {
		q.Del("vdom")
		b = []byte(strings.TrimSpace(r.Method + " " + number + " " + q.Encode()))
	}
	c.Puts = append(c.Puts, string(b))
	if c.Refuse != 0 {
		writeStatus(w, c.Refuse)
		return
	}
	if !c.takes(n, fields) {
		sayNo(w, r.Method)
		return
	}
	for _, v := range fields {
		entries, _ := v.([]any)
		for _, one := range entries {
			if m, ok := one.(map[string]any); ok && m["name"] != nil {
				m["q_origin_key"] = m["name"] // FortiOS writes it into each entry
			}
		}
	}
	switch {
	case r.Method == http.MethodPut && one && q.Get("action") == "move":
		before, _ := strconv.Atoi(q.Get("before"))
		if after, err := strconv.Atoi(q.Get("after")); err == nil {
			before = 0
			if at := slices.Index(c.order(), after); at+1 < len(c.order()) {
				before = c.order()[at+1]
			}
		}
		if before != 0 && c.Rules[before] == nil {
			sayNo(w, r.Method)
			return
		}
		c.move(n, before)
	case r.Method == http.MethodPut && one:
		maps.Copy(c.Rules[n], fields)
	case r.Method == http.MethodDelete && one:
		c.Order = slices.DeleteFunc(c.order(), func(k int) bool { return k == n })
		delete(c.Rules, n)
	case r.Method == http.MethodPost && !one:
		c.order()
		if v, ok := fields["policyid"].(float64); ok {
			n = int(v)
		} else {
			n = slices.Max(append(slices.Collect(maps.Keys(c.Rules)), 0)) + 1
		}
		if c.Rules[n] != nil {
			sayNo(w, r.Method)
			return
		}
		fields["policyid"], fields["q_origin_key"], fields["uuid-idx"] = n, n, 1000+n
		c.Rules[n], c.Order = Policy(fields), append(c.Order, n)
	default:
		writeStatus(w, http.StatusMethodNotAllowed)
		return
	}
	if c.After != nil && !c.After() {
		panic(http.ErrAbortHandler)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"http_method": r.Method, "mkey": n, "status": "success", "http_status": 200, "vdom": r.URL.Query().Get("vdom"), "version": c.Version})
}

// takes says whether all names in a rule are there, and its own name is free.
func (c *Changeable) takes(number int, fields map[string]any) bool {
	for n, rule := range c.Rules {
		if name, _ := fields["name"].(string); name != "" && n != number && rule["name"] == name {
			return false
		}
	}
	for _, v := range fields {
		all, _ := v.([]any)
		for _, one := range all {
			m, _ := one.(map[string]any)
			if name, _ := m["name"].(string); len(c.Names) != 0 && !slices.Contains(c.Names, name) {
				return false
			}
		}
	}
	return true
}

// sayNo is the answer of FortiOS to values that it does not take.
func sayNo(w http.ResponseWriter, method string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusInternalServerError)
	_ = json.NewEncoder(w).Encode(map[string]any{"http_method": method, "status": "error", "http_status": 500, "error": -3})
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
	all["vlan-cos-fwd"], all["vlan-cos-rev"] = 255, 255 // nobody set a class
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

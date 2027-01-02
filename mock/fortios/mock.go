// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package fortios is a mock of the FortiOS REST API for tests and demos. It
// serves synthetic fixtures (see fixtures/7.4/README.md), checks the bearer
// token like a FortiGate does and refuses everything but GET.
package fortios

import (
	"crypto/subtle"
	"embed"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

//go:embed fixtures/7.4/*.json
var fixtures embed.FS

// Version and build the mock reports.
const (
	Version = "v7.4.8"
	Build   = 2795
	Serial  = "FGVMLAB000000001"
)

// fixtureFiles maps API paths to fixture files.
var fixtureFiles = map[string]string{
	"/api/v2/monitor/system/status":                 "system_status.json",
	"/api/v2/cmdb/system/interface":                 "system_interface.json",
	"/api/v2/cmdb/system/zone":                      "system_zone.json",
	"/api/v2/cmdb/system/sdwan":                     "system_sdwan.json",
	"/api/v2/cmdb/system/password-policy":           "system_password-policy.json",
	"/api/v2/cmdb/system/settings":                  "system_settings.json",
	"/api/v2/cmdb/firewall/policy":                  "firewall_policy.json",
	"/api/v2/cmdb/firewall/address":                 "firewall_address.json",
	"/api/v2/cmdb/firewall/addrgrp":                 "firewall_addrgrp.json",
	"/api/v2/cmdb/firewall/address6":                "firewall_address6.json",
	"/api/v2/cmdb/firewall/addrgrp6":                "firewall_addrgrp6.json",
	"/api/v2/cmdb/firewall.service/custom":          "firewall.service_custom.json",
	"/api/v2/cmdb/firewall.service/group":           "firewall.service_group.json",
	"/api/v2/cmdb/firewall.schedule/onetime":        "firewall.schedule_onetime.json",
	"/api/v2/cmdb/firewall.schedule/group":          "firewall.schedule_group.json",
	"/api/v2/cmdb/firewall/vip":                     "firewall_vip.json",
	"/api/v2/cmdb/firewall/vipgrp":                  "firewall_vipgrp.json",
	"/api/v2/cmdb/firewall/ippool":                  "firewall_ippool.json",
	"/api/v2/cmdb/firewall/vip6":                    "firewall_vip6.json",
	"/api/v2/cmdb/firewall/vipgrp6":                 "firewall_vipgrp6.json",
	"/api/v2/cmdb/firewall/ippool6":                 "firewall_ippool6.json",
	"/api/v2/monitor/vpn/ipsec":                     "vpn_ipsec.json",
	"/api/v2/monitor/network/arp":                   "network_arp.json",
	"/api/v2/monitor/system/dhcp":                   "system_dhcp.json",
	"/api/v2/monitor/router/lookup":                 "router_lookup.json",
	"/api/v2/monitor/license/status":                "license_status.json",
	"/api/v2/monitor/system/available-certificates": "system_available-certificates.json",

	"/api/v2/cmdb/vpn.ipsec/phase1-interface": "vpn.ipsec_phase1-interface.json",
	"/api/v2/cmdb/vpn.ipsec/phase2-interface": "vpn.ipsec_phase2-interface.json",
}

// PathPolicyHits is generated, not read from a fixture, so "last used" stays relative to now.
const PathPolicyHits = "/api/v2/monitor/firewall/policy"

// Server is the mock FortiGate.
type Server struct {
	Token string
	// Now is the mock's clock. Nil means time.Now.
	Now func() time.Time
	// Hidden paths answer 403, to test a read-only profile without monitor access.
	Hidden map[string]bool
	// Describes are descriptions of more tables, by their path, as FortiOS writes them.
	Describes map[string]string
	// NoNetwork answers like FortiOS 7.4.14 when the key's profile may not read Network: with
	// status 200, a mark on each interface and wrong values, and an SD-WAN without its lists.
	NoNetwork bool
	// Version is what the answers say. From v7.6.0 on they also have the new fields that
	// complete.go names. LeaveOut names fields that are missing in every entry of a path.
	Version  string
	LeaveOut map[string][]string

	mu      sync.Mutex
	last    map[string]whole // by their path, see whole
	results map[string]json.RawMessage
	hits    func(now time.Time) []map[string]any
	// Routes are the destinations of the questions for a route, for tests.
	Routes []string
	// Elsewhere are the addresses whose answer is about another VDOM, for tests.
	Elsewhere map[string]bool
	// Requests counts requests by method, for tests.
	Requests map[string]int

	refused int           // wrong keys since the last block
	blocked time.Time     // until then every key gets 429
	block   time.Duration // how long the last block was
}

// A FortiGate blocks the address that wrong keys come from, at first for a minute and then twice as
// long each time, until a key is right. These are its default settings. This one has one visitor.
const (
	keysUntilBlocked = 3
	firstBlock       = time.Minute
)

// New returns a mock with the lab fixtures.
func New(token string) (*Server, error) {
	s := &Server{Token: token, Version: Version, results: map[string]json.RawMessage{}, Requests: map[string]int{}, Hidden: map[string]bool{}}
	for path, file := range fixtureFiles {
		b, err := fixtures.ReadFile("fixtures/7.4/" + file)
		if err != nil {
			return nil, err
		}
		if !json.Valid(b) {
			return nil, fmt.Errorf("fixture %s is not valid JSON", file)
		}
		s.results[path] = b
	}
	for path, entries := range settingsEntries {
		s.results[path] = json.RawMessage(entries)
	}
	s.hits = labHits
	return s, nil
}

// SetResults replaces what one path answers. Used for large-config tests.
func (s *Server) SetResults(path string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.results[path] = b
	if path == PathPolicyHits {
		s.hits = nil
	}
	return nil
}

// labHits are the counters that go with the lab policies: policy 4 never
// matched, policy 7 last matched about 200 days ago.
func labHits(now time.Time) []map[string]any {
	day := int64(24 * 60 * 60)
	n := now.Unix()
	h := func(id int, hits int64, firstDaysAgo, lastDaysAgo int64) map[string]any {
		m := map[string]any{"policyid": id, "uuid": fmt.Sprintf("8f1c2d3e-%04d-51ee-0000-%012d", id, id),
			"active_sessions": 0, "bytes": hits * 1400, "packets": hits * 2, "hit_count": hits, "session_count": hits}
		if hits > 0 {
			m["first_used"] = n - firstDaysAgo*day
			m["last_used"] = n - lastDaysAgo*day
		}
		return m
	}
	return []map[string]any{
		h(0, 5120, 300, 0),
		h(1, 982311, 300, 0),
		h(2, 120443, 300, 0),
		h(3, 3021, 280, 1),
		h(4, 0, 0, 0),
		h(5, 0, 0, 0),
		h(6, 0, 0, 0),
		h(7, 88, 400, 200),
		h(9, 4411, 300, 2),
	}
}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.serve(w, r, nil) }

// serve answers a request. What live gives for a path takes the place of the fixture, and its status is 0 for a path that it
// doesn't have. lab are the entries of a fixture.
func (s *Server) serve(w http.ResponseWriter, r *http.Request, live func(r *http.Request, lab func(path string) json.RawMessage) (results json.RawMessage, status int)) {
	s.mu.Lock()
	s.Requests[r.Method]++
	s.mu.Unlock()

	if r.Method != http.MethodGet { // what a FortiGate answers when the key may only read
		writeStatus(w, http.StatusForbidden)
		return
	}
	auth := r.Header.Get("Authorization")
	tok, ok := strings.CutPrefix(auth, "Bearer ")
	right := ok && s.Token != "" && subtle.ConstantTimeCompare([]byte(tok), []byte(s.Token)) == 1
	if code := s.admit(right); code != http.StatusOK {
		writeStatus(w, code)
		return
	}
	if r.URL.Query().Has("access_token") {
		// Tokens in URLs end up in logs; the relay must never send one.
		writeStatus(w, http.StatusBadRequest)
		return
	}
	vdom := r.URL.Query().Get("vdom")
	if vdom != "" && vdom != "root" {
		writeStatus(w, http.StatusFailedDependency)
		return
	}
	if vdom == "" {
		vdom = "root"
	}
	if s.Hidden[r.URL.Path] {
		writeStatus(w, http.StatusForbidden)
		return
	}

	s.mu.Lock()
	if r.URL.Path == "/api/v2/monitor/router/lookup" {
		to := r.URL.Query().Get("destination")
		s.Routes = append(s.Routes, to)
		if _, err := netip.ParseAddr(to); err != nil {
			s.mu.Unlock()
			writeStatus(w, http.StatusBadRequest)
			return
		}
	}
	lab := func(path string) json.RawMessage {
		return s.whole(path, s.results[path])
	}
	var results any
	var now json.RawMessage
	status := 0
	if live != nil {
		now, status = live(r, lab)
	}
	if status != 0 && status != http.StatusOK {
		s.mu.Unlock()
		writeStatus(w, status)
		return
	}
	if status == http.StatusOK {
		results = now
	} else if r.URL.Path == PathPolicyHits && s.hits != nil {
		if b, err := json.Marshal(s.hits(s.now())); err == nil {
			results = complete(r.URL.Path, s.Version, b, s.LeaveOut[r.URL.Path])
		}
	} else if _, ok := s.results[r.URL.Path]; ok {
		results = lab(r.URL.Path)
	}
	s.mu.Unlock()
	if r.URL.Query().Get("action") == "schema" {
		if results = described(r.URL.Path); s.Describes[r.URL.Path] != "" {
			results = json.RawMessage(s.Describes[r.URL.Path])
		}
	}
	if raw, ok := results.(json.RawMessage); ok {
		results = onlyAsked(raw, r.URL.Query().Get("format"))
	}
	if raw, ok := results.(json.RawMessage); ok && s.NoNetwork {
		results = withoutNetwork(r.URL.Path, raw)
	}
	kind := "cmdb"
	if strings.HasPrefix(r.URL.Path, "/api/v2/monitor/") {
		kind = "monitor"
	}
	if results == nil {
		if kind == "cmdb" {
			writeStatus(w, http.StatusBadRequest)
		} else {
			writeStatus(w, http.StatusNotFound)
		}
		return
	}

	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/v2/"+kind+"/"), "/")
	env := map[string]any{
		"http_method": "GET",
		"results":     results,
		"vdom":        vdom,
		"path":        parts[0],
		"name":        strings.Join(parts[1:], "/"),
		"status":      "success",
		"serial":      Serial,
		"version":     s.Version,
		"build":       Build,
	}
	if s.Version == "" {
		delete(env, "build")
	}
	if s.Elsewhere[r.URL.Path] {
		env["vdom"] = "other"
	}
	if kind == "cmdb" {
		list := make([]json.RawMessage, 1) // stays like this for a single object
		raw, _ := results.(json.RawMessage)
		_ = json.Unmarshal(raw, &list)
		env["http_status"] = 200
		env["action"] = ""
		env["revision"] = "a1b2c3d4e5f60718293a4b5c6d7e8f90"
		env["size"] = len(list)
		env["matched_count"] = len(list)
		env["next_idx"] = max(len(list)-1, 0)
		// The policies are as many as the license allows, and all of them are in the answer.
		env["limit_reached"] = r.URL.Path == "/api/v2/cmdb/firewall/policy"
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(env)
}

func withoutNetwork(path string, raw json.RawMessage) json.RawMessage {
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return raw
	}
	switch path {
	case "/api/v2/cmdb/system/interface":
		for _, x := range v.([]any) {
			i := x.(map[string]any)
			i["allowaccess"], i["mode"], i["type"], i["vdom"], i["alias"] = "", "static", "vlan", "", ""
			i["q_limited_permission"] = true
		}
	case "/api/v2/cmdb/system/sdwan":
		o := v.(map[string]any)
		o["zone"], o["members"] = []any{}, []any{}
	}
	b, err := json.Marshal(v)
	if err != nil {
		return raw
	}
	return b
}

// admit says how the FortiGate answers a key.
func (s *Server) admit(right bool) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	switch {
	case now.Before(s.blocked):
		return http.StatusTooManyRequests
	case right:
		s.refused, s.block = 0, 0
		return http.StatusOK
	}
	if s.refused++; s.refused == keysUntilBlocked {
		s.refused, s.block = 0, max(firstBlock, 2*s.block)
		s.blocked = now.Add(s.block)
	}
	return http.StatusUnauthorized
}

func writeStatus(w http.ResponseWriter, code int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]any{"http_status": code, "status": "error"})
}

// GeneratePolicyHits builds the counters that go with GeneratePolicies. No policy was used.
func GeneratePolicyHits(n int) []map[string]any {
	out := make([]map[string]any, n)
	for i := range out {
		out[i] = map[string]any{"policyid": i + 1, "hit_count": 0, "bytes": 0}
	}
	return out
}

// GeneratePolicies builds n simple policies for large-config tests.
func GeneratePolicies(n int) []map[string]any {
	out := make([]map[string]any, 0, n)
	for i := 1; i <= n; i++ {
		out = append(out, map[string]any{
			"policyid": i, "name": fmt.Sprintf("rule-%04d", i), "status": "enable", "action": "accept",
			"srcintf": []map[string]string{{"name": "port2"}}, "dstintf": []map[string]string{{"name": "port3"}},
			"srcaddr": []map[string]string{{"name": fmt.Sprintf("host-%04d", i)}}, "dstaddr": []map[string]string{{"name": "DMZ-Fileserver"}},
			"service": []map[string]string{{"name": "HTTPS"}}, "schedule": "always", "nat": "disable",
			"logtraffic": "all", "utm-status": "disable", "comments": strings.Repeat("x", 40),
		})
	}
	return out
}

// onlyAsked leaves out all fields that the question doesn't name, as FortiOS does with format. Without it all come.
func onlyAsked(raw json.RawMessage, format string) json.RawMessage {
	var all []map[string]json.RawMessage
	if format == "" || json.Unmarshal(raw, &all) != nil {
		return raw
	}
	asked := strings.Split(format, "|")
	for _, one := range all {
		maps.DeleteFunc(one, func(name string, _ json.RawMessage) bool { return !slices.Contains(asked, name) })
	}
	out, err := json.Marshal(all)
	if err != nil {
		return raw
	}
	return out
}

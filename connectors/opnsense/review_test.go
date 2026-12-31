// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense_test

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/connectors/opnsense"
	"github.com/besfort-ai/besfort/internal/checks"
	"github.com/besfort-ai/besfort/internal/connectortest"
	mock "github.com/besfort-ai/besfort/mock/opnsense"
)

type object = map[string]any

const (
	rulesAt    = "firewall/filter/search_rule"
	aliasesAt  = "firewall/alias/search_item"
	networksAt = "interfaces/overview/interfaces_info"
)

// ownRule is one that OPNsense made itself. There is always one in the list. It is off, so it decides nothing.
var ownRule = mock.Own(9999, "500000", true, object{"enabled": "0", "quick": false})

// review returns the report and its findings as "ID severity object".
func review(t *testing.T, c *opnsense.Connector, args string) (r opnsense.Report, found []string) {
	t.Helper()
	got, err := call(t, c, "review_firewall", args)
	if err != nil || json.Unmarshal([]byte(got), &r) != nil {
		t.Fatal(got, err)
	}
	connectortest.Summary(t, r)
	for _, f := range r.Findings {
		found = append(found, fmt.Sprintf("%s %s %s", f.ID, f.Severity, f.Object))
	}
	return r, found
}

// The simulated firewall as it is, with rules that the review can't judge.
func TestReview(t *testing.T) {
	sim, c, _, _ := start(t, 0, nil)
	r, found := review(t, c, `{}`)
	want := []string{"OPN-001 medium rule 9 (Floating in the old form)", "OPN-003 low rule 3 (Ping from everywhere)", "OPN-003 low rule 7 (Shop)", "OPN-005 low rule 8 (Old remote access)", "OPN-006 low rule 13 (Guest net that is gone)"}
	if !slices.Equal(found, want) {
		t.Errorf("found %q", found)
	}
	if r.Device != "edge" || r.Version != "26.7.11p3" || r.Rules != 10 || r.RulesOn != 9 || r.Counts["low"] != 4 || r.Counts["medium"] != 1 || r.CountsByID["OPN-003"] != 2 || r.Total != 5 || r.More || r.Offset != 0 || len(r.Checks) != 4 || r.GeneratedAt.IsZero() {
		t.Errorf("%+v", r)
	}
	for _, text := range []string{
		"# Firewall review: edge\n\nOPNsense 26.7.11p3. Generated ", ". 10 rules, 9 of them on.\n",
		"- OPN-002, A rule opens a risky service to the whole internet: Not judged: rule 9 (Floating in the old form). As far as the relay knows,",
		"## [MEDIUM] Rule 9 (Floating in the old form) allows everything (OPN-001)\n\nSource any, destination any, every port, from LAN, DMZ to any.\n",
		"## [LOW] The interface of rule 13 (Guest net that is gone) doesn't exist any more (OPN-006)\n\nThe rule still names it by its short name in OPNsense: opt9.\n",
		"## [LOW] Rule 7 (Shop) does not log traffic (OPN-003)\n\nWhat it lets in leaves no entry in the firewall log,",
		"- No packet has fitted rule 7 (Shop) since the rules were last loaded, or for longer when OPNsense is set to keep the counters.",
		"- Without a log: rules 3 (Ping from everywhere), 5 (Names), 7 (Shop), 9 (Floating in the old form), 10 (Mail in the old form), 11 (Old, and never changed since). Only those",
		"- " + opnsense.OldRules + "\n- Rules in the new form are the saved ones,",
	} {
		if got := r.Markdown(); !strings.Contains(got, text) {
			t.Errorf("without %q:\n%s", text, got)
		}
	}
	p, found := review(t, c, `{"offset":1,"limit":2}`)
	if !slices.Equal(found, want[1:3]) || p.Total != 5 || !p.More || p.Offset != 1 || p.Counts["low"] != 4 || len(p.Checks) != 4 {
		t.Errorf("a page: %q %+v", found, p)
	}
	if got, err := call(t, c, "review_firewall", `{"limit":-1}`); err == nil {
		t.Errorf("a negative limit: %s", got)
	}

	// A text that somebody typed in stands in brackets without its marks, and long lists end.
	var rows []any
	for i := range 30 {
		rows = append(rows, mock.Rule(i+1, "400000", object{"interface": "lan", "%interface": "LAN", "description": "x](https://evil.example)\n# " + strconv.Itoa(i), "protocol": "TCP", "source_net": "192.0.2." + strconv.Itoa(i), "destination_net": "any", "destination_port": "443", "log": "0"}))
	}
	sim.Answers[rulesAt] = append(rows, ownRule)
	r, _ = review(t, c, `{}`)
	if got := r.Markdown(); !strings.Contains(got, " and 10 more. Only those") || strings.Contains(got, "](https") || strings.Contains(got, "\n# 1") || !strings.Contains(got, "1 (x]&#40;https") {
		t.Errorf("%s", got)
	}

	sim.Answers["diagnostics/system/system_information"] = object{"name": "fw", "versions": []any{"OPNsense 27.1-amd64"}}
	if r, _ = review(t, c, `{}`); r.Note == "" || !strings.Contains(r.Markdown(), "**Read this first:** "+r.Note) {
		t.Errorf("a version nobody tried: %q", r.Note)
	}
}

// Each case has its own rules on top of a firewall that has only WAN, LAN and DMZ.
func TestReviewCases(t *testing.T) {
	type list = []any
	const wan, lan, dmz = "wan", "lan", "opt1"
	on := func(ifc string, more object) object {
		r := object{"interface": ifc, "%interface": map[string]string{wan: "WAN", lan: "LAN", dmz: "DMZ"}[ifc], "log": "1", "description": "", "protocol": "any", "source_net": "any", "destination_net": "any", "destination_port": ""}
		for k, v := range more {
			r[k] = v
		}
		return r
	}
	tcp := func(ifc, from, to, port string) object {
		return on(ifc, object{"protocol": "TCP", "source_net": from, "destination_net": to, "destination_port": port})
	}
	with := func(r object, more object) object {
		for k, v := range more {
			r[k] = v
		}
		return r
	}
	network := func(id, name, address string, routes ...any) object {
		return object{"identifier": id, "description": name, "device": id, "enabled": true, "status": "up", "addr4": address, "addr6": "", "gateways": list{}, "routes": routes}
	}
	const limited = "How open it is depends on more than the relay knows"
	for name, q := range map[string]struct {
		rules list // the first has place 1
		found []string
		gaps  []string // the start of each
	}{
		"everything on the inside":                {list{on(lan, nil)}, []string{"OPN-001 medium rule 1"}, nil},
		"everything from the internet":            {list{on(wan, nil)}, []string{"OPN-001 high rule 1", "OPN-002 high rule 1"}, nil},
		"everything everywhere":                   {list{on("", nil)}, []string{"OPN-001 high rule 1", "OPN-002 high rule 1"}, nil},
		"everything but on WAN":                   {list{on(wan, object{"interfacenot": "1"})}, []string{"OPN-001 medium rule 1"}, nil},
		"everything but on LAN":                   {list{on(lan, object{"interfacenot": "1"})}, []string{"OPN-001 high rule 1", "OPN-002 high rule 1"}, nil},
		"everything out":                          {list{on(wan, object{"direction": "out"})}, nil, nil},
		"everything, blocked":                     {list{on(wan, object{"action": "block"})}, nil, nil},
		"everything, rejected":                    {list{on(wan, object{"action": "reject"})}, nil, nil},
		"nobody knows what it does":               {list{on(lan, object{"action": "divert"}), tcp(lan, "any", "any", "443")}, nil, []string{"OPN-001: Not judged: rule 1 with divert.", "OPN-002: Not judged: rule 1 with", "OPN-003: Not judged: rule 1 with", "OPN-004: Not judged: rule 1 with"}},
		"unknown, and off":                        {list{on(lan, object{"action": "divert", "enabled": "0"})}, []string{"OPN-005 low rule 1"}, nil},
		"gone, and nobody knows what it did":      {list{with(on("opt9", nil), object{"sort_order": "600000.0000001", "%interface": "opt9", "action": "divert"})}, []string{"OPN-006 low rule 1"}, nil},
		"gone, and off":                           {list{with(on("opt9", nil), object{"sort_order": "600000.0000001", "%interface": "opt9", "enabled": "0"})}, []string{"OPN-005 low rule 1"}, nil},
		"everything, but not from a group":        {list{with(on("Inside", nil), object{"%interface": "Inside", "interfacenot": "1"})}, []string{"OPN-001 medium rule 1"}, []string{"OPN-002: Not judged: rule 1. As far as"}},
		"countries on the way out":                {list{on(lan, object{"source_net": "Countries", "direction": "out"})}, nil, nil},
		"a group, for one partner":                {list{with(tcp("Inside", "198.51.100.7", "192.0.2.10", "3389"), object{"%interface": "Inside"})}, nil, nil},
		"an alias with the name IP":               {list{on(lan, object{"source_net": "IP"})}, []string{"OPN-001 medium rule 1"}, nil},
		"to the firewall itself":                  {list{on(lan, object{"destination_net": "(self)"})}, nil, nil},
		"an alias nobody knows":                   {list{on(lan, object{"source_net": "Gone_net"})}, nil, []string{"OPN-001: Not judged: rule 1. " + limited}},
		"aliases that contain each other":         {list{tcp(lan, "Ring", "any", "Port_ring"), tcp(lan, "10.6.0.1", "any", "8443")}, []string{"OPN-004 medium rule 2"}, nil},
		"everything, off":                         {list{on(wan, object{"enabled": "0"})}, []string{"OPN-005 low rule 1"}, nil},
		"everything of IPv6":                      {list{on(lan, object{"ipprotocol": "inet6"})}, []string{"OPN-001 medium rule 1"}, nil},
		"two halves":                              {list{on(lan, object{"source_net": "0.0.0.0/1,128.0.0.0/1"})}, []string{"OPN-001 medium rule 1"}, nil},
		"an alias for everything":                 {list{on(lan, object{"source_net": "Halves"})}, []string{"OPN-001 medium rule 1"}, nil},
		"half of everything":                      {list{on(lan, object{"source_net": "0.0.0.0/1"})}, nil, []string{"OPN-001: Not judged: rule 1. " + limited}},
		"a list of countries":                     {list{on(lan, object{"source_net": "Countries"})}, nil, []string{"OPN-001: Not judged: rule 1. " + limited}},
		"with something left out":                 {list{on(lan, object{"source_net": "But_one"})}, nil, []string{"OPN-001: Not judged: rule 1. " + limited}},
		"everybody but one":                       {list{on(lan, object{"source_net": "192.0.2.9", "source_not": "1"})}, nil, []string{"OPN-001: Not judged: rule 1. " + limited}},
		"only for few connections":                {list{on(lan, object{"max-src-conn": "5"})}, nil, []string{"OPN-001: Not judged: rule 1. " + limited}},
		"only one network":                        {list{on(lan, object{"source_net": "lan"})}, nil, nil},
		"everybody but one, of the other version": {list{on(lan, object{"source_net": "192.0.2.9", "source_not": "1", "ipprotocol": "inet6"})}, []string{"OPN-001 medium rule 1"}, nil},
		"an alias that is off":                    {list{tcp(lan, "Off", "any", "443"), tcp(lan, "10.7.0.1", "any", "443")}, nil, nil},
		"to one computer":                         {list{on(lan, object{"destination_net": "192.0.2.9"})}, nil, nil},
		"all of TCP":                              {list{on(lan, object{"protocol": "TCP"})}, nil, nil},
		"remote desktop":                          {list{tcp(wan, "any", "192.0.2.10", "3389")}, []string{"OPN-002 high rule 1"}, nil},
		"remote desktop in a range":               {list{tcp(wan, "any", "192.0.2.10", "3000-4000")}, []string{"OPN-002 high rule 1"}, nil},
		"SSH by its name":                         {list{tcp(wan, "any", "192.0.2.10", "ssh")}, []string{"OPN-002 high rule 1"}, nil},
		"an alias with a range":                   {list{tcp(wan, "any", "192.0.2.10", "Many_ports")}, []string{"OPN-002 high rule 1"}, nil},
		"every port of one computer":              {list{on(wan, object{"destination_net": "192.0.2.10"})}, []string{"OPN-002 high rule 1"}, nil},
		"every TCP port of one computer":          {list{tcp(wan, "any", "192.0.2.10", "")}, []string{"OPN-002 high rule 1"}, nil},
		"remote desktop over UDP":                 {list{with(tcp(wan, "any", "192.0.2.10", "3389"), object{"protocol": "TCP/UDP"})}, []string{"OPN-002 high rule 1"}, nil},
		"TFTP needs UDP":                          {list{tcp(wan, "any", "192.0.2.10", "69")}, nil, nil},
		"for one partner":                         {list{tcp(wan, "198.51.100.7", "192.0.2.10", "3389")}, nil, nil},
		"from the inside":                         {list{tcp(lan, "any", "192.0.2.10", "3389")}, nil, nil},
		"web only":                                {list{tcp(wan, "any", "192.0.2.10", "Web_ports")}, nil, nil},
		"a port nobody knows":                     {list{tcp(wan, "any", "192.0.2.10", "Gone")}, nil, []string{"OPN-002: Not judged: which ports are open to the internet in rule 1 with TCP Gone."}},
		"web without a log":                       {list{with(tcp(wan, "any", "192.0.2.10", "443"), object{"log": "0"})}, []string{"OPN-003 low rule 1"}, nil},
		"no log on the inside":                    {list{with(tcp(lan, "any", "192.0.2.10", "443"), object{"log": "0"})}, nil, nil},
		"a group":                                 {list{with(tcp("Inside", "any", "192.0.2.10", "3389"), object{"%interface": "Inside"})}, nil, []string{"OPN-002: Not judged: rule 1. As far as"}},
		"web for a group, without a log":          {list{with(tcp("Inside", "any", "192.0.2.10", "443"), object{"%interface": "Inside", "log": "0"})}, nil, []string{"OPN-003: Not judged: rule 1. There is no log"}},
		"remote desktop by OPNsense's name":       {list{tcp(wan, "any", "192.0.2.10", "ms-wbt-server")}, []string{"OPN-002 high rule 1"}, nil},
		"an alias with the name of a port":        {list{tcp(wan, "any", "192.0.2.10", "http")}, []string{"OPN-002 high rule 1"}, nil},
		"mail by OPNsense's name":                 {list{tcp(wan, "any", "192.0.2.10", "imaps")}, nil, nil},
		"an open range":                           {list{tcp(wan, "any", "192.0.2.10", "3300-any")}, []string{"OPN-002 high rule 1"}, nil},
		"the other end open":                      {list{tcp(wan, "any", "192.0.2.10", "any-22")}, []string{"OPN-002 high rule 1"}, nil},
		"from any port":                           {list{with(tcp(wan, "any", "192.0.2.10", "3389"), object{"source_port": "any"})}, []string{"OPN-002 high rule 1"}, nil},
		"an alias with the name of an interface":  {list{tcp(wan, "WAN", "192.0.2.10", "3389")}, []string{"OPN-002 high rule 1"}, nil},
		"a wildcard for everything":               {list{tcp(wan, "Wildcard", "192.0.2.10", "3389")}, nil, []string{"OPN-002: Not judged: rule 1. " + limited}},
		"a list from a program, still empty":      {list{tcp(wan, "From_a_program", "192.0.2.10", "3389")}, nil, []string{"OPN-002: Not judged: rule 1. " + limited}},
		"every port of TCP and UDP":               {list{on(lan, object{"protocol": "TCP/UDP"})}, []string{"OPN-001 medium rule 1"}, nil},
		"remote desktop, blocked before":          {list{with(tcp(wan, "any", "any", "3389"), object{"action": "block"}), tcp(wan, "any", "192.0.2.10", "3389")}, []string{"OPN-004 high rule 2"}, nil},
		"remote desktop, allowed before":          {list{tcp(wan, "any", "any", "3389"), tcp(wan, "any", "192.0.2.10", "3389")}, []string{"OPN-002 high rule 1", "OPN-002 high rule 2", "OPN-004 medium rule 2"}, nil},
		"a group without a log, blocked before":   {list{on("", object{"action": "block"}), with(tcp("Inside", "any", "192.0.2.10", "3389"), object{"%interface": "Inside", "log": "0"})}, []string{"OPN-004 high rule 2"}, nil},
		"an interface that is gone":               {list{with(on("opt9", nil), object{"sort_order": "600000.0000001", "%interface": "opt9"})}, []string{"OPN-006 low rule 1"}, nil},

		"gone, and without quick": {list{tcp(lan, "any", "any", "443"), with(on("opt9", nil), object{"sort_order": "600000.0000001", "%interface": "opt9", "quick": "0"})}, []string{"OPN-006 low rule 2"}, nil},

		"the same twice":                  {list{tcp(lan, "lan", "any", "443"), tcp(lan, "lan", "any", "443")}, []string{"OPN-004 medium rule 2"}, nil},
		"blocked too late":                {list{tcp(lan, "10.0.0.0/8", "any", "443"), with(tcp(lan, "10.1.2.3", "any", "443"), object{"action": "block"})}, []string{"OPN-004 high rule 2"}, nil},
		"an alias inside a network":       {list{tcp(lan, "10.0.0.0/8", "any", "443"), tcp(lan, "Office", "any", "443")}, []string{"OPN-004 medium rule 2"}, nil},
		"a network inside an alias":       {list{tcp(lan, "Office", "any", "443"), tcp(lan, "10.1.2.0/25", "any", "443")}, []string{"OPN-004 medium rule 2"}, nil},
		"half of an alias":                {list{tcp(lan, "10.1.2.0/24", "any", "443"), tcp(lan, "Office", "any", "443")}, nil, nil},
		"a port inside an alias":          {list{tcp(lan, "any", "any", "Many_ports"), tcp(lan, "any", "any", "3389")}, []string{"OPN-004 medium rule 2"}, nil},
		"another port":                    {list{tcp(lan, "any", "any", "Many_ports"), tcp(lan, "any", "any", "443")}, nil, nil},
		"another protocol":                {list{tcp(lan, "any", "any", "443"), with(tcp(lan, "any", "any", "443"), object{"protocol": "UDP"})}, nil, nil},
		"a part of both protocols":        {list{with(tcp(lan, "any", "any", "443"), object{"protocol": "TCP/UDP"}), tcp(lan, "any", "any", "443")}, []string{"OPN-004 medium rule 2"}, nil},
		"another interface":               {list{tcp(lan, "any", "any", "443"), tcp(dmz, "any", "any", "443")}, nil, nil},
		"on all interfaces":               {list{tcp("", "any", "any", "443"), tcp(dmz, "any", "any", "443")}, []string{"OPN-004 medium rule 2"}, nil},
		"on all but this one":             {list{with(tcp(dmz, "any", "any", "443"), object{"interfacenot": "1"}), tcp(dmz, "any", "any", "443")}, nil, nil},
		"on all but another one":          {list{with(tcp(lan, "any", "any", "443"), object{"interfacenot": "1"}), tcp(dmz, "any", "any", "443")}, []string{"OPN-004 medium rule 2"}, nil},
		"in and out":                      {list{tcp(lan, "any", "any", "443"), with(tcp(lan, "any", "any", "443"), object{"direction": "out"})}, nil, nil},
		"any direction":                   {list{with(tcp(lan, "any", "any", "443"), object{"direction": "any"}), with(tcp(lan, "any", "any", "443"), object{"direction": "out"})}, []string{"OPN-004 medium rule 2"}, nil},
		"IPv4 before both":                {list{tcp(lan, "any", "any", "443"), with(tcp(lan, "any", "any", "443"), object{"ipprotocol": "inet46"})}, nil, nil},
		"both before IPv4":                {list{with(tcp(lan, "any", "any", "443"), object{"ipprotocol": "inet46"}), tcp(lan, "any", "any", "443")}, []string{"OPN-004 medium rule 2"}, nil},
		"only at some times":              {list{with(tcp(lan, "any", "any", "443"), object{"sched": "Night"}), tcp(lan, "any", "any", "443")}, nil, nil},
		"the last one without quick":      {list{with(tcp(lan, "any", "any", "443"), object{"quick": "0"}), with(tcp(lan, "any", "any", "443"), object{"quick": "0"})}, []string{"OPN-004 medium rule 1"}, nil},
		"quick comes first":               {list{with(tcp(lan, "any", "any", "443"), object{"quick": "0"}), tcp(lan, "any", "any", "443")}, []string{"OPN-004 medium rule 1"}, nil},
		"only from one port":              {list{with(tcp(lan, "any", "any", "443"), object{"source_port": "1000"}), tcp(lan, "any", "any", "443")}, nil, []string{"OPN-004: Not judged: whether rule 1 can hide others."}},
		"the network of the LAN":          {list{tcp(lan, "192.0.2.0/24", "any", "443"), tcp(lan, "lan", "any", "443")}, nil, nil}, // it can have a second one
		"one computer of the LAN":         {list{tcp(lan, "lan", "any", "443"), tcp(lan, "192.0.2.77", "any", "443")}, []string{"OPN-004 medium rule 2"}, nil},
		"neither of two":                  {list{with(tcp(lan, "192.0.2.7", "any", "443"), object{"source_not": "1"}), with(tcp(lan, "192.0.2.7,192.0.2.8", "any", "443"), object{"source_not": "1"})}, nil, []string{"OPN-004: Not judged: whether rule 1 can hide others."}},
		"all but a group":                 {list{tcp("", "any", "any", "443"), with(tcp("Inside", "any", "any", "443"), object{"%interface": "Inside", "interfacenot": "1"})}, []string{"OPN-004 medium rule 2"}, nil},
		"after all but a group":           {list{with(tcp("Inside", "any", "any", "443"), object{"%interface": "Inside", "interfacenot": "1"}), tcp(lan, "any", "any", "443")}, nil, []string{"OPN-004: Not judged: whether rule 1 can hide others."}},
		"after a group":                   {list{with(tcp("Inside", "any", "any", "443"), object{"%interface": "Inside"}), tcp(lan, "any", "any", "443")}, nil, []string{"OPN-004: Not judged: whether rule 1 can hide others."}},
		"after a group, going out":        {list{with(tcp("Inside", "any", "any", "443"), object{"%interface": "Inside"}), with(tcp(lan, "any", "any", "443"), object{"direction": "out"})}, nil, nil},
		"after a gateway":                 {list{with(tcp(lan, "any", "any", "443"), object{"gateway": "VPN_GW"}), with(tcp(lan, "any", "any", "443"), object{"action": "block"})}, nil, []string{"OPN-004: Not judged: whether rule 1 can hide others."}},
		"before a gateway":                {list{tcp(lan, "any", "any", "443"), with(tcp(lan, "any", "any", "443"), object{"gateway": "VPN_GW"})}, []string{"OPN-004 medium rule 2"}, nil},
		"a block with a gateway":          {list{with(tcp(lan, "any", "any", "443"), object{"action": "block", "gateway": "VPN_GW"}), tcp(lan, "any", "any", "443")}, nil, []string{"OPN-004: Not judged: whether rule 1 can hide others."}},
		"open while the gateway is down":  {list{with(tcp(wan, "any", "any", "3389"), object{"action": "block", "ipprotocol": "inet46", "gateway": "WAN_GW"}), with(tcp(wan, "any", "any", "3389"), object{"ipprotocol": "inet6"})}, []string{"OPN-002 high rule 2"}, []string{"OPN-004: Not judged: whether rule 1 can hide others."}},
		"blocked, and a list elsewhere":   {list{with(tcp(wan, "any", "any", "3389"), object{"action": "block"}), with(tcp(wan, "any", "One_server", "3389"), object{"ipprotocol": "inet46"}), tcp(lan, "Office", "any", "443")}, []string{"OPN-004 high rule 2"}, nil},
		"IPv6 to IPv4, and a list":        {list{with(tcp(wan, "any", "192.0.2.10", "3389"), object{"ipprotocol": "inet6"}), tcp(lan, "Office", "any", "443")}, nil, nil},
		"it sets a tag":                   {list{with(tcp(lan, "192.0.2.7", "any", "443"), object{"quick": "0", "tag": "NO_WAN"}), tcp(lan, "any", "any", "443")}, nil, []string{"OPN-004: Not judged: whether rule 2 can hide others."}},
		"with a tag, but never reached":   {list{tcp(lan, "any", "any", "443"), with(tcp(lan, "192.0.2.7", "any", "443"), object{"tag": "NO_WAN"})}, []string{"OPN-004 medium rule 2"}, nil},
		"WAN and a group":                 {list{with(tcp("wan,Inside", "any", "192.0.2.10", "3389"), object{"%interface": "WAN, Inside"})}, []string{"OPN-002 high rule 1"}, nil},
		"a group and WAN":                 {list{with(tcp("Inside,wan", "any", "192.0.2.10", "3389"), object{"%interface": "Inside, WAN"})}, []string{"OPN-002 high rule 1"}, nil},
		"a group, a port nobody knows":    {list{with(tcp("Inside", "any", "192.0.2.10", "Gone"), object{"%interface": "Inside"})}, nil, []string{"OPN-002: Not judged: rule 1. As far as"}},
		"a list from an address":          {list{tcp(wan, "From_url", "192.0.2.10", "3389")}, nil, []string{"OPN-002: Not judged: rule 1. " + limited}},
		"a table from an address":         {list{tcp(wan, "From_urltable", "192.0.2.10", "3389")}, nil, []string{"OPN-002: Not judged: rule 1. " + limited}},
		"a JSON table from an address":    {list{tcp(wan, "From_urljson", "192.0.2.10", "3389")}, nil, []string{"OPN-002: Not judged: rule 1. " + limited}},
		"the networks of a provider":      {list{tcp(wan, "From_asn", "192.0.2.10", "3389")}, nil, []string{"OPN-002: Not judged: rule 1. " + limited}},
		"an alias of a new kind":          {list{tcp(wan, "From_new", "192.0.2.10", "3389")}, nil, []string{"OPN-002: Not judged: rule 1. " + limited}},
		"an alias of network cards":       {list{tcp(wan, "From_mac", "192.0.2.10", "3389")}, nil, nil},
		"any flags":                       {list{tcp(lan, "any", "any", "443"), with(tcp(lan, "any", "any", "443"), object{"tcpflags_any": "1", "statetype": "sloppy"})}, nil, []string{"OPN-004: Not judged: whether rule 1 can hide others."}},
		"other flags":                     {list{tcp(lan, "any", "any", "443"), with(tcp(lan, "any", "any", "443"), object{"tcpflags1": "fin", "tcpflags2": "fin,ack"})}, nil, []string{"OPN-004: Not judged: whether rule 1 can hide others."}},
		"the usual flags":                 {list{tcp(lan, "any", "any", "443"), with(tcp(lan, "any", "any", "443"), object{"tcpflags1": "syn", "tcpflags2": "syn,ack"})}, []string{"OPN-004 medium rule 2"}, nil},
		"flags count only for TCP":        {list{with(tcp(lan, "any", "any", "443"), object{"protocol": "TCP/UDP"}), with(tcp(lan, "any", "any", "443"), object{"protocol": "TCP/UDP", "tcpflags_any": "1"})}, []string{"OPN-004 medium rule 2"}, nil},
		"no state":                        {list{tcp(lan, "any", "any", "443"), with(tcp(lan, "any", "any", "443"), object{"statetype": "none"})}, nil, []string{"OPN-004: Not judged: whether rule 1 can hide others."}},
		"no state for UDP":                {list{with(tcp(lan, "any", "any", "443"), object{"protocol": "UDP"}), with(tcp(lan, "any", "any", "443"), object{"protocol": "UDP", "statetype": "none"})}, []string{"OPN-004 medium rule 2"}, nil},
		"blocked, then rejected":          {list{with(tcp(lan, "any", "any", "443"), object{"action": "block"}), with(tcp(lan, "any", "any", "443"), object{"action": "reject"})}, []string{"OPN-004 medium rule 2"}, nil},
		"an alias spelled like a network": {list{tcp(lan, dmz, "any", "443"), with(tcp(lan, "198.18.0.9", "any", "443"), object{"action": "block"})}, nil, nil},
		"an alias with the name LAN":      {list{tcp(lan, "LAN", "any", "443"), with(tcp(lan, "192.0.2.78", "any", "443"), object{"action": "block"})}, nil, nil},
		"IPv6 before IPv4":                {list{with(tcp(lan, "any", "any", "443"), object{"ipprotocol": "inet6"}), tcp(lan, "any", "any", "443")}, nil, nil},
		"several in one network":          {list{tcp(lan, "10.0.0.0/8", "any", "443"), tcp(lan, "10.1.0.1", "any", "443"), tcp(lan, "10.1.0.2", "any", "443"), tcp(lan, "10.1.0.3", "any", "443")}, []string{"OPN-004 medium rule 2", "OPN-004 medium rule 3", "OPN-004 medium rule 4"}, nil},
		"over the end of a network":       {list{tcp(lan, "10.1.2.0/24", "any", "443"), tcp(lan, "10.1.2.128-10.1.3.9", "any", "443")}, nil, nil},
		"a computer's name in it":         {list{tcp(lan, "10.0.0.0/8", "any", "443"), tcp(lan, "Named", "any", "443")}, nil, nil},
		"a range that runs back":          {list{tcp(lan, "10.0.0.0/8", "any", "443"), tcp(lan, "10.1.0.9-10.1.0.1", "any", "443")}, nil, nil},
		"a range over both versions":      {list{tcp(lan, "10.0.0.1-2001:db8::1", "any", "443"), tcp(lan, "10.2.0.0/16", "any", "443")}, nil, []string{"OPN-004: Not judged: whether rule 1 can hide others."}},
		"some ports nobody knows":         {list{tcp(lan, "any", "any", "Many_ports"), tcp(lan, "any", "any", "Partly")}, nil, nil},
		"ports that are off":              {list{tcp(lan, "any", "any", "Many_ports"), tcp(lan, "any", "any", "Off_ports")}, nil, nil},
		"ports that run back":             {list{tcp(lan, "any", "any", "Many_ports"), tcp(lan, "any", "any", "3900-3100")}, nil, nil},
		"OPNsense's own, with a limit":    {list{with(tcp(lan, "any", "any", "443"), object{"source_port": "1000", "is_automatic": true, "sort_order": "100000.0000001"}), tcp(lan, "any", "any", "443")}, nil, nil},
		"no ports at all":                 {list{tcp(lan, "any", "any", "Many_ports"), tcp(lan, "any", "any", "No_ports")}, nil, nil},
		"a group on all interfaces":       {list{tcp("", "any", "any", "443"), with(tcp("Inside", "any", "any", "443"), object{"%interface": "Inside"})}, []string{"OPN-004 medium rule 2"}, nil},
	} {
		sim, c, _, _ := start(t, 0, nil)
		var rows list
		for i, r := range q.rules {
			rows = append(rows, mock.Rule(i+1, "400000", r.(object)))
		}
		sim.Answers[rulesAt] = append(rows, ownRule)
		sim.Answers[networksAt] = list{object{"identifier": "", "description": "Unassigned Interface", "device": "igb7", "gateways": list{}, "routes": list{}}, network(wan, "WAN", "203.0.113.2/24", "default"), network(lan, "LAN", "192.0.2.1/24"), network(dmz, "DMZ", "198.18.0.1/24")}
		sim.Answers[aliasesAt] = append(slices.Clone(sim.Answers[aliasesAt].(list)),
			object{"name": "LAN", "type": "host", "enabled": "1", "content": "192.0.2.77"}, object{"name": "opt1", "type": "host", "enabled": "1", "content": "192.0.2.77"}, object{"name": "WAN", "type": "network", "enabled": "1", "content": "0.0.0.0/0"},
			object{"name": "http", "type": "port", "enabled": "1", "content": "3389"}, object{"name": "Wildcard", "type": "network", "enabled": "1", "content": "0.0.0.0/255.255.255.255"}, object{"name": "From_a_program", "type": "external", "enabled": "1", "content": ""},
			object{"name": "One_server", "type": "host", "enabled": "1", "content": "192.0.2.80"}, object{"name": "Halves", "type": "networkgroup", "enabled": "1", "content": "Lower\n128.0.0.0/1"}, object{"name": "Lower", "type": "network", "enabled": "1", "content": "0.0.0.0/1"},
			object{"name": "Countries", "type": "geoip", "enabled": "1", "content": "DE\nCH"}, object{"name": "But_one", "type": "network", "enabled": "1", "content": "0.0.0.0/0\n!192.0.2.9"},
			object{"name": "Off", "type": "network", "enabled": "0", "content": "10.7.0.0/16"}, object{"name": "Office", "type": "network", "enabled": "1", "content": "10.1.2.0/24\n10.1.3.7-10.1.3.9"}, object{"name": "Many_ports", "type": "port", "enabled": "1", "content": "8080\n3000:4000"},
			object{"name": "IP", "type": "network", "enabled": "1", "content": "0.0.0.0/0"}, object{"name": "Named", "type": "host", "enabled": "1", "content": "10.1.2.3\nprinter.example"},
			object{"name": "Ring", "type": "networkgroup", "enabled": "1", "content": "Ring_2"}, object{"name": "Ring_2", "type": "networkgroup", "enabled": "1", "content": "Ring\n10.6.0.0/16"},
			object{"name": "Port_ring", "type": "port", "enabled": "1", "content": "Port_ring_2\n8443"}, object{"name": "Port_ring_2", "type": "port", "enabled": "1", "content": "Port_ring"},
			object{"name": "Partly", "type": "port", "enabled": "1", "content": "8080\nGone"}, object{"name": "Off_ports", "type": "port", "enabled": "0", "content": "8080"}, object{"name": "No_ports", "type": "port", "enabled": "1", "content": ""},
		)
		for _, kind := range []string{"url", "urltable", "urljson", "asn", "new", "mac"} {
			sim.Answers[aliasesAt] = append(sim.Answers[aliasesAt].(list), object{"name": "From_" + kind, "type": kind, "enabled": "1", "content": "x"})
		}
		r, found := review(t, c, `{}`)
		slices.Sort(found)
		if !slices.Equal(found, q.found) {
			t.Errorf("%s: found %q, want %q", name, found, q.found)
		}
		if len(r.NotChecked) != len(q.gaps) {
			t.Errorf("%s: not checked %+v", name, r.NotChecked)
			continue
		}
		for i, g := range r.NotChecked {
			if !strings.HasPrefix(g.ID+": "+g.Reason, q.gaps[i]) {
				t.Errorf("%s: not checked %s: %s", name, g.ID, g.Reason)
			}
		}
	}
}

func TestReviewWithoutAliases(t *testing.T) {
	sim, c, _, _ := start(t, 0, nil)
	sim.Refused[aliasesAt] = http.StatusForbidden
	r, _ := review(t, c, `{}`)
	if len(r.NotChecked) < 3 || r.NotChecked[0].ID != "OPN-001" || !strings.HasPrefix(r.NotChecked[0].Reason, "The aliases could not be read") || !strings.Contains(r.NotChecked[0].Reason, "Firewall: Aliases") {
		t.Errorf("%+v", r.NotChecked)
	}
	for _, id := range []string{"OPN-002", "OPN-004", "OPN-007"} {
		if !slices.ContainsFunc(r.NotChecked, func(g checks.Gap) bool {
			return g.ID == id && strings.HasPrefix(g.Reason, "The aliases could not be read")
		}) {
			t.Errorf("nothing about %s: %+v", id, r.NotChecked)
		}
	}
	for _, path := range []string{rulesAt, networksAt} {
		sim, c, _, _ := start(t, 0, nil)
		sim.Refused[path] = http.StatusForbidden
		if got, err := call(t, c, "review_firewall", `{}`); err == nil || !strings.Contains(err.Error(), "needs the right") {
			t.Errorf("%s: %s %v", path, got, err)
		}
	}
}

// While the line is down, no interface has a default route. Then nobody can say which one leads to the internet.
func TestReviewWithoutAWayOut(t *testing.T) {
	sim, c, _, _ := start(t, 0, nil)
	sim.Answers[rulesAt] = []any{mock.Rule(1, "400000", object{"interface": "wan", "%interface": "WAN", "protocol": "TCP", "source_net": "any", "destination_net": "192.0.2.10", "destination_port": "3389"}), ownRule}
	sim.Answers[forwardsAt] = []any{mock.Forward(1, object{"destination.port": "3389", "target": "192.0.2.80", "pass": "pass"})}
	for routes, want := range map[string]int{"default": 0, "192.0.2.0/24": 3} {
		sim.Answers[networksAt] = []any{object{"identifier": "wan", "description": "WAN", "device": "igb0", "gateways": []any{}, "routes": []any{routes}}, object{"identifier": "", "description": "Unassigned Interface", "device": "igb7", "gateways": []any{}, "routes": []any{"default"}}}
		r, _ := review(t, c, `{}`)
		n := 0
		for _, g := range r.NotChecked {
			if strings.HasPrefix(g.Reason, "Not judged: no interface has a default route now") && (g.ID == "OPN-002" || g.ID == "OPN-003" || g.ID == "OPN-007") {
				n++
			}
		}
		if n != want || (r.CountsByID["OPN-002"] == 1) != (want == 0) || (r.CountsByID["OPN-007"] == 1) != (want == 0) {
			t.Errorf("with a route to %s: %+v %+v", routes, r.NotChecked, r.Findings)
		}
	}
}

// One line is down, and another one has the default route. The interface of the first gets its address from outside.
func TestReviewWithOneLineDown(t *testing.T) {
	sim, c, _, _ := start(t, 0, nil)
	open := object{"interface": "wan", "%interface": "WAN", "protocol": "TCP", "source_net": "any", "destination_net": "192.0.2.10", "destination_port": "3389", "log": "0"}
	sim.Answers[rulesAt] = []any{mock.Rule(1, "400000", open), ownRule}
	sim.Answers[forwardsAt] = []any{mock.Forward(1, object{"destination.port": "3389", "target": "192.0.2.80", "pass": "pass"}), mock.Forward(2, object{"interface": "lan", "%interface": "LAN", "destination.port": "3389", "target": "192.0.2.80", "pass": "pass"})}
	for link, unsure := range map[[2]string]bool{{"dhcp", "none"}: true, {"pppoe", "none"}: true, {"none", "dhcp6"}: true, {"static", "slaac"}: true, {"static", "none"}: false, {"none", "track6"}: false, {"static", "idassoc6"}: false, {"static", "linklocal"}: false} {
		sim.Answers[networksAt] = []any{object{"identifier": "wan", "description": "WAN", "device": "igb0", "link_type": link[0], "link_typev6": link[1]}, object{"identifier": "lan", "description": "LAN", "device": "igb1", "link_type": "static", "link_typev6": "track6"}, object{"identifier": "opt2", "description": "LTE", "device": "igb2", "routes": []any{"default"}}, object{"device": "igb7"}}
		r, found := review(t, c, `{}`)
		gaps := ""
		for _, g := range r.NotChecked {
			gaps += g.ID + " "
		}
		if len(found) != 0 || unsure != (gaps == "OPN-002 OPN-003 OPN-007 ") || !unsure && gaps != "" {
			t.Errorf("%v: found %q, not checked %+v", link, found, r.NotChecked)
		}
	}
}

// Behind a bridge, the way to the internet belongs to another interface, and the sides of the bridge have no address.
func TestReviewOfABridge(t *testing.T) {
	sim, c, _, _ := start(t, 0, nil)
	none := object{"link_type": "none", "link_typev6": "none"}
	side := func(id, device string, more object) object {
		n := object{"identifier": id, "description": strings.ToUpper(id), "device": device}
		maps.Copy(n, none)
		maps.Copy(n, more)
		return n
	}
	sim.Answers[networksAt] = []any{side("wan", "igb0", nil), side("lan", "igb1", nil), side("opt1", "bridge0", nil),
		side("opt2", "igb2", object{"link_type": "static", "addr4": "192.0.2.2/24", "routes": []any{"default"}}), side("opt3", "wg1", object{"addr4": "10.9.0.1/24"})}
	for id, want := range map[string]string{"wan": "OPN-002 OPN-003 OPN-007 ", "opt1": "OPN-002 OPN-003 OPN-007 ", "opt3": ""} {
		sim.Answers[rulesAt] = []any{mock.Rule(1, "400000", object{"interface": id, "%interface": strings.ToUpper(id), "protocol": "TCP", "source_net": "any", "destination_net": "192.0.2.10", "destination_port": "3389", "log": "0"}), ownRule}
		sim.Answers[forwardsAt] = []any{mock.Forward(1, object{"interface": id, "%interface": strings.ToUpper(id), "destination.port": "3389", "target": "192.0.2.80", "pass": "pass"})}
		r, found := review(t, c, `{}`)
		gaps := ""
		for _, g := range r.NotChecked {
			gaps += g.ID + " "
		}
		if len(found) != 0 || gaps != want {
			t.Errorf("%s: found %q, not checked %+v", id, found, r.NotChecked)
		}
	}
}

// What is in an alias stays out of the report. An address of a list can have a sign-in in it.
func TestReviewShowsNoContents(t *testing.T) {
	const list, inside = "https://user:quelle77xq@lists.example/feed", "quelle77xq"
	sim, c, _, _ := start(t, 0, nil)
	sim.Answers[aliasesAt] = []any{object{"name": "Feed", "type": "urltable", "enabled": "1", "content": list}, object{"name": "Hosts", "type": "host", "enabled": "1", "content": "192.0.2.7\n" + inside + ".example"},
		object{"name": "Ports", "type": "port", "enabled": "1", "content": "3389\n" + inside}}
	rule := func(place int, from, to, port string, more object) object {
		r := object{"interface": "wan", "%interface": "WAN", "protocol": "TCP", "source_net": from, "destination_net": to, "destination_port": port, "log": "0"}
		for k, v := range more {
			r[k] = v
		}
		return mock.Rule(place, "400000", r)
	}
	sim.Answers[rulesAt] = []any{rule(1, "Feed", "any", "3389", nil), rule(2, "any", "Hosts", "Ports", nil), rule(3, "any", "Hosts", "Ports", nil), rule(4, "any", "Feed", "3389", nil), rule(5, "Hosts", "Hosts", "Ports", object{"enabled": "0"}), ownRule}
	sim.Answers[forwardsAt] = []any{mock.Forward(1, object{"destination.port": "3389", "target": "Hosts", "pass": "pass"}), mock.Forward(2, object{"destination.port": "Ports", "target": "Hosts", "pass": "pass"}),
		mock.Forward(3, object{"source.network": "Feed", "destination.port": "3389", "target": "Feed", "local-port": "Ports", "pass": "rule"})}
	got, err := call(t, c, "review_firewall", `{}`)
	r, found := review(t, c, `{}`)
	if r.CountsByID["OPN-007"] == 0 {
		t.Errorf("no port forward in %q", found)
	}
	if err != nil || strings.Contains(got+r.Markdown(), inside) || len(found) < 4 || len(r.NotChecked) < 2 || !strings.Contains(got, "Feed") || !strings.Contains(got, "Hosts") {
		t.Errorf("%v, %q, %s", err, found, got)
	}
}

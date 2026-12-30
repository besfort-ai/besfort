// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense

import (
	"encoding/csv"
	"fmt"
	"io"
	"maps"
	"slices"
)

const (
	sourceAt = "firewall/source_nat/search_rule"
	exportAt = "firewall/source_nat/download_rules"
)

// SourceRule is a Source NAT rule that somebody made, for all traffic that goes out over WAN.
// https://github.com/opnsense/core/blob/26.7.11/src/opnsense/mvc/app/models/OPNsense/Firewall/Filter.xml
func SourceRule(n int, fields map[string]any) map[string]any {
	r := object{"uuid": fmt.Sprintf("00000000-0000-4000-a000-%012d", n), "enabled": "1", "nonat": "0", "nosync": "0", "sequence": fmt.Sprint(n), "sort_order": fmt.Sprintf("400000.0%06d", n), "prio_group": "400000",
		"interface": "wan", "%interface": "WAN", "ipprotocol": "inet", "%ipprotocol": "IPv4", "protocol": "any", "%protocol": "any", "source_net": "any", "source_not": "0", "source_port": "", "destination_net": "any", "destination_not": "0",
		"destination_port": "", "target": "", "target_port": "", "poolopts": "", "poolopts_sourcehashkey": "", "staticnatport": "0", "log": "0", "categories": "", "tag": "", "tagged": "", "endpoint-independent": "0",
		"description": "Made up", "audit": "", "category_colors": list{}}
	maps.Copy(r, fields)
	return r
}

// sourceRules is the list of the page Source NAT.
// https://github.com/opnsense/core/blob/26.7.11/src/opnsense/mvc/app/controllers/OPNsense/Firewall/Api/SourceNatController.php
func (s *Server) sourceRules() list {
	all := list{}
	if s.SourceMode == "hybrid" || s.SourceMode == "advanced" {
		for _, r := range s.SourceRules {
			all = append(all, r)
		}
	}
	if s.SourceMode == "" || s.SourceMode == "hybrid" {
		all = append(all, object{"uuid": "automatic_wan", "enabled": "1", "sequence": "2", "interface": "wan", "%interface": "WAN", "ipprotocol": "inet", "%ipprotocol": "IPv4", "protocol": "any", "source_net": "lan,127.0.0.0/8",
			"staticnatport": "0", "description": "Auto created rule", "is_automatic": true, "sort_order": "500000.0000002", "prio_group": "500000", "category_colors": list{}})
	}
	return all
}

// sourceFields are the columns of the export, which has the rules that somebody made in every mode.
var sourceFields = []string{"enabled", "nonat", "nosync", "sequence", "interface", "ipprotocol", "protocol", "source_net", "source_not", "source_port", "destination_net", "destination_not", "destination_port",
	"target", "target_port", "poolopts", "poolopts_sourcehashkey", "staticnatport", "log", "categories", "tag", "tagged", "endpoint-independent", "description"}

func (s *Server) export(w io.Writer) {
	if len(s.SourceRules) == 0 {
		return // not even the names of the columns
	}
	out := csv.NewWriter(w)
	out.Comma = ';'
	_ = out.Write(append([]string{"@uuid"}, sourceFields...))
	for _, r := range s.SourceRules {
		line := []string{fmt.Sprint(r["uuid"])}
		for _, name := range sourceFields {
			line = append(line, fmt.Sprint(r[name]))
		}
		_ = out.Write(line)
	}
	out.Flush()
}

// sourceUses says whether a Source NAT rule uses an alias, in the fields that OPNsense 26.7.11 looks at.
// https://github.com/opnsense/core/blob/26.7.11/src/opnsense/mvc/app/models/OPNsense/Firewall/Alias.php
func (s *Server) sourceUses(alias string) bool {
	return slices.ContainsFunc(s.SourceRules, func(r map[string]any) bool {
		return slices.ContainsFunc([]string{"source_net", "source_port", "destination_net", "destination_port", "target"}, func(k string) bool { return r[k] == alias })
	})
}

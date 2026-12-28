// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense

import (
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/besfort-ai/relay/internal/change"
)

// versionText also takes a hotfix, as in 26.7.11p3.
var versionText = regexp.MustCompile(`^26\.7\.([0-9]{1,3})([p_][0-9]+)?$`)

// changes says whether the relay changes rules on this version: 26.7 from 26.7.11 on.
func changes(version string) bool {
	m := versionText.FindStringSubmatch(version)
	if m == nil {
		return false
	}
	patch, err := strconv.Atoi(m[1])
	return err == nil && patch >= 11
}

// texts are the fields of a rule in OPNsense 26.7.11.
// https://github.com/opnsense/core/blob/26.7.11/src/opnsense/mvc/app/models/OPNsense/Firewall/Filter.xml
const texts = `
uuid enabled statetype state-policy sequence sort_order prio_group action quick interfacenot interface received-on-not received-on direction
ipprotocol protocol icmptype icmp6type source_net source_not source_port destination_net destination_not destination_port divert-to gateway replyto
disablereplyto log allowopts nosync nopfsync statetimeout udp-first udp-multiple udp-single max-src-nodes max-src-states max-src-conn max
max-src-conn-rate max-src-conn-rates max-pkt-rate-number max-pkt-rate-seconds overload adaptivestart adaptiveend prio set-prio set-prio-low tag tagged
tcpflags1 tcpflags2 tcpflags_any categories sched tos shaper1 shaper2 description audit`

// aliasFields have the beginning of what is in an alias, and that can be the sign-in of a web page.
var aliasFields = []string{"alias_meta_source_net", "alias_meta_source_port", "alias_meta_destination_net", "alias_meta_destination_port"}

var ruleFields = change.NewFields(map[string]string{change.Text: texts, change.List: "category_colors"}, func(name string) string {
	field, shown := strings.CutPrefix(name, "%")
	switch {
	case shown && slices.Contains(strings.Fields(texts), field): // what the page of OPNsense shows for a value
		return change.Text
	case slices.Contains(counters, name): // only in a rule that is in use
		return change.Number
	case slices.Contains(aliasFields, name):
		return change.List
	}
	return ""
})

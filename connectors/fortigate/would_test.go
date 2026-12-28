// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate_test

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/besfort-ai/relay/connectors/fortigate"
	answers "github.com/besfort-ai/relay/internal/rules"
	"github.com/besfort-ai/relay/mock/fortios"
)

// The answer comes from the list that the caller gives, and not from the rules on the device.
func TestWouldAllow(t *testing.T) {
	conn, _ := branch(t, `"dstaddr":[{"name":"Printer"}],"srcaddr":[{"name":"PC"}]`)
	c, err := conn.Device("")
	if err != nil {
		t.Fatal(err)
	}
	rule := func(id int, action, to string) map[string]any {
		return fortios.Policy(map[string]any{"policyid": id, "name": "x", "status": "enable", "action": action, "srcintf": names("sales"), "dstintf": names("print"), "srcaddr": names("PC"), "dstaddr": names(to), "service": names("ALL"), "schedule": "always",
			"srcaddr-negate": "disable", "dstaddr-negate": "disable", "service-negate": "disable", "internet-service": "disable", "internet-service-src": "disable"})
	}
	ask := fortigate.TrafficArgs{SourceIP: "10.0.10.5", DestinationIP: "10.0.40.11", Port: 8443, From: "sales", To: "print"}
	for name, x := range map[string]struct {
		list []map[string]any
		want answers.Answer
		by   []int
	}{
		"one that allows":       {[]map[string]any{rule(7, "accept", "Printer")}, answers.Yes, []int{7}},
		"behind one that stops": {[]map[string]any{rule(8, "deny", "Printer"), rule(7, "accept", "Printer")}, answers.No, nil},
		"before one that stops": {[]map[string]any{rule(7, "accept", "Printer"), rule(8, "deny", "Printer")}, answers.Yes, []int{7}},
		"for something else":    {[]map[string]any{rule(8, "deny", "PC"), rule(7, "accept", "Printer")}, answers.Yes, []int{7}},
	} {
		b, _ := json.Marshal(x.list)
		var list []map[string]any
		if err := json.Unmarshal(b, &list); err != nil {
			t.Fatal(err)
		}
		if got, by, err := c.WouldAllow(t.Context(), ask, list, "v7.4.14"); err != nil || got != x.want || !slices.Equal(by, x.by) {
			t.Errorf("%s: %v by %v, %v, want %v by %v", name, got, by, err, x.want, x.by)
		}
	}
}

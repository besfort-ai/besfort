// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/connectors/fortigate"
)

// A backup of a newer version gives the same findings and the same gaps as the FortiGate itself, also when a
// policy has one of the new limits. Each one is once as FortiOS writes it into a file, and once as it sends it.
func TestNewerBackupLikeTheDevice(t *testing.T) {
	t.Parallel()
	const lists = `"srcintf":[{"name":"port1"}],"dstintf":[{"name":"port2"}],"srcaddr":[{"name":"all"}],"dstaddr":[{"name":"all"}],"service":[{"name":"ALL"}],"schedule":"always","action":"accept","logtraffic":"all"`
	const text = `config firewall policy
    edit 1
        set name "one"
        set srcintf "port1"
        set dstintf "port2"
        set action accept
        set srcaddr "all"
        set dstaddr "all"
        set schedule "always"
        set service "ALL"
        set logtraffic all
%
    next
end
`
	for _, version := range []string{"7.6.0", "7.6.8", "8.0.0", "8.0.3"} {
		for name, x := range map[string]struct{ sent, written string }{
			"nothing new":             {`"nat":"disable"`, ``},
			"a tag for IPv6":          {`"ztna-status":"enable","ztna-ems-tag6":[{"name":"T6"}]`, "set ztna-status enable\nset ztna-ems-tag6 \"T6\""},
			"everything but a tag":    {`"ztna-status":"enable","ztna-ems-tag":[{"name":"T"}],"ztna-ems-tag-negate":"enable"`, "set ztna-status enable\nset ztna-ems-tag \"T\"\nset ztna-ems-tag-negate enable"},
			"a destination":           {`"ztna-destination":[{"name":"D"}]`, `set ztna-destination "D"`},
			"a destination named 0":   {`"ztna-destination":[{"name":"0"}]`, `set ztna-destination "0"`},
			"a part with disable":     {`"fabric-policy":{"from":"","to":"disable"}`, "config fabric-policy\nset to \"disable\"\nend"},
			"part of the fabric":      {`"fabric-policy":{"from":"A","to":"B"}`, "config fabric-policy\nset from \"A\"\nset to \"B\"\nend"},
			"an empty part":           {`"fabric-policy":{"from":"","to":""}`, "config fabric-policy\nend"},
			"a FortiGuard service":    {`"internet-service":"enable","internet-service-fortiguard":[{"name":"F"}],"dstaddr":[],"service":[]`, "set internet-service enable\nset internet-service-fortiguard \"F\"\nunset dstaddr\nunset service"},
			"own tags":                {`"custom-tags":[{"name":"mine"}]`, `set custom-tags "mine"`},
			"an object of the fabric": {`"fabric-object":"enable"`, `set fabric-object enable`},
			"a profile for LLMs":      {`"llm-profile":"L","utm-status":"enable"`, "set llm-profile \"L\"\nset utm-status enable"},
		} {
			conn, m := lab(t, time.Now())
			m.Version = "v" + version
			if err := m.SetResults(fortigate.PathPolicies, raw(`{"policyid":1,"name":"one","status":"enable",`+lists+`,`+x.sent+`}`)); err != nil {
				t.Fatal(err)
			}
			d, _ := conn.Device("")
			live, err := conn.Review(t.Context(), d)
			if err != nil {
				t.Fatal(err)
			}
			file := labBackup(t)
			file = strings.Replace(file[:strings.LastIndex(file, "config firewall policy\n")], "7.4.14", version, 1) + strings.Replace(text, "%", x.written, 1)
			rep, err := reviewBackup(t, file)
			if err != nil {
				t.Errorf("%s, %s: %v", version, name, err)
				continue
			}
			say := func(r *fortigate.Report) string {
				var out []any
				for _, f := range r.Findings {
					if f.ID != "FGT-007" && f.ID != "FGT-008" {
						out = append(out, f)
					}
				}
				for _, g := range r.NotChecked {
					if g.ID != "FGT-007" && g.ID != "FGT-008" {
						out = append(out, g)
					}
				}
				all, _ := json.MarshalIndent(out, "", " ")
				return string(all)
			}
			if a, b := say(rep), say(live); a != b {
				t.Errorf("%s, %s\nfrom the backup:\n%s\nfrom the device:\n%s", version, name, a, b)
			}
			if !strings.Contains(rep.VersionNote, "This FortiGate has") {
				t.Errorf("%s: %q", version, rep.VersionNote)
			}
		}
	}
}

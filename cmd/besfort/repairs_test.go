//go:build !windows

// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/internal/devicetls"
	"github.com/besfort-ai/besfort/mock/fortios"
	mock "github.com/besfort-ai/besfort/mock/opnsense"
)

type repairable struct {
	ID       string          `json:"id"`
	Object   string          `json:"object"`
	Change   json.RawMessage `json:"prepare_change"`
	Question string          `json:"question"`
}

func reviewed(t *testing.T, ask func(who, tool, args string, only []string) (bool, string), device string) []repairable {
	t.Helper()
	failed, text := ask("u1", "review_firewall", fmt.Sprintf(`{"device":%q}`, device), nil)
	var r struct{ Findings []repairable }
	if err := json.NewDecoder(strings.NewReader(text)).Decode(&r); failed || err != nil || len(r.Findings) == 0 {
		t.Fatalf("%v %s", err, text)
	}
	return r.Findings
}

// repairAll makes each change just as its finding has it, one after the other, and looks whether the finding is gone. It returns
// what it made, and the questions that are left.
func repairAll(t *testing.T, cfg, device string, word func(id string) string) (made map[string]string, questions map[string]string) {
	t.Helper()
	ask := serverAsks(t, cfg)
	made, questions = map[string]string{}, map[string]string{}
	all := reviewed(t, ask, device)
	for range 20 {
		i := slices.IndexFunc(all, func(f repairable) bool { return f.Change != nil })
		if i < 0 {
			for _, f := range all {
				if f.Question != "" {
					questions[f.ID+" "+f.Object] = f.Question
				}
			}
			return made, questions
		}
		f := all[i]
		if f.Question != "" {
			t.Errorf("%s has a change and a question", f.ID)
		}
		failed, text := ask("u1", "prepare_change", string(f.Change), nil)
		var a changeAnswer
		if err := json.NewDecoder(strings.NewReader(text)).Decode(&a); failed || err != nil || len(a.Steps) != 1 { // the relay can say more behind it
			t.Fatalf("%s %s: %v %s", f.ID, f.Change, err, text)
		}
		if code, out := approve(cfg, word(a.Steps[0].ID)+"\n", a.Change); code != 0 || strings.Contains(string(f.Change), `"finding"`) && !strings.Contains(out, "gone? yes") {
			t.Fatalf("%s: %d %s", f.ID, code, out)
		}
		if all = reviewed(t, ask, device); slices.ContainsFunc(all, func(o repairable) bool { return o.ID == f.ID && o.Object == f.Object }) {
			t.Fatalf("%s about %s is still there after %s", f.ID, f.Object, f.Change)
		}
		made[f.ID+" "+f.Object] = string(f.Change)
	}
	t.Fatal("the changes don't end")
	return nil, nil
}

func same(t *testing.T, got, want map[string]string) {
	t.Helper()
	for k, v := range want { // an answer has its fields in the order of the alphabet
		var all any
		if err := json.Unmarshal([]byte(v), &all); err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(all)
		want[k] = string(b)
	}
	for _, k := range slices.Sorted(maps.Keys(want)) {
		if got[k] != want[k] {
			t.Errorf("%s:\n%s\nin place of\n%s", k, got[k], want[k])
		}
	}
	for k, v := range got {
		if _, ok := want[k]; !ok {
			t.Errorf("not expected: %s: %s", k, v)
		}
	}
}

func named(names ...string) (all []any) {
	for _, n := range names {
		all = append(all, map[string]any{"name": n, "q_origin_key": n})
	}
	return all
}

// policy is one that logs everything. more replaces its fields.
func policy(n int, name, from, to, source, destination, service string, more map[string]any) map[string]any {
	p := fortios.Policy(map[string]any{"policyid": n, "name": name, "status": "enable", "action": "accept", "logtraffic": "all", "schedule": "always",
		"utm-status": "disable", "ssl-ssh-profile": "no-inspection", "inspection-mode": "flow", "nat": "disable", "profile-type": "single",
		"srcintf": named(from), "dstintf": named(to), "srcaddr": named(source), "dstaddr": named(destination), "service": named(service)})
	maps.Copy(p, more)
	return p
}

func repairableFortiGate(t *testing.T) (cfg string, fgt *fortios.Changeable) {
	t.Helper()
	typedByPerson(t)
	cfg, fgt, _ = changeable(t)
	ips := map[string]any{"utm-status": "enable", "ips-sensor": "protect_http_server", "av-profile": "default"}
	web := map[string]any{"utm-status": "enable", "webfilter-profile": "monitor-all", "ips-sensor": "default", "ssl-ssh-profile": "certificate-inspection"}
	fgt.Rules = map[int]map[string]any{
		10: policy(10, "No log", "port2", "port3", "LAN-Subnet", "DMZ-Fileserver", "SMB", map[string]any{"logtraffic": "disable"}),
		11: policy(11, "Off", "port2", "port3", "all", "all", "ALL", map[string]any{"status": "disable"}),
		12: policy(12, "Over", "port2", "port3", "all", "DMZ-Fileserver", "HTTP", map[string]any{"policy-expiry": "enable", "policy-expiry-date-utc": "1700000000"}),
		13: policy(13, "Wide", "port2", "port3", "LAN-Subnet", "DMZ-Fileserver", "ALL", nil),
		14: policy(14, "Hidden, the same", "port2", "port3", "LAN-Subnet", "DMZ-Fileserver", "HTTPS", map[string]any{"comments": "another comment"}),
		15: policy(15, "Hidden, with NAT", "port2", "port3", "LAN-Subnet", "DMZ-Fileserver", "SSH", map[string]any{"nat": "enable"}),
		16: policy(16, "Shop", "port1", "port2", "all", "RDP-Server", "HTTPS", ips),
		17: policy(17, "Portal", "port1", "port3", "all", "DMZ-Fileserver", "HTTPS", nil),
		18: policy(18, "Mail", "port1", "port3", "all", "DMZ-Fileserver", "SMTP", nil),
		19: policy(19, "Remote desktop", "port1", "port2", "all", "RDP-Server", "RDP", nil),
		20: policy(20, "Office web", "port2", "port1", "LAN-Subnet", "all", "HTTPS", web),
		21: policy(21, "Guest web", "port3", "port1", "all", "all", "HTTPS", nil),
	}
	return cfg, fgt
}

func TestRepairAFortiGate(t *testing.T) {
	cfg, fgt := repairableFortiGate(t)
	made, questions := repairAll(t, cfg, "edge", func(id string) string { return id })
	edit := func(id int, fields string) string {
		return fmt.Sprintf(`{"device":"edge","steps":[{"action":"edit","object":"rule","id":"%d","fields":%s}]}`, id, fields)
	}
	gone := func(id int) string {
		return fmt.Sprintf(`{"device":"edge","steps":[{"action":"delete","object":"rule","id":"%d"}]}`, id)
	}
	same(t, made, map[string]string{
		"FGT-004 policy 10 (No log)":           edit(10, `{"logging":["all"]}`),
		"FGT-009 policy 11 (Off)":              gone(11),
		"FGT-009 policy 12 (Over)":             gone(12),
		"FGT-006 policy 14 (Hidden, the same)": gone(14),
		"FGT-011 policy 17 (Portal)":           edit(17, `{"antivirus":["default"],"ips":["protect_http_server"],"security_profiles":["yes"]}`),
		"FGT-005 policy 21 (Guest web)":        edit(21, `{"ips":["default"],"security_profiles":["yes"],"ssl_inspection":["certificate-inspection"],"web_filter":["monitor-all"]}`),
	})
	var ids []string
	for k, q := range questions {
		if !strings.HasSuffix(q, "?") {
			t.Errorf("%s: %s", k, q)
		}
		ids = append(ids, strings.Join(strings.Fields(k)[:3], " "))
	}
	slices.Sort(ids)
	if want := []string{"FGT-003 policy 19", "FGT-006 policy 15", "FGT-011 policy 18"}; !slices.Equal(ids, want) {
		t.Errorf("the questions are about %q", ids)
	}
	if fgt.Rule(14) != nil || fgt.Rule(15) == nil {
		t.Error("the wrong rule is gone")
	}
}

// Nothing is proposed for a device that nobody may change, also not when changes are on for another one.
func TestNoRepairWithoutChanges(t *testing.T) {
	cfg, fgt := repairableFortiGate(t)
	none := func(device string) {
		t.Helper()
		_, text := serverAsks(t, cfg)("u1", "review_firewall", fmt.Sprintf(`{"device":%q}`, device), nil)
		if !strings.Contains(text, "FGT-009") || strings.Contains(text, `"prepare_change"`) || strings.Contains(text, `"question"`) {
			t.Errorf("%s: %s", device, text)
		}
	}
	none("other")
	if err := os.Remove(filepath.Join(filepath.Dir(cfg), "changes.json")); err != nil {
		t.Fatal(err)
	}
	none("edge")
	if len(fgt.Changes()) != 0 {
		t.Errorf("the relay sent %q", fgt.Changes())
	}
}

// With this setting, names of the device stay in the relay, and prepare_change takes no profile.
func TestNoProfileWhenNamesAreHidden(t *testing.T) {
	cfg, _ := repairableFortiGate(t)
	b, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	b = []byte(strings.Replace(string(b), `"name":"edge",`, `"name":"edge","hide_users_and_public_addresses":true,`, 1))
	if err := os.WriteFile(cfg, b, 0o600); err != nil {
		t.Fatal(err)
	}
	made, questions := repairAll(t, cfg, "edge", func(id string) string { return id })
	if len(made) != 4 {
		t.Errorf("made %q", made)
	}
	for k := range maps.Keys(questions) {
		if strings.Contains(k, "FGT-011") || strings.Contains(k, "FGT-005") {
			t.Errorf("a question about a profile: %s", k)
		}
	}
}

func TestRepairAnOPNsense(t *testing.T) {
	typedByPerson(t)
	asService(t)
	fw := &mock.Changeable{Server: mock.New("read-secret", 0), Key: "change-key", Secret: "change-secret"}
	fw.Exact = true
	id := func(n int) string { return fmt.Sprintf("7a%06d-0000-4000-8000-000000000901", n) }
	add := func(n int, fields map[string]any) {
		all := map[string]any{"uuid": id(n), "interface": "opt1", "%interface": "DMZ", "protocol": "TCP", "%protocol": "TCP", "log": "1"}
		maps.Copy(all, fields)
		fw.Answers["firewall/filter/search_rule"] = append(fw.Answers["firewall/filter/search_rule"].([]any), mock.Rule(900+n, "400000", all))
	}
	wan := map[string]any{"interface": "wan", "%interface": "WAN"}
	with := func(a, b map[string]any) map[string]any { c := maps.Clone(a); maps.Copy(c, b); return c }
	add(1, with(wan, map[string]any{"destination_net": "192.0.2.10", "destination_port": "8080", "log": "0", "description": "Shop without a log"}))
	add(2, map[string]any{"enabled": "0", "destination_net": "192.0.2.20", "destination_port": "8080", "description": "Off"})
	add(3, map[string]any{"destination_net": "192.0.2.0/24", "description": "Wide"})
	add(4, map[string]any{"destination_net": "192.0.2.30", "destination_port": "8080", "description": "Hidden, the same"})
	add(5, map[string]any{"destination_net": "192.0.2.31", "action": "block", "%action": "Block", "description": "Hidden, the opposite"})
	add(6, map[string]any{"destination_net": "192.0.2.32", "shaper1": "slow", "description": "Hidden, with a shaper"})
	fw.Edit("00000000-0000-4000-8000-000000000031", map[string]any{"log": "1"}) // its ports are those of the relay itself
	add(7, with(wan, map[string]any{"destination_net": "192.0.2.10", "destination_port": "3389", "description": "Remote desktop"}))
	fw.Apply()
	ts := httptest.NewTLSServer(fw)
	t.Cleanup(ts.Close)
	sum := sha256.Sum256(ts.Certificate().Raw)
	t.Setenv("OPN_READ", "read-secret")
	t.Setenv("OPN_CHANGE", "change-secret")
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.json")
	for name, text := range map[string]string{
		"config.json":  fmt.Sprintf(`{"opnsense":[{"name":"fw","url":%q,"user":%q,"credential":"env:OPN_READ","pin_sha256":%q}]}`, ts.URL, mock.Key, devicetls.FormatPin(sum[:])),
		"changes.json": `{"opnsense":[{"name":"fw","user":"change-key","credential":"env:OPN_CHANGE"}]}`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	made, questions := repairAll(t, cfg, "fw", func(id string) string { return id[:8] })
	got := map[string]string{}
	for k, v := range made {
		_, name, _ := strings.Cut(k, "(")
		got[k[:7]+" "+strings.TrimSuffix(name, ")")] = v
	}
	gone := func(id, check string) string {
		return fmt.Sprintf(`{"device":"fw","steps":[{"action":"delete","object":"rule","id":%q}],"finding":%q}`, id, check)
	}
	same(t, got, map[string]string{
		"OPN-003 Shop without a log":   fmt.Sprintf(`{"device":"fw","steps":[{"action":"edit","object":"rule","id":%q,"fields":{"logging":["all"]}}],"finding":"OPN-003"}`, id(1)),
		"OPN-003 Ping from everywhere": `{"device":"fw","steps":[{"action":"edit","object":"rule","id":"00000000-0000-4000-8000-000000000010","fields":{"logging":["all"]}}],"finding":"OPN-003"}`,
		"OPN-005 Off":                  gone(id(2), "OPN-005"),
		"OPN-005 Old remote access":    gone("00000000-0000-4000-8000-000000000032", "OPN-005"),
		"OPN-004 Hidden, the same":     gone(id(4), "OPN-004"),
	})
	for _, part := range []string{"Hidden, the opposite", "Hidden, with a shaper", "Remote desktop", "Guest net that is gone"} {
		if !slices.ContainsFunc(slices.Collect(maps.Keys(questions)), func(k string) bool { return strings.Contains(k, part) }) {
			t.Errorf("no question about %s in %q", part, questions)
		}
	}
	if fw.Rule(id(4)) != nil || fw.Rule(id(5)) == nil {
		t.Error("the wrong rule is gone")
	}
}

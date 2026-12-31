// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"context"
	"encoding/json"
	"maps"
	"testing"

	"github.com/besfort-ai/besfort/internal/checks"
	"github.com/besfort-ai/besfort/mock/fortios"
)

type raw = map[string]any

// proposed is what the review puts into the finding of this check about policy 1.
func proposed(t *testing.T, check string, fromBackup bool, policies ...raw) (fields, question string) {
	t.Helper()
	var all []entry[rawPolicy]
	for i, more := range policies {
		name := func(n string) []any { return []any{raw{"name": n}} }
		p := fortios.Policy(raw{"policyid": i + 1, "status": "enable", "action": "accept", "logtraffic": "all", "schedule": "always", "utm-status": "disable",
			"ssl-ssh-profile": "no-inspection", "inspection-mode": "flow", "nat": "disable", "profile-type": "single",
			"srcintf": name("lan"), "dstintf": name("wan"), "srcaddr": name("all"), "dstaddr": name("all"), "service": name("HTTPS")})
		maps.Copy(p, more)
		maps.DeleteFunc(p, func(_ string, v any) bool { return v == nil }) // the FortiGate leaves it out
		for _, field := range []string{"srcintf", "dstintf", "srcaddr", "dstaddr", "service"} {
			if s, ok := p[field].(string); ok {
				p[field] = name(s)
			}
		}
		b, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		var e entry[rawPolicy]
		if err := json.Unmarshal(b, &e); err != nil {
			t.Fatal(err)
		}
		all = append(all, e)
	}
	in := ReviewInput{Device: "fw", FromBackup: fromBackup, Policies: policiesOf(all, "v7.4.14"),
		Interfaces: []Interface{{Name: "wan", Role: "wan"}, {Name: "lan", Role: "lan"}, {Name: "dmz", Role: "dmz"}},
		Services:   []Service{{Name: "HTTPS", Protocol: "TCP/UDP/SCTP", TCP: "443"}, {Name: "SMTP", Protocol: "TCP/UDP/SCTP", TCP: "25"}},
		possible:   func(context.Context, *checks.Change) bool { return true }}
	for i := range in.Policies {
		in.Policies[i].handling = handlingIn(all[i].all)
	}
	for _, f := range Review(in).Findings {
		if f.ID != check || f.PolicyID != 1 {
			continue
		}
		if f.Change != nil {
			b, _ := json.Marshal(f.Change.Steps[0].Fields)
			return f.Change.Steps[0].Action + " " + string(b), f.Question
		}
		return "", f.Question
	}
	t.Fatalf("no finding of %s", check)
	return "", ""
}

func mix(all ...raw) raw {
	r := raw{}
	for _, one := range all {
		maps.Copy(r, one)
	}
	return r
}

// The relay takes the profiles of other policies only when nothing is left to decide. Otherwise it asks.
func TestWhichProtectionFits(t *testing.T) {
	t.Parallel()
	server := raw{"srcintf": "wan", "dstintf": "lan", "dstaddr": "Shop"}
	ips := func(name string) raw { return raw{"utm-status": "enable", "ips-sensor": name} }
	web := raw{"utm-status": "enable", "webfilter-profile": "office", "ssl-ssh-profile": "certificate-inspection"}
	group := raw{"utm-status": "enable", "profile-type": "group", "profile-group": "g"}
	firewall := raw{"utm-status": "enable", "waf-profile": "default"}
	antivirus := func(name string) raw { return raw{"utm-status": "enable", "av-profile": name} }
	inspection := func(name string) raw { return raw{"ssl-ssh-profile": name} }
	for name, c := range map[string]struct {
		check    string
		policies []raw
		want     string // empty for a question
	}{
		"one":                      {"FGT-011", []raw{server, mix(server, ips("a"))}, `edit {"ips":["a"],"security_profiles":["yes"]}`},
		"two that agree":           {"FGT-011", []raw{server, mix(server, ips("a")), mix(server, ips("a"))}, `edit {"ips":["a"],"security_profiles":["yes"]}`},
		"two that don't":           {"FGT-011", []raw{server, mix(server, ips("a")), mix(server, ips("b"))}, ""},
		"antivirus already":        {"FGT-011", []raw{mix(server, raw{"utm-status": "enable", "av-profile": "default"}), mix(server, ips("a"))}, `edit {"ips":["a"]}`},
		"a profile that waits":     {"FGT-011", []raw{mix(server, raw{"av-profile": "old"}), mix(server, ips("a"))}, ""},
		"deep inspection waits":    {"FGT-011", []raw{mix(server, raw{"ssl-ssh-profile": "deep-inspection"}), mix(server, ips("a"))}, ""},
		"for another service":      {"FGT-011", []raw{server, mix(server, ips("a"), raw{"service": "SMTP"})}, ""},
		"only for people inside":   {"FGT-011", []raw{server, ips("a")}, ""},
		"that one is off":          {"FGT-011", []raw{server, mix(server, ips("a"), raw{"status": "disable"})}, ""},
		"none":                     {"FGT-011", []raw{server}, ""},
		"web":                      {"FGT-005", []raw{{}, web}, `edit {"security_profiles":["yes"],"ssl_inspection":["certificate-inspection"],"web_filter":["office"]}`},
		"web, only the encryption": {"FGT-005", []raw{{"utm-status": "enable", "av-profile": "mine"}, web}, `edit {"ssl_inspection":["certificate-inspection"]}`},
		"web, needs certificates":  {"FGT-005", []raw{{}, mix(web, raw{"ssl-ssh-profile": "deep-inspection"})}, ""},
		"web, another way to look": {"FGT-005", []raw{{}, mix(web, raw{"inspection-mode": "proxy"})}, ""},
		"web, one more profile":    {"FGT-005", []raw{{}, mix(web, raw{"dnsfilter-profile": "default"})}, ""},
		"web, a group":             {"FGT-005", []raw{{}, group}, ""},

		"a group, too":                        {"FGT-011", []raw{server, mix(server, ips("a")), mix(server, group)}, ""},
		"a group with an old profile":         {"FGT-011", []raw{server, mix(server, ips("a")), mix(server, ips("a"), group)}, ""},
		"only a group with an old one":        {"FGT-011", []raw{server, mix(server, ips("a"), group)}, ""},
		"a group for another service":         {"FGT-011", []raw{server, mix(server, ips("a")), mix(server, group, raw{"service": "SMTP"})}, `edit {"ips":["a"],"security_profiles":["yes"]}`},
		"a web application firewall, too":     {"FGT-011", []raw{server, mix(server, ips("a")), mix(server, firewall)}, ""},
		"IPS and a web application firewall":  {"FGT-011", []raw{server, mix(server, firewall, ips("a"))}, ""},
		"one without IPS, too":                {"FGT-011", []raw{server, mix(server, ips("a")), mix(server, raw{"utm-status": "enable", "av-profile": "b"})}, `edit {"ips":["a"],"security_profiles":["yes"]}`},
		"none chosen, deep inspection":        {"FGT-011", []raw{mix(server, raw{"utm-status": "enable", "ssl-ssh-profile": "deep-inspection"}), mix(server, ips("a"))}, ""},
		"that one opens the traffic":          {"FGT-011", []raw{server, mix(server, ips("a"), inspection("deep-inspection"))}, ""},
		"that one has a server certificate":   {"FGT-011", []raw{server, mix(server, ips("a"), inspection("shop-certificate"))}, ""},
		"one of two opens the traffic":        {"FGT-011", []raw{server, mix(server, ips("a")), mix(server, ips("a"), inspection("shop-certificate"))}, ""},
		"both open the traffic":               {"FGT-011", []raw{mix(server, antivirus("x"), inspection("shop-certificate")), mix(server, ips("a"), inspection("shop-certificate"))}, ""},
		"only this one opens the traffic":     {"FGT-011", []raw{mix(server, antivirus("x"), inspection("shop-certificate")), mix(server, ips("a"))}, ""},
		"that one looks at certificates":      {"FGT-011", []raw{server, mix(server, ips("a"), inspection("certificate-inspection"))}, ""},
		"both look at certificates":           {"FGT-011", []raw{mix(server, inspection("certificate-inspection")), mix(server, ips("a"), inspection("certificate-inspection"))}, `edit {"ips":["a"],"security_profiles":["yes"]}`},
		"IPS and antivirus":                   {"FGT-011", []raw{server, mix(server, ips("a"), antivirus("x"))}, `edit {"antivirus":["x"],"ips":["a"],"security_profiles":["yes"]}`},
		"IPS and antivirus, two that agree":   {"FGT-011", []raw{server, mix(server, ips("a"), antivirus("x")), mix(server, ips("a"), antivirus("x"))}, `edit {"antivirus":["x"],"ips":["a"],"security_profiles":["yes"]}`},
		"the same IPS, another antivirus":     {"FGT-011", []raw{server, mix(server, ips("a"), antivirus("x")), mix(server, ips("a"), antivirus("y"))}, ""},
		"the same IPS, one with antivirus":    {"FGT-011", []raw{server, mix(server, ips("a"), antivirus("x")), mix(server, ips("a"))}, ""},
		"IPS and the antivirus it has":        {"FGT-011", []raw{mix(server, antivirus("x")), mix(server, ips("a"), antivirus("x"))}, `edit {"ips":["a"]}`},
		"IPS and another antivirus":           {"FGT-011", []raw{mix(server, antivirus("mine")), mix(server, ips("a"), antivirus("x"))}, ""},
		"IPS and a profile for DNS":           {"FGT-011", []raw{server, mix(server, ips("a"), raw{"dnsfilter-profile": "default"})}, ""},
		"another way to look":                 {"FGT-011", []raw{server, mix(server, ips("a"), antivirus("x"), raw{"inspection-mode": "proxy"})}, ""},
		"web, a group, too":                   {"FGT-005", []raw{{}, web, group}, ""},
		"web, a group before":                 {"FGT-005", []raw{{}, group, web}, ""},
		"web, a group and only encryption":    {"FGT-005", []raw{{"utm-status": "enable", "av-profile": "mine"}, web, group}, ""},
		"web, the same without inspection":    {"FGT-005", []raw{{}, web, mix(web, raw{"ssl-ssh-profile": "no-inspection"})}, `edit {"security_profiles":["yes"],"ssl_inspection":["certificate-inspection"],"web_filter":["office"]}`},
		"web, others without inspection":      {"FGT-005", []raw{{}, web, {"utm-status": "enable", "webfilter-profile": "guests"}}, ""},
		"web, nobody with inspection":         {"FGT-005", []raw{{}, mix(web, raw{"ssl-ssh-profile": "no-inspection"})}, ""},
		"IPS of another is not sent":          {"FGT-011", []raw{server, mix(server, ips("a")), mix(server, raw{"utm-status": "enable", "ips-sensor": nil})}, ""},
		"web, a type is not sent":             {"FGT-005", []raw{{}, web, mix(web, raw{"profile-type": nil})}, ""},
		"web, none chosen":                    {"FGT-005", []raw{{"utm-status": "enable"}, web}, `edit {"ssl_inspection":["certificate-inspection"],"web_filter":["office"]}`},
		"web, none chosen, deep inspection":   {"FGT-005", []raw{{"utm-status": "enable", "ssl-ssh-profile": "deep-inspection"}, web}, ""},
		"web, none chosen, an own inspection": {"FGT-005", []raw{{"utm-status": "enable", "ssl-ssh-profile": "ours"}, web}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got, question := proposed(t, c.check, false, c.policies...); got != c.want || (question == "") != (c.want != "") {
				t.Errorf("%q, question %q", got, question)
			}
		})
	}
}

func TestNoProposalForABackup(t *testing.T) {
	t.Parallel()
	for _, status := range []string{"enable", "disable"} { // a question, and a change
		check := map[string]string{"enable": "FGT-005", "disable": "FGT-009"}[status]
		if got, question := proposed(t, check, false, raw{"status": status}); got+question == "" {
			t.Errorf("%s: nothing for the device", check)
		}
		if got, question := proposed(t, check, true, raw{"status": status}); got+question != "" {
			t.Errorf("%s: %q %q", check, got, question)
		}
	}
}

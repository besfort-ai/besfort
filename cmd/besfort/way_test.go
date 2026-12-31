//go:build !windows

// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"fmt"
	"maps"
	"net"
	"net/http/httptest"
	"net/netip"
	"regexp"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/connectors/fortigate"
	"github.com/besfort-ai/besfort/mock/fortios"
)

// The rules of the FortiGate say whether the relay still reaches its server after a change.
func TestTheRelayKeepsItsWay(t *testing.T) {
	cfg, fgt, _ := changeable(t)
	was := ownWays
	t.Cleanup(func() { ownWays = was })
	ownWays = func(context.Context, string) []fortigate.TrafficArgs {
		return []fortigate.TrafficArgs{{SourceIP: "192.168.10.7", DestinationIP: "172.16.10.9", Port: 443}}
	}
	list := func(name string) []any { return []any{map[string]any{"name": name}} }
	for id, action := range map[int]string{5: "accept", 6: "deny"} {
		fgt.Rules[id] = fortios.Policy(map[string]any{"policyid": id, "name": "Rule " + action, "status": "enable", "action": action, "logtraffic": "utm", "schedule": "always",
			"srcintf": list("any"), "dstintf": list("any"), "srcaddr": list("all"), "dstaddr": list("all"), "service": list("ALL")})
	}
	fgt.Order = []int{5, 6}
	ask := serverAsks(t, cfg)
	for steps, want := range map[string]string{
		`[{"action":"edit","object":"rule","id":"5","fields":{"status":["disable"]}}]`:   "might not reach its Besfort server",
		`[{"action":"delete","object":"rule","id":"5"}]`:                                 "might not reach its Besfort server",
		`[{"action":"move","object":"rule","id":"6","right_before":"5"}]`:                "might not reach its Besfort server",
		`[{"action":"delete","object":"rule","id":"6"}]`:                                 `"state":"prepared"`,
		`[{"action":"edit","object":"rule","id":"5","fields":{"comment":["for them"]}}]`: `"state":"prepared"`,
	} {
		_, text := ask("ann", "prepare_change", `{"device":"edge","steps":`+steps+`}`, nil)
		if !strings.Contains(text, want) {
			t.Errorf("%s: %s", steps, text)
		}
	}
}

// The same for a new rule, with the real reader: only one that fits the relay's own traffic is in the way.
func TestANewRuleAndTheWay(t *testing.T) {
	cfg, fgt, _ := changeable(t)
	was := ownWays
	t.Cleanup(func() { ownWays = was })
	ownWays = func(context.Context, string) []fortigate.TrafficArgs {
		return []fortigate.TrafficArgs{{SourceIP: "192.168.10.7", DestinationIP: "172.16.10.9", Port: 443}}
	}
	list := func(name string) []any { return []any{map[string]any{"name": name}} }
	fgt.Rules[5] = fortios.Policy(map[string]any{"policyid": 5, "name": "Out", "status": "enable", "action": "accept", "nat": "enable", "logtraffic": "utm", "schedule": "always",
		"srcintf": list("any"), "dstintf": list("any"), "srcaddr": list("all"), "dstaddr": list("all"), "service": list("ALL")})
	fgt.Order = []int{5}
	ask := serverAsks(t, cfg)
	const no, fine, told = "might not reach its Besfort server", `"state":"prepared"`, "make sure that it still can"
	number := regexp.MustCompile(`"change":"([A-Z0-9]+)"`)
	preview := func(text string) string {
		m := number.FindStringSubmatch(text)
		if m == nil {
			t.Fatal(text)
		}
		failed, all := ask("ann", "change_preview", `{"id":"`+m[1]+`"}`, nil)
		if failed || !strings.Contains(all, "Backup:") {
			t.Fatalf("this is not the text for the person: %s", all)
		}
		return all
	}
	for name, c := range map[string]struct{ fields, before, want string }{
		"blocks others":      {`"action":["deny"],"source":["Branch-LAN"],"destination":["all"],"service":["ALL"]`, "5", fine},
		"blocks a service":   {`"action":["deny"],"source":["all"],"destination":["all"],"service":["SSH"]`, "5", fine},
		"blocks the relay":   {`"action":["deny"],"source":["all"],"destination":["all"],"service":["HTTPS"]`, "5", no},
		"at the end":         {`"action":["deny"],"source":["all"],"destination":["all"],"service":["ALL"]`, "", fine},
		"allows without NAT": {`"action":["accept"],"source":["all"],"destination":["all"],"service":["HTTPS"]`, "5", no},
		"allows with NAT":    {`"action":["accept"],"nat":["yes"],"source":["all"],"destination":["all"],"service":["HTTPS"]`, "5", fine},
		"allows others":      {`"action":["accept"],"source":["Branch-LAN"],"destination":["all"],"service":["HTTPS"]`, "5", fine},
		"blocks, but is off": {`"action":["deny"],"status":["disable"],"source":["all"],"destination":["all"],"service":["ALL"]`, "5", fine},
	} {
		ask = serverAsks(t, cfg) // the relay limits the calls in a minute
		step := `{"action":"add","object":"rule","name":"New one","right_before":"` + c.before + `","fields":{"from_interface":["any"],"to_interface":["any"],` + c.fields + `}}`
		_, text := ask("ann", "prepare_change", `{"device":"edge","steps":[`+step+`]}`, nil)
		if !strings.Contains(text, c.want) {
			t.Errorf("%s: %s", name, text)
		}
		if c.want == fine && strings.Contains(preview(text), told) {
			t.Errorf("%s: the way is not known", name)
		}
	}
	_, text := ask("ann", "prepare_change", `{"device":"edge","steps":[{"action":"edit","object":"rule","id":"5","fields":{"nat":["no"]}}]}`, nil)
	if !strings.Contains(text, no) {
		t.Errorf("without NAT: %s", text)
	}
	// Rule 6 decides when rule 5 is gone. What it does besides, the person learns.
	for field, want := range map[string]string{"": "", "comments": "", "nat": no, "disclaimer": told, "webproxy-forward-server": told, "auth-path": told, "dnsfilter-profile": told, "traffic-shaper": told, "a-new-field": no} {
		ask = serverAsks(t, cfg)
		six := maps.Clone(fgt.Rules[5])
		six["policyid"], six["name"] = 6, "Behind"
		if field != "" {
			six[field] = "enable"
		}
		if field == "nat" {
			six[field] = "disable"
		}
		fgt.Rules[6], fgt.Order = six, []int{5, 6}
		_, text := ask("ann", "prepare_change", `{"device":"edge","steps":[{"action":"delete","object":"rule","id":"5"}]}`, nil)
		if want == no {
			if !strings.Contains(text, no) {
				t.Errorf("%s: %s", field, text)
			}
		} else if strings.Contains(preview(text), told) != (want == told) {
			t.Errorf("%s: told %v", field, want != told)
		}
	}
}

// An address with something in a field that the relay doesn't know can hold less than it seems. Then the person learns that nobody can
// tell which rule lets the relay through.
func TestUnknownFieldsOfAddressesAndTheWay(t *testing.T) {
	cfg, fgt, _ := changeable(t)
	was := ownWays
	t.Cleanup(func() { ownWays = was })
	ownWays = func(context.Context, string) []fortigate.TrafficArgs {
		return []fortigate.TrafficArgs{{SourceIP: "192.168.10.7", DestinationIP: "172.16.10.9", Port: 443}}
	}
	list := func(name string) []any { return []any{map[string]any{"name": name}} }
	fgt.Rules[5] = fortios.Policy(map[string]any{"policyid": 5, "name": "Out", "status": "enable", "action": "accept", "nat": "enable", "logtraffic": "utm", "schedule": "always",
		"srcintf": list("any"), "dstintf": list("any"), "srcaddr": list("Relays"), "dstaddr": list("all"), "service": list("ALL")})
	fgt.Order = []int{5}
	fgt.SetObject(fortios.Addresses, "all", map[string]any{"type": "ipmask", "subnet": "0.0.0.0 0.0.0.0"})
	fgt.SetObject(fortios.Addresses, "Branch-LAN", map[string]any{"type": "ipmask", "subnet": "10.20.0.0 255.255.0.0"})
	const told = "make sure that it still can"
	for value, want := range map[string]bool{"": false, "disable": false, "only-at-night": true} {
		fgt.SetObject(fortios.Addresses, "Relays", map[string]any{"type": "ipmask", "subnet": "192.168.10.0 255.255.255.0", "a-new-field": value})
		ask := serverAsks(t, cfg)
		_, text := ask("ann", "prepare_change", `{"device":"edge","steps":[{"action":"edit","object":"address","id":"Branch-LAN","fields":{"comment":["Second office"]}},{"action":"add","object":"rule","name":"New one","right_before":"5","fields":{"from_interface":["any"],"to_interface":["any"],"action":["deny"],"source":["Branch-LAN"],"destination":["all"],"service":["ALL"]}}]}`, nil)
		m := regexp.MustCompile(`"change":"([A-Z0-9]+)"`).FindStringSubmatch(text)
		if m == nil {
			t.Fatal(text)
		}
		if _, all := ask("ann", "change_preview", `{"id":"`+m[1]+`"}`, nil); strings.Contains(all, told) != want {
			t.Errorf("%q: told %v\n%s", value, !want, all)
		}
	}
}

func TestOwnWays(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "")
	t.Setenv("https_proxy", "")
	s := httptest.NewServer(nil)
	defer s.Close()
	if all := ownWays(t.Context(), s.URL); len(all) != 0 { // on this computer, no firewall is in between
		t.Errorf("%+v", all)
	}
	for _, server := range []string{"", "besfort", "https://", "https://[::1", "https://name.invalid"} {
		if all := ownWays(t.Context(), server); len(all) != 0 {
			t.Errorf("%s: %+v", server, all)
		}
	}
	if c, err := net.Dial("udp4", "192.0.2.10:443"); err == nil { // a computer without a network has no way
		_ = c.Close()
		for server, port := range map[string]int{"https://192.0.2.10": 443, "https://192.0.2.10:8443/x": 8443} {
			all := ownWays(t.Context(), server)
			if len(all) != 1 || all[0].DestinationIP != "192.0.2.10" || all[0].Port != port || all[0].SourceIP != c.LocalAddr().(*net.UDPAddr).IP.String() {
				t.Errorf("%s: %+v", server, all)
			}
		}
		// A name with several addresses has a way to each of them. With too many, nobody can tell.
		was := addressesOf
		t.Cleanup(func() { addressesOf = was })
		for many, want := range map[int]int{2: 2, mostAddresses: mostAddresses, mostAddresses + 1: 0} {
			addressesOf = func(context.Context, string) (all []netip.Addr, _ error) {
				for i := range many {
					all = append(all, netip.AddrFrom4([4]byte{192, 0, 2, byte(10 + i)}))
				}
				return all, nil
			}
			all := ownWays(t.Context(), "https://besfort.example.com")
			if len(all) != want || want != 0 && (all[0].DestinationIP != "192.0.2.10" || all[want-1].DestinationIP != fmt.Sprintf("192.0.2.%d", 9+want) || all[want-1].Port != 443) {
				t.Errorf("%d addresses: %+v", many, all)
			}
		}
	}
}

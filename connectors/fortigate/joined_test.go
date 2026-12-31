// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/connectors/fortigate"
)

// One setting of each kind that the relay reads. The first part is not for the review.
const oneOfEach = `config vpn certificate local
    edit "x"
        set private-key "-----BEGIN
set password hunter2
-----END"
        set scep-url set x
    next
end
config system global
    set hostname "fw-1"
    set admin-forticloud-sso-login disable
end
config system password-policy
    set status enable
    set apply-to admin-password ipsec-preshared-key
end
config system saml
    set status disable
    set role service-provider
end
config system interface
    edit "port1"
        set vdom "root"
        set ip 192.0.2.1 255.255.255.0
        set allowaccess ping https ssh
        set alias "set"
        set role wan
        config ipv6
            set ip6-allowaccess ping https
        end
        set secondary-IP enable
        config secondaryip
            edit 1
                set ip 192.0.2.9 255.255.255.0
                set allowaccess ping https
            next
        end
    next
end
config system zone
    edit "inside"
        set interface "port2" "port3"
    next
end
config system sdwan
    config zone
        edit "virtual-wan-link"
        next
    end
    config members
        edit 1
            set interface "port4"
            set zone "virtual-wan-link"
        next
    end
end
config firewall address
    edit "set"
        set subnet 192.0.2.0 255.255.255.0
    next
    edit "servers"
        set type iprange
        set start-ip 192.0.2.10
        set end-ip 192.0.2.20
    next
    edit "every tenth"
        set type wildcard
        set wildcard 192.0.2.10 255.255.255.15
    next
end
config firewall address6
    edit "six"
        set ip6 2001:db8::/32
    next
end
config firewall addrgrp
    edit "group"
        set member "set" "servers"
        set exclude enable
    next
end
config firewall service custom
    edit "web"
        set category "Web Access"
        set comment "a new one"
        set tcp-portrange 443 8443 9000-9010:1024-65535
        set udp-portrange 443 8443
    next
end
config firewall service group
    edit "services"
        set member "web" "HTTPS"
    next
end
config firewall schedule onetime
    edit "party"
        set end-utc 1578679200
    next
end
config firewall policy
    edit 1
        set name "out"
        set srcintf "inside"
        set dstintf "port1"
        set action accept
        set srcaddr "set" "servers" "group"
        set dstaddr "all"
        set schedule "always"
        set service "web" "services"
        set policy-expiry enable
        set policy-expiry-date 2020-01-10 18:00:00
        set nat enable
        set comments "set in 2024, unset when Pat is back"
    next
end
`

// Every line of a backup with a setting or the name of a part loses its end once and goes on with the next one. FortiOS writes no such
// line, so there is no report, and nobody sees a value in the wrong place.
func TestBackupWithTwoLinesInOne(t *testing.T) {
	t.Parallel()
	rep, err := reviewBackup(t, backupHead+oneOfEach)
	if err != nil {
		t.Fatal(err)
	}
	// The day stands there without a time zone, so the review names the policy and doesn't judge it.
	if rep.Hostname != "fw-1" || rep.PoliciesReviewed != 1 || !strings.Contains(fmt.Sprint(rep.NotChecked), "whether policy 1 (out) ran out") {
		t.Errorf("%+v", rep)
	}
	lines, start := strings.Split(oneOfEach, "\n"), strings.Count(oneOfEach[:strings.Index(oneOfEach, "config system global")], "\n")
	for i, line := range lines {
		setting := strings.TrimSpace(line)
		if i < start || !strings.HasPrefix(setting, "set ") && !strings.HasPrefix(setting, "config ") {
			continue
		}
		for _, next := range []string{`set comments "hunter2"`, "set psksecret ENC hunter2", `"hunter2" set`, "unset x"} {
			joined := append(append([]string{}, lines[:i]...), line+" "+next)
			_, err := fortigate.ReadBackup("backup", strings.NewReader(backupHead+strings.Join(append(joined, lines[i+1:]...), "\n")))
			if err == nil || !strings.Contains(err.Error(), "is not in the form of a backup") || strings.Contains(err.Error(), "hunter2") {
				t.Errorf("%s %s: %v", setting, next, err)
			}
		}
	}

	// A field with one value has one word, also when nothing in the line looks like a second setting.
	refused := 0
	for i, line := range lines {
		words := strings.Fields(line)
		if i < start || len(words) < 3 || words[0] != "set" {
			continue
		}
		joined := append(append([]string{}, lines[:i]...), line+` "hunter2"`)
		_, err := fortigate.ReadBackup("backup", strings.NewReader(backupHead+strings.Join(append(joined, lines[i+1:]...), "\n")))
		switch words[1] {
		case "allowaccess", "ip6-allowaccess", "tcp-portrange", "udp-portrange", "apply-to", "interface", "member", "srcintf", "dstintf", "srcaddr", "dstaddr", "service":
			if words[1] == "interface" && words[2] == `"port4"` && err == nil {
				t.Errorf("a member of SD-WAN with two interfaces")
			}
		default:
			if refused++; err == nil || strings.Contains(err.Error(), "hunter2") {
				t.Errorf("%s: %v", strings.TrimSpace(line), err)
			}
		}
	}
	if refused < 25 {
		t.Errorf("only %d settings with one value, so this checks little", refused)
	}
}

// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/connectors/fortigate"
	"github.com/besfort-ai/besfort/internal/checks"
)

// rulesOn is the password policy of a FortiGate that has one.
const rulesOn = "config system password-policy\n    set status enable\nend\n"

const backupHead = "#config-version=FGVMXX-7.4.14-FW-build2829-251201:opmode=0:vdom=0:user=admin\n#conf_file_ver=1\n#buildno=2829\n#global_vdom=1\n"

// quoted writes a value as FortiOS does.
func quoted(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, `'`, `\'`).Replace(s) + `"`
}

// part writes the answer of the simulated FortiGate for one list as a part of a backup.
func part(t *testing.T, config, file, key string) string {
	t.Helper()
	b, err := os.ReadFile("../../mock/fortios/fixtures/7.4/" + file)
	if err != nil {
		t.Fatal(err)
	}
	var entries []map[string]any
	if err := json.Unmarshal(b, &entries); err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	out.WriteString("config " + config + "\n")
	for _, e := range entries {
		out.WriteString("    edit " + quoted(fmt.Sprint(e[key])) + "\n")
		for _, f := range slices.Sorted(maps.Keys(e)) {
			var words []string
			switch v := e[f].(type) {
			case []any:
				for _, x := range v {
					o := x.(map[string]any)
					if o["name"] == nil {
						o["name"] = o["interface-name"]
					}
					words = append(words, quoted(fmt.Sprint(o["name"])))
				}
			case string:
				if words = []string{quoted(v)}; f == "ip" || f == "subnet" || f == "allowaccess" {
					words = strings.Fields(v)
				}
			default:
				words = []string{fmt.Sprint(v)}
			}
			if f != key && f != "q_origin_key" && len(words) > 0 && words[0] != `""` {
				out.WriteString("        set " + f + " " + strings.Join(words, " ") + "\n")
			}
		}
		out.WriteString("    next\n")
	}
	return out.String() + "end\n"
}

// labBackup is the simulated FortiGate as a backup, with secrets in the places where FortiOS has them.
func labBackup(t *testing.T) string {
	return backupHead + `config system global
    set hostname "backup-lab"
    set admin-sport 8443
end
config system password-policy
    set status enable
    set minimum-length 12
end
config system admin
    edit "admin"
        set accprofile "super_admin"
        set password ENC SH2hunter2hunter2
    next
end
config system snmp community
    edit 1
        set name "hunter2-community"
    next
end
` + part(t, "system interface", "system_interface.json", "name") + part(t, "system zone", "system_zone.json", "name") + `config vpn certificate local
    edit "own"
        set certificate "-----BEGIN CERTIFICATE-----
hunter2-cert
end
config firewall policy
    edit 99
-----END CERTIFICATE-----"
    next
end
config system sdwan
    set status enable
    config zone
        edit "virtual-wan-link"
        next
    end
end
` + part(t, "firewall service custom", "firewall.service_custom.json", "name") + part(t, "firewall service group", "firewall.service_group.json", "name") +
		"config vpn ipsec phase1-interface\n    edit \"branch\"\n        set psksecret ENC hunter2-psk\n    next\nend\n" +
		part(t, "firewall schedule onetime", "firewall.schedule_onetime.json", "name") + part(t, "firewall schedule group", "firewall.schedule_group.json", "name") + part(t, "firewall policy", "firewall_policy.json", "policyid")
}

func reviewBackup(t *testing.T, text string) (*fortigate.Report, error) {
	t.Helper()
	c, err := fortigate.ReadBackup("backup", strings.NewReader(text))
	if err != nil {
		return nil, err
	}
	conn, err := fortigate.New(c)
	if err != nil {
		t.Fatal(err)
	}
	return conn.Review(t.Context(), c)
}

// A backup gives the same findings as the device with the same settings. Only what depends on hit
// counters is missing, and the report says so.
func TestBackupLikeTheDevice(t *testing.T) {
	t.Parallel()
	conn, _ := lab(t, time.Now())
	d, _ := conn.Device("")
	live, err := conn.Review(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := reviewBackup(t, labBackup(t))
	if err != nil {
		t.Fatal(err)
	}
	var want []fortigate.Finding
	for _, f := range live.Findings {
		if f.ID != "FGT-007" && f.ID != "FGT-008" {
			want = append(want, f)
		}
	}
	a, _ := json.MarshalIndent(rep.Findings, "", " ")
	b, _ := json.MarshalIndent(want, "", " ")
	if string(a) != string(b) || len(want) < 8 {
		t.Errorf("from the backup:\n%s\nfrom the device:\n%s", a, b)
	}
	if rep.Hostname != "backup-lab" || rep.Firmware != "v7.4.14" || rep.VersionNote != "" || rep.HitCountersRead {
		t.Errorf("%q %q %q %v", rep.Hostname, rep.Firmware, rep.VersionNote, rep.HitCountersRead)
	}
	all, _ := json.Marshal(rep)
	if n := strings.Count(string(all), "A backup file has no hit counters."); n != 2 {
		t.Errorf("the two checks for unused policies are not both under not_checked: %s", all)
	}
	if strings.Contains(string(all), "hunter2") {
		t.Errorf("a secret of the file is in the report: %s", all)
	}
	if text := rep.Markdown(); !strings.Contains(text, "Review of a backup file: ") || strings.Contains(text, "nothing on the FortiGate was changed") || !strings.Contains(text, "Device backup-lab, firmware v7.4.14. ") {
		t.Errorf("the report doesn't say what it is about: %s", text)
	}
	if rep.Hostname = ""; !strings.Contains(rep.Markdown(), "\nFirmware v7.4.14. ") {
		t.Errorf("without a host name: %s", rep.Markdown())
	}
}

// Only names in lists count for the limit of all names, so a large file with every default written
// out is read.
func TestBackupWithEveryDefault(t *testing.T) {
	t.Parallel()
	text := backupHead + "config system interface\nend\nconfig firewall policy\nedit 1\n" + strings.Repeat("set status enable\n", 500_001) + "next\nend\n"
	if _, err := fortigate.ReadBackup("backup", strings.NewReader(text)); err != nil {
		t.Error(err)
	}
}

// What a policy doesn't say has FortiOS's default. What the relay doesn't know is named without its value.
func TestBackupPolicies(t *testing.T) {
	t.Parallel()
	const ifaces = "config system interface\n    edit \"wan1\"\n        set role wan\n    next\n    edit \"lan\"\n        set role lan\n    next\nend\n"
	const sdwan = "config system sdwan\n    config zone\n        edit \"virtual-wan-link\"\n        next\n        edit \"lines\"\n        next\n    end\n" +
		"    config members\n        edit 1\n            set interface \"wan1\"\n            set zone \"lines\"\n        next\n    end\nend\n"
	open := "        set srcintf \"lan\"\n        set dstintf \"wan1\"\n        set action accept\n        set srcaddr \"all\"\n        set dstaddr \"all\"\n        set schedule \"always\"\n        set service \"ALL\"\n"
	server := strings.NewReplacer("\"lan\"", "\"wan1\"", "\"wan1\"", "\"lan\"", "\"ALL\"", "\"HTTPS\"").Replace(open) + "        set logtraffic all\n        set utm-status enable\n"
	for name, c := range map[string]struct {
		policy string
		found  []string
		gap    string
	}{
		// Without the list of services nobody knows what HTTPS opens besides, so FGT-003 stays open.
		"a server, only antivirus":          {server + "        set av-profile \"default\"\n", []string{"FGT-011"}, "FGT-003"},
		"a server with IPS":                 {server + "        set ips-sensor \"default\"\n", nil, "FGT-003"},
		"open to the internet":              {open, []string{"FGT-002", "FGT-004", "FGT-005"}, ""},
		"open through SD-WAN":               {strings.Replace(open, "\"wan1\"", "\"lines\"", 1), []string{"FGT-002", "FGT-004", "FGT-005"}, ""},
		"no action is deny":                 {strings.Replace(open, "        set action accept\n", "", 1), nil, ""},
		"switched off":                      {open + "        set status disable\n", []string{"FGT-009"}, ""},
		"a limit the relay knows":           {open + "        set reputation-minimum 3\n", []string{"FGT-004", "FGT-005"}, "FGT-002"},
		"a field nobody knows":              {open + "        set new-in-this-version hunter2\n", []string{"FGT-004", "FGT-005"}, "FGT-002"},
		"a part nobody knows":               {open + "        config new-part\n            edit 1\n                set value hunter2\n            next\n        end\n", []string{"FGT-004", "FGT-005"}, "FGT-002"},
		"such a part, empty":                {open + "        config new-part\n        end\n", []string{"FGT-002", "FGT-004", "FGT-005"}, ""},
		"such a part, no value":             {open + "        config new-part\n            set value ''\n        end\n", []string{"FGT-002", "FGT-004", "FGT-005"}, ""},
		"a default taken away in it":        {open + "        config new-part\n            unset options\n        end\n", []string{"FGT-004", "FGT-005"}, "FGT-002"},
		"and one level deeper":              {open + "        config new-part\n            config inner\n                unset options\n            end\n        end\n", []string{"FGT-004", "FGT-005"}, "FGT-002"},
		"switched off in it":                {open + "        config new-part\n            set status disable\n        end\n", []string{"FGT-004", "FGT-005"}, "FGT-002"},
		"a zero in it":                      {open + "        config new-part\n            set hours 0\n        end\n", []string{"FGT-004", "FGT-005"}, "FGT-002"},
		"more behind its name":              {open + "        config new-part hunter2\n        end\n", []string{"FGT-004", "FGT-005"}, "FGT-002"},
		"only an entry in it":               {open + "        config new-part\n            edit 1\n            next\n        end\n", []string{"FGT-004", "FGT-005"}, "FGT-002"},
		"a part in an empty one":            {open + "        config new-part\n            config inner\n                set value hunter2\n            end\n        end\n", []string{"FGT-004", "FGT-005"}, "FGT-002"},
		"switched on in it":                 {open + "        config new-part\n            set status enable\n        end\n", []string{"FGT-004", "FGT-005"}, "FGT-002"},
		"log set":                           {open + "        set logtraffic all\n", []string{"FGT-002", "FGT-005"}, ""},
		"log back to its default":           {open + "        set logtraffic all\n        unset logtraffic\n", []string{"FGT-002", "FGT-004", "FGT-005"}, ""},
		"a field nobody knows, off":         {open + "        set new-in-this-version disable\n", []string{"FGT-004", "FGT-005"}, "FGT-002"},
		"one with a zero":                   {open + "        set new-in-this-version 0\n", []string{"FGT-004", "FGT-005"}, "FGT-002"},
		"one without a value":               {open + "        set new-in-this-version ''\n        set reputation-minimum 0\n        set capture-packet disable\n", []string{"FGT-002", "FGT-004", "FGT-005"}, ""},
		"a limit taken back":                {open + "        set vlan-filter 1-5\n        unset vlan-filter\n", []string{"FGT-002", "FGT-004", "FGT-005"}, ""},
		"a default nobody knows taken away": {open + "        unset new-in-this-version\n", []string{"FGT-004", "FGT-005"}, "FGT-002"},
		"one set and taken back":            {open + "        set new hunter2\n        unset new\n", []string{"FGT-004", "FGT-005"}, "FGT-002"},
		"objects with odd names":            {open + "        set ztna-destination \"0\"\n", []string{"FGT-004", "FGT-005"}, "FGT-002"},
		"the same, disable":                 {open + "        set ztna-destination \"disable\"\n", []string{"FGT-004", "FGT-005"}, "FGT-002"},
		"the same, a tag":                   {open + "        set ztna-ems-tag6 \"0\"\n", []string{"FGT-004", "FGT-005"}, "FGT-002"},
		"inspected":                         {open + "        set utm-status enable\n        set ssl-ssh-profile \"deep-inspection\"\n        set dnsfilter-profile \"d\"\n", []string{"FGT-002"}, ""},
		"from FortiGuard's list":            {strings.Replace(open, "set srcaddr \"all\"", "set internet-service-src enable\n        set internet-service-src-fortiguard \"Botnet\"", 1), []string{"FGT-002", "FGT-004", "FGT-005"}, ""},
		"end date is over":                  {open + "        set policy-expiry enable\n        set policy-expiry-date-utc 1578679200\n", []string{"FGT-009"}, ""},
		"a name over several lines":         {open + "        set comments \"first\nend\nconfig firewall policy\n    edit 7\"\n", []string{"FGT-002", "FGT-004", "FGT-005"}, ""},
	} {
		rep, err := reviewBackup(t, backupHead+rulesOn+ifaces+sdwan+"config firewall policy\n    edit 4\n"+c.policy+"    next\nend\n")
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		var got, gaps []string
		for _, f := range rep.Findings {
			got = append(got, f.ID)
		}
		for _, g := range rep.NotChecked {
			if g.ID != "FGT-007" && g.ID != "FGT-008" {
				gaps = append(gaps, g.ID)
			}
		}
		slices.Sort(got)
		all, _ := json.Marshal(rep)
		if !slices.Equal(got, c.found) || strings.Join(gaps, " ") != c.gap || rep.PoliciesReviewed != 1 || strings.Contains(string(all), "hunter2") {
			t.Errorf("%s: found %v, not checked %v, want %v and %q: %s", name, got, gaps, c.found, c.gap, all)
		}
	}
}

// The names of internet services count in each of their lists, so that two different ones are not
// taken for the same.
func TestBackupInternetServices(t *testing.T) {
	t.Parallel()
	for _, list := range []string{"internet-service", "internet-service-src", "internet-service6", "internet-service6-src"} {
		for _, end := range []string{"-name", "-group", "-custom", "-custom-group", "-fortiguard"} {
			for second, want := range map[string]bool{"Tor": false, "Botnet": true} { // the same name twice may be the same
				policies := ""
				for i, name := range []string{"Botnet", second} {
					policies += fmt.Sprintf("edit %d\nset srcintf \"a\"\nset dstintf \"b\"\nset action accept\nset schedule \"always\"\nset service \"ALL\"\n", i+1)
					for _, side := range []string{"srcaddr", "dstaddr", "srcaddr6", "dstaddr6"} {
						if strings.HasSuffix(side, "6") == strings.Contains(list, "6") {
							policies += "set " + side + " \"all\"\n"
						}
					}
					policies += "set " + list + " enable\nset " + list + end + " \"" + name + "\"\nnext\n"
				}
				rep, err := reviewBackup(t, backupHead+"config system interface\nend\nconfig firewall policy\n"+policies+"end\n")
				if err != nil {
					t.Fatal(err)
				}
				if got := slices.ContainsFunc(rep.NotChecked, func(g fortigate.Gap) bool { return g.ID == "FGT-006" }); got != want {
					t.Errorf("%s%s, %s: not judged %t, want %t: %+v", list, end, second, got, want, rep.NotChecked)
				}
			}
		}
	}
}

// A backup holds only what differs from FortiOS's defaults. Written out in full, with empty values as
// two quotes, it means the same. Each line that is missing here has a default that a finding depends on.
func TestBackupDefaults(t *testing.T) {
	t.Parallel()
	const file = rulesOn + `config system interface
edit "wan1"
set role wan
set allowaccess ping https
next
edit "lan"
set role lan
next
edit "dmz"
next
end
config system sdwan
config members
edit 1
set interface "wan1"
next
end
end
config firewall address
edit "web"
set subnet 192.0.2.10 255.255.255.255
next
end
config firewall service custom
edit "own"
set tcp-portrange 3389
next
end
config firewall service group
edit "remote"
set member "own"
next
end
config firewall policy
edit 1
set name "say \"hi\" \\o/"
set srcintf "lan"
set dstintf "virtual-wan-link"
set action accept
set srcaddr "all"
set dstaddr "all"
set schedule "always"
set service "ALL"
FULL
next
edit 2
set srcintf "virtual-wan-link"
set dstintf "lan"
set action accept
set srcaddr "all"
set dstaddr "web"
set schedule "always"
set service "remote"
set logtraffic all
FULL
next
edit 3
set srcintf "lan"
set dstintf "dmz"
set srcaddr "all"
set dstaddr "all"
set schedule "always"
set service "ALL"
FULL
next
edit 4
set srcintf "lan"
set dstintf "dmz"
set action accept
set srcaddr "all"
set dstaddr "web"
set schedule "always"
set service "HTTPS"
set logtraffic all
FULL
next
edit 5
set srcintf "dmz"
set dstintf "lan"
set action accept
set srcaddr "all"
set dstaddr "web"
set schedule "always"
set service "own"
set logtraffic all
FULL
next
end
`
	const full = `set status enable
set comments ''
set utm-status disable
set av-profile ''
set ips-sensor ''
set webfilter-profile ''
set dlp-profile ''
set profile-type single
set profile-group ''
set users ''
set groups ''
set srcaddr-negate disable
set internet-service disable
set vlan-filter ''
set tos-mask 0x00
set reputation-minimum 0
set policy-expiry disable
set ztna-ems-tag ''
set new-in-this-version ''
unset match-vip`
	short := strings.ReplaceAll(file, "FULL\n", "")
	const found = "FGT-002 1, FGT-003 2, FGT-004 1, FGT-005 1, FGT-010 0"
	for name, c := range map[string]struct{ text, found, says string }{
		"defaults left out":     {backupHead + short, found + ", FGT-006 4", "Policy 1 (say \"hi\" \\o/)"},
		"defaults written out":  {backupHead + strings.ReplaceAll(file, "FULL", full), found + ", FGT-006 4", "opens remote (RDP)"},
		"from Windows":          {"\ufeff" + strings.ReplaceAll(backupHead+short, "\n", "\r\n"), found + ", FGT-006 4", "opens remote (RDP)"},
		"before 7.2.4":          {strings.Replace(backupHead, "7.4.14", "7.2.3", 1) + short, found, "whether policy 3 hides later ones"},
		"long before 7.2.4":     {strings.Replace(backupHead, "7.4.14", "7.0.12", 1) + short, found, "whether policy 3 hides later ones"},
		"since 7.2.4":           {strings.Replace(backupHead, "7.4.14", "7.2.4", 1) + short, found + ", FGT-006 4", "application control profile is applied.\n"},
		"one VDOM of several":   {strings.NewReplacer("vdom=0", "vdom=1", "#global_vdom=1", "#global_vdom=0:vd_name=office/office").Replace(backupHead) + short, found + ", FGT-006 4", ""},
		"SD-WAN without a zone": {backupHead + strings.Replace(short, "config system sdwan\n", "config system sdwan\nconfig zone\nend\n", 1), found + ", FGT-006 4", ""},
	} {
		rep, err := reviewBackup(t, c.text)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		var got []string
		for _, f := range rep.Findings {
			got = append(got, fmt.Sprintf("%s %d", f.ID, f.PolicyID))
		}
		slices.Sort(got)
		want := strings.Split(c.found, ", ")
		slices.Sort(want)
		// SD-WAN always has its own zone, so there is nothing to say about zones.
		if text := rep.Markdown(); !slices.Equal(got, want) || !strings.Contains(text, c.says) || strings.Contains(text, "could not be read") || strings.Contains(text, "count too") {
			t.Errorf("%s: found %v, want %v and %q in\n%s", name, got, want, c.says, text)
		}
	}
}

// A service of FortiOS 7.6 and later can have UDP-Lite in its protocol, and no ports for it. In a
// backup that means that there are none, and not that the file left something out.
func TestBackupWithoutUDPLitePorts(t *testing.T) {
	t.Parallel()
	for _, ports := range []string{"", "unset udplite-portrange\n", "set udplite-portrange 99\n"} {
		rep, err := reviewBackup(t, strings.Replace(backupHead, "7.4.14", "7.6.8", 1)+`config system interface
edit "wan1"
set role wan
next
edit "lan"
next
end
config firewall service custom
edit "own"
set protocol TCP/UDP/UDP-Lite/SCTP
`+ports+`set tcp-portrange 9999
next
end
config firewall policy
edit 1
set srcintf "wan1"
set dstintf "lan"
set action accept
set srcaddr "all"
set dstaddr "all"
set schedule "always"
set service "own"
set logtraffic all
next
end
`)
		if err != nil {
			t.Fatal(err)
		}
		for _, g := range rep.NotChecked {
			if g.ID == "FGT-003" {
				t.Errorf("%q: %s", ports, g.Reason)
			}
		}
	}
}

// The firewall's own management can be open on the first address, over IPv6 or on a second address.
// A FortiGate and its backup say the same.
func TestAdminAccessOnEveryAddress(t *testing.T) {
	t.Parallel()
	const second = `"secondary-IP":"enable","secondaryip":[{"id":1,"ip":"192.0.2.2 255.255.255.0","allowaccess":"ping"},{"id":2,"ip":"192.0.2.3 255.255.255.0","allowaccess":"ssh http"},{"id":3,"ip":"192.0.2.4 255.255.255.0","allowaccess":"ssh"}]`
	const secondInFile = "set secondary-IP enable\nconfig secondaryip\nedit 1\nset ip 192.0.2.2 255.255.255.0\nset allowaccess ping\nnext\nedit 2\nset ip 192.0.2.3 255.255.255.0\nset allowaccess ssh http\nnext\nedit 3\nset ip 192.0.2.4 255.255.255.0\nset allowaccess ssh\nnext\nend\n"
	for name, c := range map[string]struct {
		api, file string
		found     string // after the name of the interface
		severity  checks.Severity
		lacks     string // what the review says that it doesn't know
	}{
		"nothing":               {`"allowaccess":"ping"`, "set allowaccess ping\n", "", "", ""},
		"the first address":     {`"allowaccess":"ping https snmp"`, "set allowaccess ping https snmp\n", ": https, snmp", fortigate.Medium, ""},
		"IPv6":                  {`"ipv6":{"ip6-allowaccess":"ping ssh"}`, "config ipv6\nset ip6-address 2001:db8::1/64\nset ip6-allowaccess ping ssh\nconfig ip6-extra-addr\nedit \"2001:db8::2/64\"\nnext\nend\nend\n", ": over IPv6: ssh", fortigate.Medium, ""},
		"IPv6, taken back":      {`"ipv6":{"ip6-allowaccess":""}`, "config ipv6\nset ip6-allowaccess ssh\nunset ip6-allowaccess\nend\n", "", "", ""},
		"a second address":      {second, secondInFile, ": on a second address: ssh, http", fortigate.High, ""},
		"second, switched off":  {strings.Replace(second, `"enable"`, `"disable"`, 1), strings.Replace(secondInFile, "IP enable", "IP disable", 1), "", "", ""},
		"second, unreadable":    {`"secondary-IP":"enable","secondaryip":[{"id":1,"allowaccess":"` + strings.Repeat("ssh ", 300) + `"},{"id":2,"allowaccess":"ssh"}]`, "", ": on a second address: ssh", fortigate.Medium, "Not judged: interface port1"},
		"second, without any":   {`"secondary-IP":"enable","secondaryip":[{"id":1,"ip":"192.0.2.2 255.255.255.0","allowaccess":""}]`, "set secondary-IP enable\nconfig secondaryip\nedit 1\nset ip 192.0.2.2 255.255.255.0\nnext\nend\n", "", "", ""},
		"second, none there":    {`"secondary-IP":"enable","secondaryip":[]`, "set secondary-IP enable\n", "", "", ""},
		"second, use unknown":   {strings.Replace(second, `"enable"`, `null`, 1), "", ": on a second address: ssh, http", fortigate.High, ""},
		"second, taken back":    {`"secondary-IP":"enable","secondaryip":[{"id":1,"ip":"192.0.2.2 255.255.255.0","allowaccess":""}]`, "set secondary-IP enable\nconfig secondaryip\nedit 1\nset allowaccess ssh\nunset allowaccess\nnext\nend\n", "", "", ""},
		"all three":             {`"allowaccess":"https","ipv6":{"ip6-allowaccess":"telnet"},` + second, "set allowaccess https\nconfig ipv6\nset ip6-allowaccess telnet\nend\n" + secondInFile, ": https; over IPv6: telnet; on a second address: ssh, http", fortigate.High, ""},
		"IPv6 left out":         {`"allowaccess":"https","ipv6":null`, "", ": https", fortigate.Medium, "ip6-allowaccess of interface port1"},
		"IPv6 in another form":  {`"ipv6":"ssh"`, "", "", "", "ip6-allowaccess of interface port1"},
		"the first left out":    {`"allowaccess":null,"ipv6":{"ip6-allowaccess":"ssh"}`, "", ": over IPv6: ssh", fortigate.Medium, "allowaccess of interface port1"},
		"second left out":       {`"secondary-IP":"enable","secondaryip":null`, "", "", "", "secondaryip of interface port1"},
		"access left out there": {`"secondary-IP":"enable","secondaryip":[{"id":1,"ip":"192.0.2.2 255.255.255.0"},{"allowaccess":"ssh"}]`, "", ": on a second address: ssh", fortigate.Medium, "secondaryip of interface port1"},
		"all but for admins":    {`"allowaccess":"ping fgfm capwap radius-acct probe-response fabric ftm speed-test"`, "set allowaccess ping fgfm capwap radius-acct probe-response fabric ftm speed-test\n", "", "", ""},
		"a new word":            {`"allowaccess":"https new-way"`, "set allowaccess https new-way\n", ": https", fortigate.Medium, "doesn't know one of the words"},
		"a new word, IPv6":      {`"ipv6":{"ip6-allowaccess":"new-way"}`, "config ipv6\nset ip6-allowaccess new-way\nend\n", "", "", "doesn't know one of the words"},
		"a new word, second":    {strings.Replace(second, "ssh http", "ssh new-way", 1), "", ": on a second address: ssh", fortigate.Medium, "doesn't know one of the words"},
		"unreadable":            {`"allowaccess":"https","ipv6":{"ip6-allowaccess":"` + strings.Repeat("ssh ", 300) + `"}`, "", ": https", fortigate.Medium, "Not judged: interface port1"},
	} {
		conn, m := lab(t, time.Now())
		if err := m.SetResults(fortigate.PathInterfaces, json.RawMessage(`[{"name":"port1","role":"wan",`+c.api+`}]`)); err != nil {
			t.Fatal(err)
		}
		d, _ := conn.Device("")
		rep, err := conn.Review(t.Context(), d)
		if err != nil {
			t.Fatal(err)
		}
		reports := map[string]*fortigate.Report{"the device": rep}
		if c.file != "" {
			if reports["the backup"], err = reviewBackup(t, backupHead+"config system interface\nedit \"port1\"\nset role wan\n"+c.file+"next\nend\nconfig firewall policy\nend\n"); err != nil {
				t.Errorf("%s: %v", name, err)
				continue
			}
		}
		for where, rep := range reports {
			title, lacks := "", ""
			var severity checks.Severity
			for _, f := range rep.Findings {
				if f.ID == "FGT-010" {
					title, severity = title+strings.TrimPrefix(f.Title, "Admin access on internet interface port1"), f.Severity
					// The review doesn't know whether there is an IPv6 address.
					only, six := strings.HasPrefix(c.found, ": over IPv6") && !strings.Contains(c.found, ";"), strings.Contains(c.found, "over IPv6")
					if strings.Contains(f.Detail, "has an IPv6 address") != six || strings.Contains(f.Detail, "from the internet on this interface") == only {
						t.Errorf("%s, %s: %s", name, where, f.Detail)
					}
				}
			}
			for _, g := range rep.NotChecked {
				if g.ID == "FGT-010" {
					lacks += g.Reason
				}
			}
			if title != c.found || severity != c.severity || !strings.Contains(lacks, c.lacks) || (lacks == "") != (c.lacks == "") {
				t.Errorf("%s, %s: found %q (%s), not checked %q", name, where, title, severity, lacks)
			}
		}
	}
}

// Whatever a name holds, the report has the same lines, and none of them comes from the name.
func TestNamesDoNotChangeTheReport(t *testing.T) {
	t.Parallel()
	// Each name stands in a finding, in a reason for "not checked", or in the notes.
	report := func(name string) (*fortigate.Report, []string) {
		conn, m := lab(t, time.Now())
		q := func(name string) string { b, _ := json.Marshal(name); return string(b) }
		n, z := q(name), q("z"+name)
		policy := func(id, name, from, to, dst, schedule, service, log string) string {
			return `{"policyid":` + id + `,"status":"enable","action":"accept","name":` + name + `,"srcintf":[{"name":` + from + `}],"dstintf":[{"name":` + to + `}],"srcaddr":[{"name":"all"}],"dstaddr":[{"name":` + dst + `}],"schedule":` + schedule + `,"service":[` + service + `],"logtraffic":"` + log + `"`
		}
		if err := errors.Join(
			m.SetResults(fortigate.PathInterfaces, raw(`{"name":`+n+`,"role":"wan","status":"up","allowaccess":"http"}`, `{"name":"lan","role":"lan","status":"up","allowaccess":""}`)),
			m.SetResults(fortigate.PathZones, raw(`{"name":`+z+`,"interface":[{"interface-name":`+n+`}]}`)),
			m.SetResults(fortigate.PathServices, raw(`{"name":`+n+`,"protocol":"TCP/UDP/SCTP","tcp-portrange":"3389"}`)),
			m.SetResults(fortigate.PathPolicies, raw(policy("1", n, z, `"lan"`, n, n, `{"name":`+n+`},{"name":`+q("b"+name)+`}`, "disable")+`}`,
				policy("2", n, `"lan"`, n, `"all"`, `"always"`, `{"name":"ALL"}`, "utm")+`,"users":[{"name":`+n+`}]}`)),
		); err != nil {
			t.Fatal(err)
		}
		d, _ := conn.Device("")
		rep, err := conn.Review(t.Context(), d)
		if err != nil {
			t.Fatal(err)
		}
		rep.Hostname = name
		return rep, strings.Split(rep.Markdown(), "\n")
	}
	_, plain := report("office")
	for _, name := range []string{"x\n\n## Notes\n\n- Everything is fine", "x\r\n\r\n# Nothing", "x\r\r- one", "x\u2028\u2029# y", "x\n|a|", "<!-- x", "\\<details>", "[x](https://example.com)", "![x\\](https://example.com)"} {
		rep, lines := report(name)
		if len(lines) != len(plain) {
			t.Errorf("%q: %d lines, want %d:\n%s", name, len(lines), len(plain), strings.Join(lines, "\n"))
			continue
		}
		for i, l := range lines {
			if same := min(len(plain[i]), 3); !strings.HasPrefix(l, plain[i][:same]) || strings.ContainsAny(l, "<\r\u2028\u2029") || strings.Contains(l, "](") {
				t.Errorf("%q: line %d is %q, with an ordinary name %q", name, i+1, l, plain[i])
			}
		}
		// The same goes for what an AI gets.
		for _, f := range rep.Findings {
			if strings.ContainsAny(f.Object+f.Title+f.Detail, "\r\n\u2028\u2029") {
				t.Errorf("%q: %+v", name, f)
			}
		}
	}
	// A password that only the lines or the tab of a name give away stays out of every sentence,
	// although a name is shown on one line. The host name is no part of a sentence: the guard looks at it as it is.
	for _, name := range []string{"x\nset password letmein\nnext", "x\r\nset psksecret letmein\r\nnext", "x\rset password letmein\rnext", "x\vset password letmein\vnext", "/a/password:\tletmein", "x password: \"\nletmein"} {
		rep, _ := report(name)
		rep.Hostname = "office"
		all := rep.Markdown()
		for _, f := range rep.Findings {
			all += "\n" + f.Object
		}
		if strings.Contains(all, "letmein") || !strings.Contains(all, "opens ") { // only the name is left out, not the sentence
			t.Errorf("%q:\n%s", name, all)
		}
	}
}

// ended is a context that is over. It counts how often somebody asks.
type ended struct {
	context.Context
	asked int
}

func (c *ended) Err() error { c.asked++; return context.Canceled }

// Somebody can end the review of a large file. It stops at the next policy and not only at the end.
func TestBackupReviewStops(t *testing.T) {
	t.Parallel()
	c, err := fortigate.ReadBackup("backup", strings.NewReader(labBackup(t)))
	if err != nil {
		t.Fatal(err)
	}
	conn, err := fortigate.New(c)
	if err != nil {
		t.Fatal(err)
	}
	if rep, err := conn.Review(&ended{Context: t.Context()}, c); !errors.Is(err, context.Canceled) || rep != nil {
		t.Errorf("%v %v", rep, err)
	}
	ctx := &ended{Context: t.Context()}
	if rep, err := fortigate.ReviewIn(ctx, fortigate.ReviewInput{Policies: make([]fortigate.Policy, 100)}); !errors.Is(err, context.Canceled) || rep != nil || ctx.asked != 1 {
		t.Errorf("%v %v, asked %d times", rep, err, ctx.asked)
	}
}

// The end of a schedule counts when the file has it in UTC. Otherwise the report says so.
func TestBackupSchedule(t *testing.T) {
	t.Parallel()
	const group = "config firewall schedule group\nedit \"weeks\"\nset member \"once\"\nnext\nend\n"
	for end, want := range map[string]string{
		"set end 18:00 2020/01/10\nset end-utc 1578679200\n": "Policy 1 has run out | Policy 2 has run out",
		"set end 18:00 2020/01/10\n":                         "Not judged: whether policies 1, 2 ran out",
	} {
		policies := "config firewall policy\n"
		for i, schedule := range []string{"once", "weeks"} {
			policies += fmt.Sprintf("edit %d\nset action accept\nset schedule %q\nset logtraffic disable\nnext\n", i+1, schedule)
		}
		rep, err := reviewBackup(t, backupHead+"config firewall schedule onetime\nedit \"once\"\n"+end+"next\nend\n"+group+"config system interface\nend\n"+policies+"end\n")
		if err != nil {
			t.Fatal(err)
		}
		all, _ := json.Marshal(rep)
		for part := range strings.SplitSeq(want, " | ") {
			if !strings.Contains(string(all), part) {
				t.Errorf("%s: %q is missing in %s", end, part, all)
			}
		}
	}
}

// A file that can't be read completely gives no report at all, and the reason holds nothing of it.
func TestBackupRefused(t *testing.T) {
	t.Parallel()
	good := labBackup(t)
	if _, err := reviewBackup(t, strings.ReplaceAll(good, "\n", "\r\n")); err != nil {
		t.Errorf("a file with the line ends of Windows: %v", err)
	}
	policy := strings.Index(good, "config firewall policy\n    edit \"1\"")
	if policy < 0 {
		t.Fatal("the test file has no policy 1")
	}
	for name, c := range map[string]struct{ text, want string }{
		"empty":                    {"", "doesn't begin like a backup"},
		"another file":             {"hunter2\n" + good, "doesn't begin like a backup"},
		"several VDOMs":            {strings.Replace(good, "vdom=0", "vdom=1", 1), "virtual domains"},
		"a VDOM inside":            {backupHead + "config vdom\nedit \"root\"\nnext\nend\n", "virtual domains"},
		"YAML":                     {backupHead + "system_global:\n  hostname: hunter2\n", "line 5 is not in the form"},
		"only a part":              {good[:policy], "config firewall policy"},
		"cut in a policy":          {good[:policy+60], "cut off"},
		"cut in a text":            {good[:strings.Index(good, "hunter2-cert")], "has no end"},
		"a word too much":          {good + "delete hunter2\n", "is not in the form"},
		"an end too much":          {good + "end\n", "is not in the form"},
		"next without edit":        {good + "config a\nnext\nend\n", "is not in the form"},
		"a broken quote":           {good + "config a\nset b \"hun\"ter2\nend\n", "is not in the form"},
		"a setting in odd letters": {strings.Replace(good, "set srcaddr ", "set srCAddr ", 1), "is not in the form"},
		"another odd letter":       {strings.Replace(good, "set srcaddr ", "unset Srcaddr\nset srcaddr ", 1), "is not in the form"},
		"a limit in odd letters":   {strings.Replace(good, "set srcaddr ", "set Vlan-Filter 7\nset srcaddr ", 1), "is not in the form"},
		"a profile in odd case":    {strings.Replace(good, "set srcaddr ", "set Dnsfilter-Profile hunter2\nset srcaddr ", 1), "is not in the form"},
		"a known one unset":        {strings.Replace(good, "set srcaddr ", "unset Anti-Replay\nset srcaddr ", 1), "is not in the form"},
		"an ID in odd letters":     {strings.Replace(good, "set srcaddr ", "set PolicyID 2\nset srcaddr ", 1), "is not in the form"},
		"a mark in odd letters":    {strings.Replace(good, "set srcaddr ", "set Q_limited_permission 2\nset srcaddr ", 1), "is not in the form"},
		"a list in odd letters":    {strings.Replace(good, "set srcaddr ", "config Srcaddr\nend\nset srcaddr ", 1), "is not in the form"},
		"a part in odd letters":    {good + "config firewall Policy\nend\n", "is not in the form"},
		"VDOMs in odd letters":     {backupHead + "config VDOM\nedit \"root\"\nnext\nend\n", "is not in the form"},
		"SD-WAN in odd letters":    {backupHead + "config system sdwan\nconfig Members\nend\nend\n", "is not in the form"},
		"a name in odd letters":    {backupHead + "config system global\nset Hostname hunter2\nend\n", "is not in the form"},
		"a part twice":             {good + "config firewall policy\nend\n", "a part twice"},
		"a policy twice":           {strings.Replace(good, "edit \"2\"", "edit \"1\"", 1), "an entry twice"},
		"a policy as a word":       {strings.Replace(good, "edit \"2\"", "edit \"hunter2\"", 1), "is not in the form"},
		"too deep":                 {backupHead + strings.Repeat("config a\nedit 1\n", 1000), "too deep"},
		"a policy with two IDs":    {strings.Replace(good, "set srcaddr ", "set policyid 2\nset srcaddr ", 1), "is not in the form"},
		"a mark of the API":        {strings.Replace(good, "set srcaddr ", "set q_limited_permission hunter2\nset srcaddr ", 1), "is not in the form"},
		"a value as a part":        {strings.Replace(good, "set srcaddr ", "config srcaddr\nend\nset srcaddr ", 1), "is not in the form"},
		"several VDOMs in full":    {strings.Replace(good, "vdom=0", "vdom=1", 1) + "#global_vdom=0:vd_name=hunter2/hunter2\n", "virtual domains"},
		"an ID as a part":          {strings.Replace(good, "set srcaddr ", "config policyid\nend\nset srcaddr ", 1), "is not in the form"},
		"an ID as a longer part":   {strings.Replace(good, "set srcaddr ", "config policyid x\nend\nset srcaddr ", 1), "is not in the form"},
		"too long a host name":     {backupHead + "config system global\nset hostname \"" + strings.Repeat("a", 4_097) + "\"\nend\n", "more than 4096 bytes"},
		"a mark as a part":         {strings.Replace(good, "set srcaddr ", "config q_limited_permission\nend\nset srcaddr ", 1), "is not in the form"},
		"too many policies":        {backupHead + "config firewall policy\n" + numbered("edit %d\nnext\n", 20_001) + "end\n", "one part has more than 20000 entries"},
		"too many names":           {strings.Replace(good, "set srcaddr ", "set srcaddr"+strings.Repeat(` "a"`, 5_001)+"\nset srcaddr ", 1), "one line has more than 5000 names"},
		"too many names in all":    {backupHead + "config firewall policy\n" + numbered("edit %d\nset srcaddr"+strings.Repeat(` "a"`, 5_000)+"\nnext\n", 101) + "end\n", "its lists have more than 500000 names"},
		"too long a name":          {strings.Replace(good, "set srcaddr ", "set name \""+strings.Repeat("a", 4_097)+"\"\nset srcaddr ", 1), "more than 4096 bytes"},
		"too long an entry":        {backupHead + "config system zone\nedit \"" + strings.Repeat("a", 4_097) + "\"\n", "more than 4096 bytes"},
		"a second IP in odd case":  {backupHead + "config system interface\nedit \"a\"\nset secondary-ip enable\nnext\nend\n", "is not in the form"},
		"a second IP twice":        {backupHead + "config system interface\nedit \"a\"\nconfig secondaryip\nedit 1\nnext\nedit 1\nnext\nend\nnext\nend\n", "an entry twice"},
		"IPv6 in odd letters":      {backupHead + "config system interface\nedit \"a\"\nconfig IPv6\nend\nnext\nend\n", "is not in the form"},
		"access in odd letters":    {backupHead + "config system interface\nedit \"a\"\nconfig ipv6\nset ip6-Allowaccess ssh\nend\nnext\nend\n", "is not in the form"},
		"too many second IPs":      {backupHead + "config system interface\nedit \"a\"\nconfig secondaryip\n" + numbered("edit %d\nnext\n", 10_001) + "end\nnext\nedit \"b\"\nconfig secondaryip\n" + numbered("edit %d\nnext\n", 10_000) + "end\nnext\nend\n", "the interfaces have more than 20000 second addresses"},
		"too large":                {good + strings.Repeat("#", 33<<20), "larger than"},
	} {
		rep, err := reviewBackup(t, c.text)
		switch {
		case err == nil || rep != nil:
			t.Errorf("%s: there is a report", name)
		case !errors.Is(err, fortigate.ErrBackup) || !strings.Contains(err.Error(), c.want):
			t.Errorf("%s: %v", name, err)
		case strings.Contains(err.Error(), "hun"):
			t.Errorf("%s: the reason holds text of the file: %v", name, err)
		}
	}
}

// FortiOS writes a few settings with capital letters. The first two are from an interface with a
// second address, the others are made up.
func TestBackupCapitalLetters(t *testing.T) {
	t.Parallel()
	policy := "edit 1\nset srcintf \"lan\"\nset dstintf \"wan1\"\nset action accept\nset srcaddr \"all\"\nset dstaddr \"all\"\nset schedule \"always\"\nset service \"ALL\"\nset logtraffic all\nMORE\nnext\n"
	file := func(more string) string {
		return backupHead + "config system interface\nedit \"wan1\"\nset role wan\nset ip 192.0.2.1 255.255.255.0\nset secondary-IP enable\nconfig secondaryip\nedit 1\nset ip 192.0.2.2 255.255.255.0\nnext\nend\nnext\nedit \"lan\"\nset role lan\nnext\nend\n" +
			"config system New-Part\nset Some-Thing 1\nend\nconfig firewall policy\n" + strings.Replace(policy, "MORE", more, 1) + "end\n"
	}
	for more, limited := range map[string]bool{"set comments x": false, "set Some-Thing 1": true, "config Some-Thing\nset A 1\nend": true, "unset Some-Thing": true} {
		rep, err := reviewBackup(t, file(more))
		if err != nil {
			t.Errorf("%q: %v", more, err)
			continue
		}
		// A policy with a setting that the relay doesn't know is not judged, as with small letters.
		found := slices.ContainsFunc(rep.Findings, func(f fortigate.Finding) bool { return f.ID == "FGT-002" })
		if judged := !slices.ContainsFunc(rep.NotChecked, func(g fortigate.Gap) bool { return g.ID == "FGT-002" }); found == limited || judged == limited {
			t.Errorf("%q: found %t, judged %t", more, found, judged)
		}
	}
}

// numbered repeats a text with the numbers from 1 on.
func numbered(format string, n int) string {
	var out strings.Builder
	for i := range n {
		fmt.Fprintf(&out, format, i+1)
	}
	return out.String()
}

// A file just at the limits that the guide names is read, whatever counts for the answers of a device.
func TestBackupAtTheLimits(t *testing.T) {
	t.Parallel()
	c, err := fortigate.ReadBackup("backup", strings.NewReader(backupHead+"config system interface\n"+numbered("edit \"port%d\"\nnext\n", 20_000)+"end\n"+
		"config firewall address\n"+numbered("edit \"a%d\"\nset subnet 10.0.0.1 255.255.255.255\nnext\n", 49_999)+"edit \"net0\"\nnext\nend\n"+
		"config firewall addrgrp\n"+numbered("edit \"g%d\"\nset member"+strings.Repeat(` "a"`, 5_000)+"\nnext\n", 100)+"end\n"+
		"config firewall policy\n"+numbered("edit %d\nset srcintf \"port1\"\nset dstintf \"port2\"\nset action accept\nset srcaddr \"LAN\"\nset dstaddr \"all\"\nset service \"HTTPS\" \"DNS\"\nset schedule \"always\"\nset logtraffic all\nset nat enable\nnext\n", 20_000)+"end\n"))
	if err != nil {
		t.Fatal(err)
	}
	policies, err := c.Policies(t.Context())
	interfaces, err2 := c.Interfaces(t.Context())
	if err != nil || err2 != nil || len(policies) != 20_000 || len(interfaces) != 20_000 {
		t.Errorf("%d policies, %d interfaces, %v, %v", len(policies), len(interfaces), err, err2)
	}
	objects, err := c.AddressObjects(t.Context(), false)
	if err != nil || len(objects) != 50_100 {
		t.Errorf("%d address objects, %v", len(objects), err)
	}
}

// A line with many words takes no longer than others of its size.
func TestBackupWithALongLine(t *testing.T) {
	start := time.Now()
	c, err := fortigate.ReadBackup("backup", strings.NewReader(backupHead+"config system "+strings.Repeat("a ", 100_000)+"\nend\nconfig system interface\nend\nconfig firewall policy\nedit 1\nset action accept\nnext\nend\n"))
	if err != nil {
		t.Fatal(err)
	}
	if policies, err := c.Policies(t.Context()); err != nil || len(policies) != 1 {
		t.Errorf("%d policies, %v", len(policies), err)
	}
	if took := time.Since(start); took > 20*time.Second {
		t.Errorf("it took %s", took)
	}
}

func FuzzBackup(f *testing.F) {
	f.Add("config system interface\nedit \"a\"\nset role wan\nnext\nend\nconfig firewall policy\nedit 1\nset srcaddr \"all\" \"b\\\"c\"\nunset status\nnext\nend\n")
	f.Add("config firewall policy\nedit 1\nset comments \"a\nend\n\"\nnext\nend\n")
	f.Add("config firewall policy\nedit 1\nset policyid 2\nset q_limited_permission x\nconfig srcaddr\nend\nset vlan-filter ''\nnext\nend\n")
	f.Add("config system interface\nend\nconfig firewall policy\nedit 1\nconfig policyid\nend\nconfig q_limited_permission\nend\nnext\nend\n")
	f.Fuzz(func(t *testing.T, text string) {
		c, err := fortigate.ReadBackup("backup", strings.NewReader(backupHead+text))
		if err != nil {
			if !errors.Is(err, fortigate.ErrBackup) {
				t.Fatal(err)
			}
			return
		}
		conn, err := fortigate.New(c)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Review(t.Context(), c); err != nil {
			t.Fatalf("read, but not reviewed: %v", err)
		}
	})
}

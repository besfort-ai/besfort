// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/connectors/fortigate"
)

// A service can be only for certain destinations or applications. Then it opens its ports for sure only
// when the policy leads everywhere. A FortiGate and its backup say the same.
func TestServicesWithLimits(t *testing.T) {
	t.Parallel()
	const everywhere, server = `"dstaddr":[{"name":"all"}]`, `"dstaddr":[{"name":"server"}]`
	limits := map[string][2]string{ // as the FortiGate sends it, and as it stands in the backup
		"none":        {`"iprange":"0.0.0.0","fqdn":"","app-service-type":"disable"`, ""},
		"empty":       {`"iprange":"","fqdn":null,"app-service-type":""`, "set iprange 0.0.0.0\nset fqdn ''\nset app-service-type disable"},
		"range":       {`"iprange":"192.0.2.1-192.0.2.9"`, "set iprange 192.0.2.1-192.0.2.9"},
		"name":        {`"fqdn":"srv.example.com"`, `set fqdn "srv.example.com"`},
		"application": {`"app-service-type":"app-id","application":[{"id":15832}]`, "set app-service-type app-id\nset application 15832"},
		"category":    {`"app-service-type":"app-category","app-category":[{"id":7}]`, "set app-service-type app-category\nset app-category 7"},
	}
	for _, c := range []struct {
		limit, policy, port string
		found, some, open   bool // open: nobody can tell
	}{
		{"none", server, "3389", true, false, false}, {"empty", server, "3389", true, false, false},
		{"range", everywhere, "3389", true, true, false}, {"name", everywhere, "3389", true, true, false},
		{"range", server, "3389", false, false, true}, {"name", server, "3389", false, false, true},
		{"application", everywhere, "3389", false, false, true}, {"category", server, "3389", false, false, true},
		{"range", server, "443", false, false, false}, {"application", server, "443", false, false, true}, // nobody knows which ports an application takes
		{"range", `"dstaddr":[{"name":"server"}],"dstaddr-negate":"enable"`, "3389", false, false, true},
		{"range", `"srcaddr":[{"name":"server"}],"srcaddr6":[{"name":"all"}],"dstaddr":[{"name":"all"}],"dstaddr6":[{"name":"all"}]`, "3389", false, false, true}, // everybody only over IPv6
		{"range", `"dstaddr":[],"srcaddr6":[{"name":"all"}],"dstaddr6":[{"name":"all"}]`, "3389", false, false, true},                                             // the range is for IPv4
	} {
		for _, name := range []string{"Own", "RDP", "Group", "Outer"} { // FortiOS's own service too, and in groups
			own := name
			if name != "RDP" {
				own = "Own"
			}
			conn, m := lab(t, time.Now())
			if err := errors.Join(
				m.SetResults(fortigate.PathServices, raw(`{"name":"`+own+`","protocol":"TCP/UDP/SCTP","tcp-portrange":"`+c.port+`",`+limits[c.limit][0]+`}`)),
				m.SetResults(fortigate.PathServiceGroups, raw(`{"name":"Group","member":[{"name":"`+own+`"}]}`, `{"name":"Outer","member":[{"name":"Group"}]}`)),
				m.SetResults(fortigate.PathAddresses, raw(`{"name":"server","type":"ipmask","subnet":"192.0.2.10 255.255.255.255"}`)),
				m.SetResults(fortigate.PathPolicies, raw(`{"policyid":1,"status":"enable","action":"accept","srcintf":[{"name":"port1"}],"dstintf":[{"name":"port2"}],"srcaddr":[{"name":"all"}],"service":[{"name":"`+name+`"}],"schedule":"always","logtraffic":"all",`+c.policy+`}`)),
			); err != nil {
				t.Fatal(err)
			}
			d, _ := conn.Device("")
			live, err := conn.Review(t.Context(), d)
			if err != nil {
				t.Fatal(err)
			}
			reports := map[string]*fortigate.Report{"FortiGate": live}
			if to := map[string]string{everywhere: "all", server: "server"}[c.policy]; to != "" {
				if reports["backup"], err = reviewBackup(t, backupHead+`config system interface
edit "port1"
set vdom "root"
set role wan
next
edit "port2"
set vdom "root"
set role lan
next
end
config firewall address
edit "server"
set subnet 192.0.2.10 255.255.255.255
next
end
config firewall service custom
edit "`+own+`"
set tcp-portrange `+c.port+`
`+limits[c.limit][1]+`
next
end
config firewall service group
edit "Group"
set member "`+own+`"
next
edit "Outer"
set member "Group"
next
end
config firewall policy
edit 1
set srcintf "port1"
set dstintf "port2"
set action accept
set srcaddr "all"
set dstaddr "`+to+`"
set schedule "always"
set service "`+name+`"
set logtraffic all
next
end
`); err != nil {
					t.Fatal(err)
				}
			}
			only := map[bool]string{true: "RDP (", false: "RDP in Own ("}[name == "RDP"] + map[string]string{"range": "192.0.2.1-192.0.2.9", "name": "srv.example.com"}[c.limit]
			for from, rep := range reports {
				detail := opensRDP(rep)
				if (detail != "") != c.found || strings.Contains(detail, " Only for certain destinations: "+only+").") != c.some || notJudged(rep) != c.open {
					t.Errorf("%s: %+v as %s: found %q, not checked %v", from, c, name, detail, rep.NotChecked)
				}
			}
			list := answer(t, conn, "list_service_objects")
			for limit, want := range map[string]string{"range": `"only_to":["192.0.2.1-192.0.2.9"]`, "name": `"only_to":["srv.example.com"]`, "application": `"by_application":true`, "category": `"by_application":true`} {
				if strings.Contains(list, want) != (limit == c.limit || strings.HasPrefix(want, `"by`) && strings.Contains("application category", c.limit)) {
					t.Errorf("%s: %s in %s", c.limit, want, list)
				}
			}
		}
	}
}

// Beside a service without a limit, only what is really limited is called so.
func TestLimitedBesideOpenServices(t *testing.T) {
	t.Parallel()
	const everywhere, server = `"dstaddr":[{"name":"all"}]`, `"dstaddr":[{"name":"server"}]`
	service := func(name, ports, more string) string {
		return `{"name":"` + name + `","protocol":"TCP/UDP/SCTP",` + ports + more + `}`
	}
	const limited, elsewhere = `,"iprange":"192.0.2.1"`, `,"iprange":"192.0.2.2","fqdn":"srv.example.com"`
	services := raw(service("LimRDP", `"tcp-portrange":"3389"`, limited), service("AlsoRDP", `"tcp-portrange":"3389"`, elsewhere), service("LimSSH", `"tcp-portrange":"22"`, elsewhere),
		service("LimBoth", `"tcp-portrange":"22 3389"`, limited), service("LimNames", `"udp-portrange":"137"`, limited), service("LimWeb", `"tcp-portrange":"443"`, limited), service("LimTFTP", `"udp-portrange":"69"`, limited),
		service("OpenRDP", `"tcp-portrange":"3389"`, ""), service("OpenSSH", `"tcp-portrange":"22"`, ""), service("SAMBA", `"tcp-portrange":"139"`, ""), service("NETBIOS", `"udp-portrange":"137-138"`, ""), service("TELNET", `"tcp-portrange":"23"`, limited),
		service("SSH", `"tcp-portrange":"22 3389"`, ""), service("SMB", `"tcp-portrange":"445","udp-portrange":"69"`, ""), service("Wide", `"tcp-portrange":"1-65535"`, ""), service("AlmostWide", `"tcp-portrange":"23-65535"`, ""),
		service("Unreadable", `"tcp-portrange":"3389 many"`, limited), service("FTP", `"tcp-portrange":"21 many"`, ""), `{"name":"LimTCP","protocol":"IP","protocol-number":6,"iprange":"192.0.2.1"}`, `{"name":"LimAll","protocol":"IP","protocol-number":0,"iprange":"192.0.2.1"}`,
		`{"name":"Everything","protocol":"IP","protocol-number":0}`, `{"name":"EveryTCP","protocol":"IP","protocol-number":6}`)
	const only, end = " Only for certain destinations: ", " Its end date is 1 Jan 2027 00:00 UTC."
	const everyTCP = "FTP, SSH, TELNET, NetBIOS, SNMP, LDAP, SMB, MS-SQL, WINS, MYSQL, RDP, VNC"
	unsure := regexp.MustCompile(`Gone|Unreadable|\bFTP`)
	for _, c := range []struct{ members, title, only, serverTitle string }{ // serverTitle: with a policy to one server
		{"LimRDP OpenSSH", "G (SSH, RDP)", "RDP in LimRDP (192.0.2.1).", "G (SSH)"},
		{"OpenSSH LimRDP", "G (SSH, RDP)", "RDP in LimRDP (192.0.2.1).", "G (SSH)"},
		{"LimRDP OpenRDP", "G (RDP)", "", "G (RDP)"},
		{"OpenRDP LimRDP", "G (RDP)", "", "G (RDP)"},
		{"LimRDP LimSSH", "G (RDP, SSH)", "RDP in LimRDP (192.0.2.1), SSH in LimSSH (192.0.2.2, srv.example.com).", ""},
		{"LimRDP AlsoRDP", "G (RDP)", "RDP in LimRDP (192.0.2.1) and in other services.", ""},
		{"LimRDP LimBoth OpenSSH", "G (SSH, RDP)", "RDP in LimRDP (192.0.2.1) and in other services.", "G (SSH)"},
		{"LimWeb OpenSSH", "G (SSH)", "", "G (SSH)"},
		{"LimRDP Everything", "G (ALL, RDP)", "", "G (ALL)"},
		{"LimRDP EveryTCP", "G (ALL_TCP, RDP)", "", "G (ALL_TCP)"},
		{"LimTFTP EveryTCP", "G (ALL_TCP, TFTP)", "TFTP in LimTFTP (192.0.2.1).", "G (ALL_TCP)"}, // TFTP is UDP
		{"LimNames SAMBA", "G (SAMBA, NetBIOS)", "", "G (SAMBA)"},
		{"LimNames NETBIOS", "G (NETBIOS, NetBIOS)", "", "G (NETBIOS)"},
		{"TELNET OpenSSH", "G (SSH, TELNET)", "TELNET (192.0.2.1).", "G (SSH)"},
		// Somebody added a port to FortiOS's own SSH and SMB.
		{"LimRDP SSH", "G (SSH, RDP)", "", "G (SSH, RDP)"},
		{"LimTFTP SMB", "G (SMB, TFTP)", "", "G (SMB, TFTP)"},
		{"LimTCP Wide", "G (" + everyTCP + ", ALL_TCP)", "", "G (" + everyTCP + ")"},
		{"LimTCP AlmostWide", "G (" + strings.TrimPrefix(everyTCP, "FTP, SSH, ") + ", ALL_TCP)", "ALL_TCP in LimTCP (192.0.2.1).", "G (" + strings.TrimPrefix(everyTCP, "FTP, SSH, ") + ")"},
		{"LimAll EveryTCP", "G (ALL_TCP, ALL)", "ALL in LimAll (192.0.2.1).", "G (ALL_TCP)"},
		{"LimAll Everything", "G (ALL)", "", "G (ALL)"},
		// Nobody can tell all of these.
		{"LimRDP Gone", "G (RDP)", "RDP in LimRDP (192.0.2.1).", ""},
		{"Unreadable", "G (RDP)", "RDP in Unreadable (192.0.2.1).", ""},
		{"LimRDP FTP", "G (FTP, RDP)", "RDP in LimRDP (192.0.2.1).", "G (FTP)"},
	} {
		var members []string
		for _, m := range strings.Fields(c.members) {
			members = append(members, `{"name":"`+m+`"}`)
		}
		for _, policy := range []string{everywhere, server} {
			// In one group, in a group in a group, side by side in the policy, and the first one twice.
			for _, how := range []string{`{"name":"G"}`, `{"name":"Outer"}`, strings.Join(members, ","), members[0] + `,{"name":"G"}`} {
				conn, m := lab(t, time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC))
				if err := errors.Join(
					m.SetResults(fortigate.PathServices, services),
					m.SetResults(fortigate.PathServiceGroups, raw(`{"name":"G","member":[`+strings.Join(members, ",")+`]}`, `{"name":"Outer","member":[{"name":"G"}]}`)),
					m.SetResults(fortigate.PathAddresses, raw(`{"name":"server","type":"ipmask","subnet":"192.0.2.10 255.255.255.255"}`)),
					m.SetResults(fortigate.PathPolicies, raw(`{"policyid":1,"status":"enable","action":"accept","srcintf":[{"name":"port1"}],"dstintf":[{"name":"port2"}],"srcaddr":[{"name":"all"}],"service":[`+how+`],"schedule":"always","logtraffic":"all","policy-expiry":"enable","policy-expiry-date-utc":"1798761600",`+policy+`}`)),
				); err != nil {
					t.Fatal(err)
				}
				d, _ := conn.Device("")
				rep, err := conn.Review(t.Context(), d)
				if err != nil {
					t.Fatal(err)
				}
				var title, detail string
				for _, f := range rep.Findings {
					if f.ID == "FGT-003" {
						title, detail = f.Title, f.Detail
					}
				}
				if policy == everywhere && strings.Contains(how, `"name":"G"`) && notJudged(rep) != unsure.MatchString(c.members) {
					t.Errorf("%s in %s: named under not checked: %v", c.members, how, notJudged(rep))
				}
				want, limits := c.title, c.only
				if policy == server {
					want, limits = c.serverTitle, ""
				}
				if (title != "") != (want != "") {
					t.Errorf("%s to %s in %s: %q", c.members, policy, how, title)
				}
				if how == `{"name":"G"}` && want != "" && title != "Policy 1 opens "+want+" to the whole internet" {
					t.Errorf("%s to %s: %q, want %q", c.members, policy, title, want)
				}
				rest := end // the whole end of the sentence, so nothing else is said about limits
				if limits != "" {
					rest = only + limits + end
				}
				if title != "" && (!strings.HasSuffix(detail, rest) || limits == "" && strings.Contains(detail, only)) {
					t.Errorf("%s to %s in %s: %q, want %q", c.members, policy, how, detail, limits)
				}
			}
		}
	}
}

// A group is not one of FortiOS's own services, whatever it is called.
func TestGroupWithTheNameOfAService(t *testing.T) {
	t.Parallel()
	for ports, found := range map[string]bool{"443": false, "3389": true} {
		conn, m := lab(t, time.Now())
		if err := errors.Join(
			m.SetResults(fortigate.PathServices, raw(`{"name":"Own","protocol":"TCP/UDP/SCTP","tcp-portrange":"`+ports+`"}`)),
			m.SetResults(fortigate.PathServiceGroups, raw(`{"name":"RDP","member":[{"name":"Own"}]}`)),
			m.SetResults(fortigate.PathPolicies, raw(`{"policyid":1,"status":"enable","action":"accept","srcintf":[{"name":"port1"}],"dstintf":[{"name":"port2"}],"srcaddr":[{"name":"all"}],"dstaddr":[{"name":"all"}],"service":[{"name":"RDP"}],"schedule":"always","logtraffic":"all"}`)),
		); err != nil {
			t.Fatal(err)
		}
		d, _ := conn.Device("")
		rep, err := conn.Review(t.Context(), d)
		if err != nil {
			t.Fatal(err)
		}
		if opensRDP(rep) != "" != found || notJudged(rep) {
			t.Errorf("port %s in a group with the name RDP: %+v", ports, rep.Findings)
		}
	}
}

// A service opens its ports to the internet whatever it is called, and also inside a group.
func TestOwnServicesOpenToTheInternet(t *testing.T) {
	t.Parallel()
	const services = `[
		{"name":"Remote","protocol":"TCP/UDP/SCTP","tcp-portrange":"3389","udp-portrange":"","sctp-portrange":""},
		{"name":"Range","protocol":"TCP/UDP/SCTP","tcp-portrange":"8000 3300-3400:1024-65535","udp-portrange":"","sctp-portrange":""},
		{"name":"Twice","protocol":"TCP/UDP/SCTP","tcp-portrange":"3389 3380-3390","udp-portrange":"3389","sctp-portrange":""},
		{"name":"Monitor","protocol":"TCP/UDP/SCTP","tcp-portrange":"","udp-portrange":"161","sctp-portrange":""},
		{"name":"Shop","protocol":"TCP/UDP/SCTP","tcp-portrange":"8443:3389 33890 3390-5899","udp-portrange":"22","sctp-portrange":"3389"},
		{"name":"Traps","protocol":"TCP/UDP/SCTP","tcp-portrange":"161-162","udp-portrange":"162","sctp-portrange":""},
		{"name":"Browser","protocol":"TCP/UDP/SCTP","tcp-portrange":"1434","udp-portrange":"1512","sctp-portrange":""},
		{"name":"Everything","protocol":"IP","protocol-number":0},
		{"name":"Tunnel","protocol":"IP","protocol-number":47},
		{"name":"Ping","protocol":"ICMP","icmptype":8,"icmpcode":0},
		{"name":"RDP","protocol":"TCP/UDP/SCTP","tcp-portrange":"3389","udp-portrange":"","sctp-portrange":""},
		{"name":"Odd","protocol":"TCP/UDP/SCTP","tcp-portrange":"web","udp-portrange":"","sctp-portrange":""},
		{"name":"Proxy","protocol":"ALL"},
		{"name":"Half","protocol":"TCP/UDP/SCTP","tcp-portrange":"443","udp-portrange":"","sctp-portrange":""},
		{"name":"Part","protocol":"TCP/UDP/SCTP","tcp-portrange":"3389","udp-portrange":"","sctp-portrange":""},
		{"name":"Datagram","protocol":"TCP/UDP/SCTP","tcp-portrange":"","udp-portrange":"3389","sctp-portrange":""},
		{"name":"Directory","protocol":"TCP/UDP/SCTP","tcp-portrange":"","udp-portrange":"389","sctp-portrange":""}]`
	const groups = `[
		{"name":"Office","member":[{"name":"Shop"},{"name":"Inner"}]},
		{"name":"Inner","member":[{"name":"Remote"},{"name":"Monitor"}]},
		{"name":"Web","member":[{"name":"Shop"},{"name":"Ping"}]},
		{"name":"Circle","member":[{"name":"Shop"},{"name":"Circle"}]},
		{"name":"Lost","member":[{"name":"Shop"},{"name":"Gone"}]},
		{"name":"Both","member":[{"name":"Gone"},{"name":"Remote"}]}]`
	for _, c := range []struct{ services, found, notChecked string }{
		{"RDP", "RDP", ""},
		{"Remote", "Remote (RDP)", ""},
		{"Range", "Range (MYSQL, RDP)", ""},
		{"Twice", "Twice (RDP)", ""},
		{"Monitor", "Monitor (SNMP)", ""},
		{"Everything", "Everything (ALL)", ""},
		{"Office", "Office (RDP, SNMP)", ""},
		{"Shop,Remote", "Remote (RDP)", ""},
		{"Traps", "Traps (SNMP)", ""},
		{"Browser", "Browser (MS-SQL, WINS)", ""},
		{"Datagram", "Datagram (RDP)", ""},
		{"Directory", "Directory (LDAP)", ""},
		{"Both", "Both (RDP)", "policy 1 (In) with Both"}, // what is known is found, and the rest is said
		{"Remote,Gone", "Remote (RDP)", "policy 1 (In) with Gone"},
		{"Part", "Part (RDP)", "policy 1 (In) with Part"}, // without its SCTP ports, see below
		{"Shop", "", ""},
		{"Tunnel,Ping,Web", "", ""},
		{"Odd", "", "policy 1 (In) with Odd"},
		{"Proxy", "", "policy 1 (In) with Proxy"},
		{"Half", "", "policy 1 (In) with Half"},
		{"Gone,Shop", "", "policy 1 (In) with Gone"},
		{"Lost", "", "policy 1 (In) with Lost"},
		{"Circle", "", "policy 1 (In) with Circle. The relay cannot tell"},
		{"RDP,Remote", "opens RDP to", "policy 1 (In) with Remote. The services could not be read"}, // hidden below
	} {
		conn, m := lab(t, time.Now())
		policy := `[{"policyid":1,"name":"In","status":"enable","action":"accept","srcintf":[{"name":"port1"}],"dstintf":[{"name":"port2"}],"srcaddr":[{"name":"all"}],"dstaddr":[{"name":"LAN-Net"}],
			"schedule":"always","logtraffic":"all","service":[{"name":"` + strings.ReplaceAll(c.services, ",", `"},{"name":"`) + `"}]}]`
		for path, text := range map[string]string{fortigate.PathPolicies: policy, fortigate.PathServices: services, fortigate.PathServiceGroups: groups} {
			var v []any
			if err := json.Unmarshal([]byte(text), &v); err != nil {
				t.Fatal(err)
			}
			if err := m.SetResults(path, v); err != nil {
				t.Fatal(err)
			}
		}
		if c.services == "Half" {
			m.LeaveOut = map[string][]string{fortigate.PathServices: {"tcp-portrange"}}
		}
		if c.services == "Part" {
			m.LeaveOut = map[string][]string{fortigate.PathServices: {"sctp-portrange"}}
		}
		if c.services == "RDP,Remote" {
			m.Hidden = map[string]bool{fortigate.PathServices: true}
		}
		d, _ := conn.Device("")
		r, err := conn.Review(t.Context(), d)
		if err != nil {
			t.Fatal(err)
		}
		found, notChecked := "", ""
		for _, f := range r.Findings {
			if f.ID == "FGT-003" {
				found += f.Title
			}
		}
		for _, g := range r.NotChecked {
			if g.ID == "FGT-003" {
				notChecked += g.Reason
			}
		}
		if (c.found == "") != (found == "") || !strings.Contains(found, c.found) || (c.notChecked == "") != (notChecked == "") || !strings.Contains(notChecked, c.notChecked) {
			t.Errorf("%s: found %q, not checked %q", c.services, found, notChecked)
		}
		note := slices.ContainsFunc(r.Notes, func(n string) bool {
			return strings.HasPrefix(n, "The services could not be read") && strings.Contains(n, "The reason: ") && strings.Contains(n, "HTTP 403")
		})
		if note != m.Hidden[fortigate.PathServices] {
			t.Errorf("%s: the notes say why the services could not be read: %t. %q", c.services, note, r.Notes)
		}
	}
}

// With many policies the sentence holds only their numbers.
func TestManyPoliciesWithUnknownServices(t *testing.T) {
	t.Parallel()
	for n, want := range map[int]string{2: "policies 1 (In1) with Gone, Lost, 2 (In2) with Gone, Lost", 6: "policies 1, 2, 3, 4, 5, 6"} {
		conn, m := lab(t, time.Now())
		var policies []json.RawMessage
		for i := 1; i <= n; i++ {
			policies = append(policies, json.RawMessage(fmt.Sprintf(`{"policyid":%d,"name":"In%d","status":"enable","action":"accept","srcintf":[{"name":"port1"}],"dstintf":[{"name":"port2"}],
				"srcaddr":[{"name":"all"}],"dstaddr":[{"name":"LAN-Net"}],"service":[{"name":"Gone"},{"name":"Lost"}],"schedule":"always","logtraffic":"all"}`, i, i)))
		}
		if err := m.SetResults(fortigate.PathPolicies, policies); err != nil {
			t.Fatal(err)
		}
		d, _ := conn.Device("")
		r, err := conn.Review(t.Context(), d)
		if err != nil {
			t.Fatal(err)
		}
		reason := ""
		for _, g := range r.NotChecked {
			if g.ID == "FGT-003" {
				reason += g.Reason
			}
		}
		if !strings.Contains(reason, " in "+want+". ") {
			t.Errorf("%d policies: %q, want %q", n, reason, want)
		}
	}
}

// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate_test

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/connectors/fortigate"
	"github.com/besfort-ai/besfort/internal/guard"
)

// adminBackup is a backup with these accounts.
func adminBackup(accounts string) string {
	return backupHead + rulesOn + accounts + "config system interface\n    edit \"port1\"\n        set role lan\n    next\nend\nconfig firewall policy\nend\n"
}

const manyAdmins = `config system accprofile
    edit "prof_admin"
        set sysgrp read-write
    next
    edit "read|only"
        set secfabgrp read
        config fwgrp-permission
            set policy read
        end
    next
end
config system admin
    edit "admin"
        set accprofile "super_admin"
        set vdom "root"
        set password ENC SH2hunter2-password
    next
    edit "anna"
        set trusthost1 192.168.10.0 255.255.255.0
        set trusthost3 192.168.20.7 255.255.255.255
        set trusthost5 192.168.30.1 0.0.0.0
        set ip6-trusthost1 2001:db8::/32
        set ip6-trusthost2 ::/0
        set accprofile "super_admin"
        set comments "hunter2-comment"
        set vdom "root"
        set two-factor fortitoken
        set fortitoken "hunter2-token"
        set email-to "hunter2@example.com"
        set sms-phone "hunter2-phone"
        set ssh-public-key1 "ssh-ed25519 hunter2-ssh"
        set password ENC SH2hunter2-password
    next
    edit "every | one"
        set remote-auth enable
        set trusthost1 0.0.0.0 0.0.0.0
        set accprofile "read|only"
        set accprofile-override enable
        set wildcard enable
        set remote-group "hunter2-group"
    next
    edit "card"
        set peer-auth enable
        set peer-group "hunter2-peer"
        set accprofile "read|only"
        set trusthost1 192.168.10.0 somewhere
        set ssh-public-key1 ''
    next
    edit "chris"
        set remote-auth enable
        set accprofile "super_admin_readonly"
        set remote-group "hunter2-group"
        set password ENC SH2hunter2-password
    next
    edit "dana"
        set peer-auth enable
        set peer-group "hunter2-peer"
        set accprofile "prof_admin"
        set two-factor sms
        set password ENC SH2hunter2-password
    next
    edit "emil"
        set remote-auth enable
        set accprofile "gone"
        set two-factor fortitoken-cloud
        set ssh-public-key3 "ssh-ed25519 hunter2-ssh"
    next
    edit "fay"
        set accprofile "prof_admin"
        set two-factor something-new
    next
    edit "gus"
        set accprofile "prof_admin"
        set ssh-public-key2 "ssh-ed25519 hunter2-ssh"
        set ssh-public-key1 ''
        set password ENC SH2hunter2-password
    next
end
config system sso-admin
    edit "ben@example.com"
        set accprofile "super_admin"
        set vdom "root"
    next
end
config system api-user
    edit "monitoring"
        set comments "hunter2-comment"
        set api-key ENC SH2hunter2-key
        set accprofile "read|only"
        set vdom "root"
        config trusthost
            edit 1
                set ipv4-trusthost 192.168.10.5 255.255.255.255
            next
            edit 2
                set type ipv6-trusthost
                set ipv6-trusthost 2001:db8::5/128
            next
            edit 3
                set ipv4-trusthost 192.168.10.6 255.255.255.255
            next
        end
    next
    edit "old script"
        set api-key ENC SH2hunter2-key
        set accprofile "super_admin"
    next
    edit "open | after all"
        set accprofile "prof_admin"
        config trusthost
            edit 1
                set ipv4-trusthost 192.168.10.5 255.255.255.255
            next
            edit 2
            next
            edit 3
                set type ipv6-trusthost
                set ipv6-trusthost 2001:db8::5/128
            next
            edit 4
                set type ipv6-trusthost
            next
        end
    next
    edit "strange"
        config trusthost
            edit 1
                set type new
            next
        end
    next
end
`

func TestAdminsOfABackup(t *testing.T) {
	t.Parallel()
	rep, err := reviewBackup(t, adminBackup(manyAdmins))
	if err != nil {
		t.Fatal(err)
	}
	const start, end = "## Who can sign in", "## Notes"
	text := rep.Markdown()
	text = text[strings.Index(text, start):strings.Index(text, end)]
	for _, want := range []string{
		"**Admins: 10.** With all rights: 3. With no limit for IPv4 addresses: 7. With a password or an SSH key and no second factor: 5.",
		"| admin | super_admin: all rights | password | none | no limit | no limit |",
		"| anna | super_admin: all rights | password, or an SSH key | fortitoken, but not with the SSH key | 2 networks | 1 network |",
		`| every \| one | read\|only, or what the other system says | another system, everybody it lets in | not asked by the FortiGate | no limit | no limit |`,
		`| card | read\|only | certificate | not asked by the FortiGate | not clear | no limit |`,
		"| chris | super_admin_readonly | another system, or the password here when that system can't be reached | none | no limit | no limit |",
		"| dana | prof_admin | certificate, or a password | sms | no limit | no limit |",
		"| emil | not clear | another system, or an SSH key | fortitoken-cloud, but not with the SSH key | no limit | no limit |",
		"| fay | prof_admin | password | not clear | no limit | no limit |",
		"| gus | prof_admin | password, or an SSH key | none | no limit | no limit |",
		"| ben@example.com | super_admin: all rights | single sign-on | not asked by the FortiGate | not set here | not set here |",
		"it can ask for a second factor of its own",
		"**Keys for programs: 4.** With all rights: 1. With no limit for IPv4 addresses: 2.",
		`| monitoring | read\|only | 2 networks | 1 network |`,
		`| open \| after all | prof_admin | no limit | no limit |`,
		"| old script | super_admin: all rights | no limit | no limit |",
		"| strange | not in the backup | not clear | not clear |",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("missing: %s", want)
		}
	}
	for _, wrong := range []string{"Single sign-on is on", "has no admins in its part"} {
		if strings.Contains(text, wrong) {
			t.Errorf("too much: %s", wrong)
		}
	}
	if t.Failed() {
		t.Log(text)
	}
	odd, err := reviewBackup(t, adminBackup(strings.Replace(manyAdmins, `edit "gus"`, `edit "_gus_<b>|"`, 1)))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(odd.Markdown(), `| &#95;gus&#95;&lt;b>\| | prof_admin | `) {
		t.Errorf("a name is more than text:\n%s", odd.Markdown())
	}
	raw, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	for _, all := range []string{string(raw), rep.Markdown()} {
		if i := strings.Index(all, "hunter2"); i >= 0 {
			t.Errorf("a value that nobody may see: %.60q", all[i:])
		}
		if strings.Contains(all, "192.168.") || strings.Contains(all, "2001:db8") {
			t.Error("the report has the address of an admin")
		}
	}
	if got := rep.Admins.People[0]; got.Name != "admin" || !got.AllRights || rep.Admins.People[5].AllRights || rep.Admins.People[5].Everybody || !rep.Admins.People[2].Everybody {
		t.Errorf("%+v", rep.Admins.People)
	}
	// The report goes through the relay's check before anybody sees it.
	if res, err := guard.Check(rep, 0); err != nil || len(res.Warnings) > 0 || !strings.Contains(string(res.JSON), `"api_users"`) {
		t.Errorf("%v, %v", res.Warnings, err)
	}
}

// Every field that Fortinet's command reference has for an account, each with a value of its own. The
// report changes only for those it is about, and shows none of the others.
func TestEveryFieldOfAnAdmin(t *testing.T) {
	t.Parallel()
	report := func(line string) string {
		t.Helper()
		if !strings.Contains(line, " accprofile ") { // no account has a setting twice
			line = "        set accprofile \"readers\"\n" + line
		}
		rep, err := reviewBackup(t, adminBackup("config system accprofile\n    edit \"readers\"\n    next\n    edit \"others\"\n    next\nend\nconfig system admin\n    edit \"anna\"\n"+line+"    next\nend\n"))
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(rep.Admins)
		return string(raw)
	}
	before := report("")
	read := map[string]string{"accprofile": `"others"`, "accprofile-override": "enable", "two-factor": "email", "remote-auth": "enable", "peer-auth": "enable",
		"ssh-public-key1": `"hunter2"`, "ssh-public-key2": `"hunter2"`, "ssh-public-key3": `"hunter2"`}
	for i := range 10 {
		read[fmt.Sprintf("trusthost%d", i+1)], read[fmt.Sprintf("ip6-trusthost%d", i+1)] = "192.0.2.0 255.255.255.0", "2001:db8::/32"
	}
	for _, field := range slices.Sorted(maps.Keys(read)) {
		if got := report("        set " + field + " " + read[field] + "\n"); got == before || strings.Contains(got, "hunter2") {
			t.Errorf("%s changes nothing, or shows its value: %s", field, got)
		}
		if report("        set "+field+" "+read[field]+"\n        unset "+field+"\n") == before && field != "accprofile" {
			continue
		} else if field != "accprofile" {
			t.Errorf("%s: put back, and the report isn't", field)
		}
	}
	if got := report("        set two-factor disable\n"); got != before {
		t.Errorf("two-factor disable: %s", got)
	}
	for _, field := range strings.Fields("allow-remove-admin-session comments email-to force-password-change fortitoken guest-auth guest-lang guest-usergroups old-password password password-expire " +
		"peer-group remote-group schedule sms-custom-server sms-phone sms-server ssh-certificate two-factor-authentication two-factor-notification vdom vdom-override new-field") {
		if got := report("        set " + field + " \"hunter2\"\n"); got != before {
			t.Errorf("%s: %s", field, got)
		}
	}
}

func TestBackupWithoutAdmins(t *testing.T) {
	t.Parallel()
	for name, x := range map[string]struct{ accounts, note string }{
		"none":                {"", "The backup says nothing about the admins"},
		"an empty part":       {"config system admin\nend\n", "The backup says nothing about the admins"},
		"only with a key":     {"config system api-user\n    edit \"a\"\n    next\nend\n", ""},
		"only single sign-on": {"config system sso-forticloud-admin\n    edit \"a\"\n    next\nend\n", ""},
	} {
		rep, err := reviewBackup(t, adminBackup(x.accounts))
		if err != nil {
			t.Fatal(err)
		}
		if said := strings.Contains(strings.Join(rep.Notes, " "), "The backup says nothing about the admins"); said != (x.note != "") || said != (rep.Admins == nil) || said == strings.Contains(rep.Markdown(), "Who can sign in") {
			t.Errorf("%s: %+v, %q", name, rep.Admins, rep.Notes)
		}
	}
	// Nobody asks a FortiGate for its admins, and nobody says anything about them.
	conn, m := lab(t, time.Now())
	d, _ := conn.Device("")
	rep, err := conn.Review(t.Context(), d)
	if err != nil || rep.Admins != nil || strings.Contains(rep.Markdown(), "admins of the FortiGate") {
		t.Errorf("%v, %+v", err, rep.Admins)
	}
	for path := range m.Requests {
		if strings.Contains(path, "admin") || strings.Contains(path, "api-user") {
			t.Errorf("the relay asks for %s", path)
		}
	}
}

// Broken or endless accounts end the reading as everywhere else, and the error shows nothing of them.
func TestBackupWithOddAdmins(t *testing.T) {
	t.Parallel()
	many := func(n int, entry string) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, "    edit \"%d\"\n%s    next\n", i, entry)
		}
		return b.String()
	}
	hosts := func(n int) string { return "        config trusthost\n" + many(n, "") + "        end\n" }
	for name, x := range map[string]struct{ accounts, want string }{
		"twice the same":      {"config system admin\n    edit \"hunter2\"\n    next\n    edit \"hunter2\"\n    next\nend\n", "holds an entry twice"},
		"the part twice":      {"config system admin\nend\nconfig system admin\nend\n", "holds a part twice"},
		"capital letters":     {"config system admin\n    edit \"a\"\n        set TrustHost1 hunter2\n    next\nend\n", "is not in the form of a backup"},
		"capitals in a part":  {"config system api-user\n    edit \"a\"\n        config TrustHost\n        end\n    next\nend\n", "is not in the form of a backup"},
		"a long name":         {"config system admin\n    edit \"" + strings.Repeat("hunter2", 1000) + "\"\n    next\nend\n", "a name or value has more than"},
		"a long value":        {"config system admin\n    edit \"a\"\n        set accprofile \"" + strings.Repeat("hunter2", 1000) + "\"\n    next\nend\n", "a name or value has more than"},
		"a name over lines":   {"config system admin\n    edit \"a\n        set comments hunter2\"\n    next\nend\n", "is not in the form of a backup"},
		"too many admins":     {"config system admin\n" + many(20_001, "") + "end\n", "one part has more than"},
		"too many addresses":  {"config system api-user\n" + many(3, hosts(7_000)) + "end\n", "the API users have more than 20000 trusted hosts"},
		"a trusthost outside": {"config system api-user\n    config trusthost\n    end\nend\n", ""},
	} {
		_, err := fortigate.ReadBackup("backup", strings.NewReader(adminBackup(x.accounts)))
		if (err == nil) != (x.want == "") || err != nil && (!strings.Contains(err.Error(), x.want) || strings.Contains(err.Error(), "hunter2")) {
			t.Errorf("%s: %v, want %s", name, err, x.want)
		}
	}
}

func TestSingleSignOnOfABackup(t *testing.T) {
	t.Parallel()
	const local, sso = "config system admin\n    edit \"a\"\n    next\nend\n", "config system sso-admin\n    edit \"a\"\n    next\nend\n"
	saml := func(lines string) string { return "config system saml\n" + lines + "end\n" }
	for name, x := range map[string]struct {
		text      string
		on, alone bool // alone: only accounts of single sign-on
	}{
		"nothing set":              {local, false, false},
		"on":                       {local + saml("    set status enable\n    set default-profile \"super_admin\"\n"), true, false},
		"for others":               {local + saml("    set status enable\n    set role identity-provider\n"), false, false},
		"from others":              {local + saml("    set role service-provider\n    set status enable\n"), true, false},
		"off":                      {local + saml("    set status disable\n"), false, false},
		"put back":                 {local + saml("    set status enable\n    unset status\n"), false, false},
		"in an entry":              {local + saml("    config service-providers\n        edit \"x\"\n            set status enable\n        next\n    end\n"), false, false},
		"FortiCloud":               {local + "config system global\n    set admin-forticloud-sso-login enable\nend\n", true, false},
		"no FortiCloud":            {local + "config system global\n    set admin-forticloud-sso-login disable\nend\n", false, false},
		"only such accounts":       {sso, false, true},
		"only a key for a program": {"config system api-user\n    edit \"a\"\n    next\nend\n", false, true},
	} {
		rep, err := reviewBackup(t, adminBackup(x.text))
		if err != nil {
			t.Fatal(name, err)
		}
		text := rep.Markdown()
		if rep.Admins.SingleSignOn != x.on || strings.Contains(text, "**Single sign-on is on.**") != x.on || strings.Contains(text, "has no admins in its part") != x.alone {
			t.Errorf("%s: %+v\n%s", name, rep.Admins, text)
		}
	}
	for _, part := range []string{"sso-admin", "sso-forticloud-admin", "sso-fortigate-cloud-admin"} {
		rep, err := reviewBackup(t, adminBackup("config system "+part+"\n    edit \"a\"\n        set accprofile \"super_admin\"\n    next\nend\n"))
		if err != nil || rep.Admins == nil || len(rep.Admins.People) != 1 || rep.Admins.People[0].SignIn != "single sign-on" || !rep.Admins.People[0].AllRights {
			t.Errorf("%s: %v, %+v", part, err, rep)
		}
	}
	// Without any account, the report still says that somebody can get one.
	for lines, on := range map[string]bool{"    set status enable\n": true, "    set status disable\n": false} {
		rep, err := reviewBackup(t, adminBackup(saml(lines)))
		if err != nil || (rep.Admins != nil) != on || strings.Contains(rep.Markdown(), "**Single sign-on is on.**") != on || strings.Contains(rep.Markdown(), "FortiGate Cloud can create one") != on {
			t.Errorf("%s: %v, %+v", lines, err, rep.Admins)
		}
	}
}

// A line that lost its end goes on with the next one. Nothing of that one may get into the report.
func TestDamagedAdmins(t *testing.T) {
	t.Parallel()
	for _, line := range []string{
		`set two-factor email set email-to "hunter2@example.com"`,
		`set two-factor sms set sms-phone "hunter2"`,
		`set accprofile "super_admin" set ssh-public-key1 "ssh-ed25519 hunter2"`,
		`set accprofile "super_admin" set comments "pw hunter2"`,
		`set remote-auth enable set password ENC hunter2`,
		`set trusthost1 192.0.2.0 255.255.255.0 set password hunter2`,
		`set ip6-trusthost1 2001:db8::/32 hunter2`,
		// The next line would be missing in the report, without a word.
		`set vdom "root" set ssh-public-key1 "ssh-ed25519 hunter2"`,
		`set comments "x" set ssh-public-key1 "ssh-ed25519 hunter2"`,
		`set password ENC hunter2 set ssh-public-key1 "ssh-ed25519 hunter2"`,
		`set peer-group "x" set password ENC hunter2`,
		`set comments "x" set accprofile "super_admin"`,
		`set comments "x" unset accprofile`,
		`set password ENC hunter2 hunter2`,
		`set password hunter2 hunter2`,
		`set ssh-public-key1 "ssh-ed25519 hunter2" "x"`,
		// Half a value is neither on nor off.
		`set remote-auth enab`,
		`set peer-auth ena`,
		`set wildcard e`,
		`set accprofile-override enabl`,
		// The end of one account and the name of the next one are missing.
		"set accprofile \"readers\"\n        set accprofile \"super_admin\"",
		"set comments \"x\"\n        set comments \"hunter2\"",
	} {
		_, err := reviewBackup(t, adminBackup("config system admin\n    edit \"a\"\n        "+line+"\n    next\nend\n"))
		if err == nil || !strings.Contains(err.Error(), "line ") || !strings.Contains(err.Error(), "is not in the form of a backup") || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: %v", line, err)
		}
	}
	key := func(line string) string {
		return "config system api-user\n    edit \"a\"\n        config trusthost\n            edit 1\n                " + line + "\n            next\n        end\n    next\nend\n"
	}
	for _, line := range []string{`set type ipv4-trusthost hunter2`, `set ipv4-trusthost 192.0.2.1 255.255.255.255 hunter2`, `set ipv6-trusthost ::1/128 hunter2`} {
		if _, err := reviewBackup(t, adminBackup(key(line))); err == nil || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: %v", line, err)
		}
	}

	for line, fine := range map[string]bool{`set api-key hunter2`: true, `set api-key ENC hunter2`: true, `set api-key hunter2 hunter2`: false, `set api-key ENC hunter2 hunter2`: false} {
		if _, err := reviewBackup(t, adminBackup("config system api-user\n    edit \"a\"\n        "+line+"\n    next\nend\n")); (err == nil) != fine || err != nil && strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: %v", line, err)
		}
	}

	// A value can stand in place of a name when the piece before it is missing. FortiOS puts each name in quotes.
	for _, part := range []string{"system admin", "system api-user", "system sso-admin", "system sso-forticloud-admin", "system sso-fortigate-cloud-admin"} {
		for name, fine := range map[string]bool{`hunter2`: false, `"hunter2"`: true} {
			if _, err := fortigate.ReadBackup("backup", strings.NewReader(adminBackup("config "+part+"\n    edit "+name+"\n    next\nend\n"))); (err == nil) != fine || err != nil && strings.Contains(err.Error(), "hunter2") {
				t.Errorf("%s, %s: %v", part, name, err)
			}
		}
	}
	for text, fine := range map[string]bool{
		"config system saml\n    set status ena\nend\n":                                                                           false,
		"config system saml\n    set role identity\nend\n":                                                                        false,
		"config system saml\n    set role service-provider\nend\n":                                                                true,
		"config system saml\n    set default-profile \"super_admin\" set status enable\nend\n":                                    false,
		"config system samlset status enable\nend\n":                                                                              false,
		"config firewall schedule onetimeset x\nend\n":                                                                            false,
		"config system samlunset role\nend\n":                                                                                     false,
		"config system adminset x y\nend\n":                                                                                       false,
		"config system new-part-set\n    set status enable\nend\n":                                                                true,
		"config system new-partset status enable\nend\n":                                                                          true, // the relay doesn't read this part
		"config system saml    set status enable\nend\n":                                                                          false,
		"config system saml    set default-profile \"super_admin\"\n    set status enable\nend\n":                                 false,
		"config system global    set admin-forticloud-sso-login enable\nend\n":                                                    false,
		"config system password-policy    set status enable\nend\n":                                                               false,
		"config vpn ssl settings    unset status\nend\n":                                                                          false,
		"config system interface\n    edit \"w\"\n        config ipv6    set ip6-allowaccess https\n        end\n    next\nend\n": false,
		// A piece between two accounts is missing, so one would have the settings of both.
		"config system api-user\n    edit \"a\"\n        set accprofile \"readers\"\n        set accprofile \"super_admin\"\n    next\nend\n":  false,
		"config system sso-admin\n    edit \"a\"\n        set accprofile \"readers\"\n        set accprofile \"super_admin\"\n    next\nend\n": false,
		"config system api-user\n    edit \"a\"\n        set api-key ENC hunter2 accprofile \"super_admin\"\n    next\nend\n":                  false,
		"config system api-user\n    edit \"a\"\n        set api-key ENC hunter2\n    next\nend\n":                                             true,
		"config system api-user\n    edit \"a\"\n        set api-key hunter2\n    next\nend\n":                                                 true,
		"config system global\n    set admin-forticloud-sso-login enabl\nend\n":                                                                false,
		"config system global\n    set timezone \"x\" set admin-forticloud-sso-login enable\nend\n":                                            false,
		"config system admin\n    edit \"a\"\n        set password hunter2\n    next\nend\n":                                                   true,
		"config system admin\n    edit \"a\"\n        set comments \"set and unset\"\n    next\nend\n":                                         true,
	} {
		if _, err := fortigate.ReadBackup("backup", strings.NewReader(adminBackup(text))); (err == nil) != fine || err != nil && strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: %v", text, err)
		}
	}

	// Holes of up to 400 characters all over the accounts. What is left of a private value in quotes can stand in a
	// name, where nobody can tell it from the real one, but nowhere else. A stored password or key has no quotes.
	const accounts = `config system accprofile
    edit "readers"
    next
end
config system admin
    edit "anna"
        set accprofile "readers"
        set comments "hunter2-comment"
        set two-factor email
        set email-to "hunter2@example.com"
        set ssh-public-key1 "ssh-ed25519 hunter2-ssh"
        set password ENC hunter2-password
        set trusthost1 192.0.2.0 255.255.255.0
    next
end
config system api-user
    edit "script"
        set api-key ENC hunter2-key
        set accprofile "readers"
    next
end
`
	read := 0
	for size := 1; size <= 400; size += 1 + size/80*6 {
		for at := size % 29; at+size <= len(accounts); at += 29 {
			rep, err := reviewBackup(t, adminBackup(accounts[:at]+accounts[at+size:]))
			if err != nil {
				if strings.Contains(err.Error(), "unter2") {
					t.Fatalf("%d characters lost at %d: %v", size, at, err)
				}
				continue
			}
			if read++; rep.Admins == nil {
				continue
			}
			for _, list := range [][]fortigate.Admin{rep.Admins.People, rep.Admins.Keys} {
				for i := range list {
					if name := list[i].Name; strings.Contains(name, "-password") || strings.Contains(name, "-key") {
						t.Fatalf("%d characters lost at %d: an account has the name %q", size, at, name)
					}
					list[i].Name = ""
				}
			}
			raw, _ := json.Marshal(rep.Admins)
			if text := rep.Markdown(); strings.Contains(string(raw), "unter") || strings.Contains(text, "unter") || strings.Contains(text, "example.com") {
				t.Fatalf("%d characters lost at %d: %s", size, at, raw)
			}
		}
	}
	if read < 200 {
		t.Errorf("only %d damaged files could be read, so this checks little", read)
	}
}

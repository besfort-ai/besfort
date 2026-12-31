// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/connectors/fortigate"
)

// In a damaged file, a word can stand where it doesn't belong. Here one stands behind each line that the relay reads,
// and in place of its value. It is never in the report or in an error.
func TestDamagedValues(t *testing.T) {
	t.Parallel()
	good := labBackup(t)
	lines, fields := strings.Split(good, "\n"), fortigate.FieldsForTest()
	var parts []string
	read, tried := map[bool]int{}, map[string]bool{}
	for i, line := range lines {
		words := strings.Fields(line)
		if len(words) == 0 {
			continue
		}
		var instead []string
		switch words[0] {
		case "config":
			parts = append(parts, strings.Join(words[1:], " "))
			instead = []string{line + " hunter2"}
		case "end":
			parts = parts[:len(parts)-1]
		case "edit":
			instead = []string{"edit hunter2", line + " hunter2"}
			for _, field := range fields[parts[len(parts)-1]] {
				if set := line + "\nset " + field; !tried[parts[len(parts)-1]+field] {
					tried[parts[len(parts)-1]+field] = true
					instead = append(instead, set+" hunter2", set+" ENC hunter2", set+" \"a\" hunter2")
				}
			}
		case "set":
			instead = []string{"set " + words[1] + " hunter2", line + " hunter2"}
		}
		for _, x := range instead {
			rep, err := reviewBackup(t, strings.Join(lines[:i], "\n")+"\n"+x+"\n"+strings.Join(lines[i+1:], "\n"))
			read[err == nil]++
			text := ""
			if err != nil {
				text = err.Error()
			} else {
				all, _ := json.Marshal(rep)
				text = string(all) + rep.Markdown()
			}
			if at := strings.Index(text, "hunter2"); at >= 0 {
				t.Errorf("%s, %s: %s", strings.Join(parts, " / "), x, text[max(0, at-60):at+7])
			}
		}
	}
	if read[true] < 100 || read[false] < 100 {
		t.Errorf("%d damaged files gave a report and %d didn't, so this checks little", read[true], read[false])
	}
}

// FortiOS puts each name in quotes, in one line. Only numbers and empty values have none. Each field with a name has a case.
func TestNamesWithoutQuotes(t *testing.T) {
	t.Parallel()
	for text, fine := range map[string]bool{
		"config system interface\nedit \"port1\"\nnext\nend\n":                                         true,
		"config system interface\nedit port1\nnext\nend\n":                                             false,
		"config system interface\nedit \"port1\"\nset alias a\nnext\nend\n":                            false,
		"config system interface\nedit \"port1\"\nset description \"two\nlines\"\nnext\nend\n":         true,
		"config system interface\nedit \"port1\"\nset alias ''\nset type vlan\nnext\nend\n":            true,
		"config system sdwan\nconfig members\nedit 1\nset interface \"wan1\"\nnext\nend\nend\n":        true,
		"config system sdwan\nconfig members\nedit 1\nset interface wan1\nnext\nend\nend\n":            false,
		"config system sdwan\nconfig members\nedit 1\nset zone lines\nnext\nend\nend\n":                false,
		"config system interface\nedit \"port1\"\nset vdom root\nnext\nend\n":                          false,
		"config system interface\nedit \"b\rc\"\nnext\nend\n":                                          false,
		"config firewall service custom\nedit \"a\"\nset category General\nnext\nend\n":                false,
		"config system sdwan\nconfig zone\nedit zone1\nnext\nend\nend\n":                               false,
		"config system admin\nedit \"12\"\nnext\nend\n":                                                true,
		"config system admin\nedit 12\nnext\nend\n":                                                    false, // an account has quotes in every case
		"config firewall address\nedit 12\nnext\nend\n":                                                true,
		"config system interface\nedit \"port\n1\"\nnext\nend\n":                                       false,
		"config firewall addrgrp\nedit \"g\"\nset member \"a\" \"b\r\nc\"\nnext\nend\n":                false,
		"config system global\nset hostname fw\nend\n":                                                 false,
		"config firewall addrgrp\nedit \"g\"\nset member \"a\" b\nnext\nend\n":                         false,
		"config firewall policy\nedit 1\nset sgt 12 13\nset srcaddr \"all\"\nset name ''\nnext\nend\n": true,
		"config firewall policy\nedit 1\nset schedule always\nnext\nend\n":                             false,
		"config firewall policy\nedit 1\nset name out\nnext\nend\n":                                    false,
		"config firewall policy\nedit 1\nset profile-group grp\nnext\nend\n":                           false,
		"config firewall policy\nedit 1\nset webfilter-profile default\nnext\nend\n":                   false,
		"config firewall policy\nedit 1\nset ips-sensor default\nnext\nend\n":                          false,
		"config firewall policy\nedit 1\nset application-list default\nnext\nend\n":                    false,
		"config firewall policy\nedit 1\nset ssl-ssh-profile certificate-inspection\nnext\nend\n":      false,
		"config firewall policy\nedit 1\nset av-profile default\nnext\nend\n":                          false,
		"config system admin\nedit \"a\"\nset accprofile readers\nnext\nend\n":                         false,
		"config a part that nobody reads\nedit bare\nset name bare\nset comments bare\nnext\nend\n":    true,
		"config system global\nset language english\nend\nconfig firewall policy\nedit 7\nnext\nend\n": true,
	} {
		_, err := fortigate.ReadBackup("backup", strings.NewReader(backupHead+text))
		if damaged := err != nil && strings.Contains(err.Error(), "is not in the form of a backup"); damaged == fine { // the other errors are about missing parts
			t.Errorf("%s: %v", text, err)
		}
	}
}

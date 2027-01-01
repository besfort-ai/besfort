// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"slices"
	"strings"
	"testing"
)

func TestEachNameInTheListCanBeRead(t *testing.T) {
	t.Parallel()
	for _, name := range tables {
		if !kindRE.MatchString(name) || !pathRE.MatchString(cmdb+name) {
			t.Errorf("the relay lists %s, and refuses to read it", name)
		}
	}
	if !slices.IsSorted(tables) || len(slices.Compact(slices.Clone(tables))) != len(tables) {
		t.Error("the list is not in order, or names a table twice")
	}
}

// The lists don't look at small and capital letters.
func TestLettersInNames(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"system.snmp/community", "system.snmp/Community", "SYSTEM.SNMP/COMMUNITY"} {
		if f := (fields{"name": {Type: "string"}}).of(kind, "", false)[0]; !f.Hidden() {
			t.Errorf("%s: the name is shown", kind)
		}
	}
	for _, kind := range []string{"system/admin", "system/Admin", "user/Local"} {
		if !aboutPeople.MatchString(kind) {
			t.Errorf("%s is not about people", kind)
		}
	}
}

func TestFieldsWithPeople(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]bool{
		"comments": true, "username": true, "user-name": true, "user": true, "user-group": true, "authusr": true, "usrgrp": true, "mailto1": true, "reply-to": true, "email-address": true, "client-user": true,
		"name": false, "comment": false, "server": false, "emailfilter-profile": false, "user-agent": false, "login-timeout": false, "device": false,
	} {
		if f := (fields{name: {Type: "string"}}).of("a/b", "", true)[0]; f.People != want {
			t.Errorf("%s: %v", name, f.People)
		}
		if f := (fields{name: {Type: "string"}}).of("a/b", "", false)[0]; f.People {
			t.Errorf("%s stays without the setting", name)
		}
	}
	for from, want := range map[string]bool{"user.group.name": true, "user.local.name": true, "system.admin.name": true, "system.interface.name": false, "firewall.address.name": false} {
		if f := (fields{"whoever": {Type: "string", Source: []any{from}}}).of("a/b", "", true)[0]; f.People != want {
			t.Errorf("%s: %v", from, f.People)
		}
	}
}

// These fields can hold a password or a key, and their names don't say it.
func TestSecretsByTheirPlace(t *testing.T) {
	t.Parallel()
	for _, place := range []string{"system.snmp/community name", "switch-controller/snmp-community name", "system.automation/action uri", "system/automation-action uri",
		"system/sdn-connector user-id", "system/external-resource uri", "system/external-resource resource", "user/fortitoken activation-code"} {
		kind, name, _ := strings.Cut(place, " ")
		if f := (fields{name: {Type: "string"}}).of(kind, "", false)[0]; !f.Hidden() {
			t.Errorf("%s is shown", place)
		}
	}
}

// A table can have a right with a part that the page of the profile doesn't show on its own. Then the area is the name.
func TestNameOfARight(t *testing.T) {
	for access, want := range map[string]string{"netgrp": "Network", "fwgrp.policy": "Firewall: Policy", "sysgrp.cfg": "System", "netgrp.route-cfg": "Network", "newgrp.cfg": "", "": ""} {
		if got := rightName(access); got != want {
			t.Errorf("%q: %q, want %q", access, got, want)
		}
	}
}

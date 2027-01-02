// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"errors"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	reader "github.com/besfort-ai/besfort/connectors/fortigate"
	"github.com/besfort-ai/besfort/internal/anysetting"
	"github.com/besfort-ai/besfort/internal/change"
)

// anySetting is a FortiGate where every setting may be changed.
func anySetting(t *testing.T) *world {
	t.Helper()
	w := start(t)
	w.dev.anySetting, w.dev.reader = true, func() (*reader.Client, error) {
		return reader.NewClient(reader.DeviceConfig{Name: "edge", URL: w.dev.base.String(), VDOM: "root", Token: "read-key", PinSHA256: w.pin})
	}
	w.relay.Settings = func(string) error { return nil }
	return w
}

func set(table, id string, fields ...string) change.Wish {
	s := change.Step{Action: change.Edit, Object: table, ID: id}
	for i := 0; i < len(fields); i += 2 {
		s.Values = append(s.Values, change.Value{Field: fields[i], After: []string{fields[i+1]}})
	}
	return change.Wish{Device: "edge", Steps: []change.Step{s}, For: ann}
}

func (w *world) wish(x change.Wish) change.Preview {
	w.t.Helper()
	p, err := w.relay.Prepare(w.t.Context(), x)
	if err != nil {
		w.t.Fatal(err)
	}
	return p
}

func (w *world) approved(p change.Preview) change.State {
	w.t.Helper()
	s, err := w.relay.Approve(w.t.Context(), p.ID, p.Hash(), "ann")
	if err != nil {
		w.t.Fatal(err)
	}
	return s
}

func wants(t *testing.T, text string, all ...string) {
	t.Helper()
	for _, one := range all {
		if !strings.Contains(text, one) {
			t.Errorf("%q is missing in:\n%s", one, text)
		}
	}
}

// A page of settings. The secret in it is nowhere: not in the text, not in the backup, not in the record.
func TestChangeAPage(t *testing.T) {
	w := anySetting(t)
	p := w.wish(set("system/ntp", "system/ntp", "syncinterval", "120"))
	wants(t, p.Text(), notTried+".\nRelay:", "a page of settings", "system/ntp", "the syncinterval", `"60"`, `"120"`, "read and write: System", "key, new-field, ntpserver")
	if strings.Contains(p.Text(), mayLose) || strings.Contains(p.Text(), "Not tried on this version") {
		t.Error(p.Text())
	}
	s := w.approved(p)
	if s.Where != change.Done || !strings.Contains(w.fgt.Entries("system/ntp"), `"syncinterval":120`) || strings.Join(w.fgt.Changes(), "") != `{"syncinterval":120}` {
		t.Fatalf("%s %s %q", s.Where, s.Reason(), w.fgt.Changes())
	}
	backup, err := os.ReadFile(w.relay.BackupFile(p.ID))
	record, err2 := os.ReadFile(w.log)
	wants(t, string(backup), `"syncinterval":60`)
	if all := p.Text() + string(backup) + string(record); err != nil || err2 != nil || strings.Contains(all, "made-up") {
		t.Errorf("a secret is kept: %v %v %s", err, err2, all)
	}
	back, err := w.relay.TakeBack(t.Context(), p.ID, ann)
	if err != nil {
		t.Fatal(err)
	}
	if s := w.approved(back); s.Where != change.Done || !strings.Contains(w.fgt.Entries("system/ntp"), `"syncinterval":60`) {
		t.Errorf("%s %s", s.Where, s.Reason())
	}
}

// A field that the FortiGate describes and doesn't send. The text names it, and so does the relay when it is there afterwards.
func TestAFieldThatIsNotSent(t *testing.T) {
	w := anySetting(t)
	p := w.wish(set("router/static", "2", "comment", "new"))
	wants(t, p.Text(), "because they can hold a secret or the FortiGate doesn't send them: distance\n")
	w.fgt.Also = map[string]any{"device": "dmz", "distance": 5}
	if s := w.approved(p); s.Where != change.Different || s.Reason() != "Also different from before: device, distance." {
		t.Errorf("%s %q", s.Where, s.Reason())
	}
	backup, err := os.ReadFile(w.relay.BackupFile(p.ID))
	if wants(t, string(backup), `"distance":"`+unsent+`"`, `"comment":"old office"`); err != nil {
		t.Error(err)
	}
	record, err := os.ReadFile(w.log)
	if wants(t, string(record), "Also different from before: device, distance."); err != nil {
		t.Error(err)
	}
}

// An entry of a table that can cut the relay off. The text says so.
func TestChangeAnEntry(t *testing.T) {
	w := anySetting(t)
	w.fgt.Becomes("v7.6.2", nil)
	p := w.wish(set("router/static", "2", "gateway", "192.168.1.9", "status", "enable"))
	if !strings.HasPrefix(p.Text(), "Not tried on this version: ") {
		t.Error(p.Text())
	}
	wants(t, p.Text(), mayLose, notTried, "one entry of a table", "router/static", `"2"`, `"192.168.1.2"`, `"192.168.1.9"`, "this right, read and write: Network")
	s := w.approved(p)
	wants(t, w.fgt.Entries("router/static"), `"gateway":"192.168.1.9"`, `"gateway":"192.0.2.1"`)
	if s.Where != change.Done || len(w.fgt.Changes()) != 1 {
		t.Fatalf("%s %s", s.Where, s.Reason())
	}
	// Somebody changes it, so it can't be taken back.
	w.fgt.SetEntry("router/static", "2", map[string]any{"gateway": "192.168.1.77"})
	if _, err := w.relay.TakeBack(t.Context(), p.ID, ann); err == nil || !strings.Contains(err.Error(), "Somebody changed it since") {
		t.Error(err)
	}
}

func TestSettingChangedBeforeTheApproval(t *testing.T) {
	w := anySetting(t)
	p := w.wish(set("router/static", "2", "comment", "new"))
	w.fgt.SetEntry("router/static", "2", map[string]any{"device": "dmz"})
	if s := w.approved(p); s.Where != change.NotDone || !strings.Contains(s.Reason(), "was changed since the preview") || len(w.fgt.Changes()) != 0 {
		t.Errorf("%s %s", s.Where, s.Reason())
	}
}

// An entry with a name that can't stand in an address is refused at the preview. If it came further, nothing is sent, and the relay knows that.
func TestANameThatCantBeSent(t *testing.T) {
	const table = "router/static"
	w := anySetting(t)
	now := "2"
	for _, id := range []string{".", "..", strings.Repeat("x", 4*longestObject+1)} {
		if !w.fgt.SetEntry(table, now, map[string]any{"seq-num": id}) {
			t.Fatal(now)
		}
		now = id
		x := set(table, id, "comment", "new")
		if _, err := w.relay.Prepare(t.Context(), x); err == nil || !strings.Contains(err.Error(), "can't send a change for an entry with this name") {
			t.Errorf("%.9s: %v", id, err)
		}
		if _, sent, err := w.dev.sendSetting(t.Context(), x.Steps[0]); !errors.Is(err, change.ErrRefused) || len(sent) != 0 {
			t.Errorf("%.9s: %v %v", id, sent, err)
		}
	}
	if got := w.fgt.Changes(); len(got) != 0 {
		t.Errorf("the device got %q", got)
	}
}

func TestTheKeyHasNoRight(t *testing.T) {
	w := anySetting(t)
	w.fgt.Refuse = http.StatusForbidden
	s := w.approved(w.wish(set("router/static", "2", "comment", "new")))
	if s.Where != change.NotDone {
		t.Error(s.Where)
	}
	wants(t, s.Reason(), "The device refused it.", "read and write access to this right: Network")
}

// The answer to a change repeats a value of the entry. The relay keeps only what the answer says about the request.
func TestTheAnswerRepeatsASecret(t *testing.T) {
	for refuse, kept := range map[int]string{0: `\"status\":\"success\"`, http.StatusBadRequest: `\"status\":\"error\"`} {
		w := anySetting(t)
		w.fgt.Refuse, w.fgt.Says = refuse, map[string]any{"old": map[string]any{"comment": "made-up-9"}, "cli_error": "made-up-9"}
		s := w.approved(w.wish(set("router/static", "2", "comment", "new")))
		if (s.Where == change.Done) != (refuse == 0) || strings.Contains(s.Reason(), "made-up") {
			t.Errorf("%s %s", s.Where, s.Reason())
		}
		all, err := os.ReadFile(w.log)
		if err != nil {
			t.Fatal(err)
		}
		if err := fs.WalkDir(os.DirFS(w.relay.Dir), ".", func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			b, err := os.ReadFile(filepath.Join(w.relay.Dir, path))
			all = append(all, b...)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if wants(t, string(all), kept); strings.Contains(string(all), "made-up") {
			t.Errorf("the answer is kept: %s", all)
		}
	}
}

// The line breaks right after the change went out. The relay sends nothing again, and sees how it ended when the line is back.
func TestLostRightAfterSending(t *testing.T) {
	w := anySetting(t)
	down := false
	w.fgt.Cut = func() bool { return down }
	w.fgt.After = func() bool { down = true; return false }
	s := w.approved(w.wish(set("router/static", "2", "comment", "new")))
	if s.Where != change.Started {
		t.Errorf("%s %s", s.Where, s.Reason())
	}
	down = false
	w.later(time.Hour)
	if err := w.relay.Finish(t.Context()); err != nil {
		t.Error(err)
	}
	if s, err := w.relay.State(s.ID); err != nil || s.Where != change.Done || len(w.fgt.Changes()) != 1 {
		t.Error(s.Where, err, w.fgt.Changes())
	}
}

// A value that the FortiGate doesn't name among those of the field can't be written again.
func TestCantBeTakenBack(t *testing.T) {
	w := anySetting(t)
	w.fgt.SetEntry("router/static", "2", map[string]any{"status": "standby"})
	p := w.wish(set("router/static", "2", "status", "enable"))
	wants(t, p.Text(), "Can't be taken back, because")
	if s := w.approved(p); s.Where != change.Done {
		t.Error(s.Reason())
	}
	if _, err := w.relay.TakeBack(t.Context(), p.ID, ann); err == nil || !strings.Contains(err.Error(), "can't be taken back") {
		t.Error(err)
	}
}

// Everything that is always refused, by its name. Nothing of it reaches the FortiGate.
func TestAlwaysRefused(t *testing.T) {
	w := anySetting(t)
	for why, tables := range map[string]string{
		noAccounts: `system/admin system/api-user system/accprofile system/sso-admin system/saml system/password-policy system/sdn-connector system/sms-server system/email-server system/ftm-push system.snmp/user system.snmp/community
user/local user/group user/radius user/ldap user/tacacs+ user/saml user/fsso user/peer authentication/scheme vpn.ssl/settings vpn.ssl.web/portal system.replacemsg/admin`,
		noHA:               `system/ha system/ha-monitor system/standalone-cluster system/session-sync wireless-controller/inter-controller`,
		noCerts:            `vpn.certificate/local vpn.certificate/ca certificate/local system/acme firewall.ssh/local-key`,
		noLicense:          `system/fortiguard system/federated-upgrade system/auto-install system.autoupdate/schedule system/fips-cc system/vdom`,
		noCommand:          `system/auto-script system/automation-action system/automation-stitch system/automation-trigger system/alias switch-controller/custom-command automation/setting`,
		noWay:              `firewall/local-in-policy system/dedicated-mgmt system/central-management system/csf system/ssh-config system/console system/Console`,
		noTunnel:           `vpn.ipsec/phase1-interface vpn.ipsec/phase2-interface vpn.ipsec/Phase1-Interface vpn.ipsec/phase1`,
		"Take that one":    `firewall/policy firewall/address firewall/addrgrp firewall.service/custom firewall.service/group`,
		"object has to be": `system/ntp/../admin system/ntp?x /system system//ntp system/ SYSTEM.snmp/user`,
	} {
		for table := range strings.FieldsSeq(tables) {
			if _, err := w.relay.Prepare(t.Context(), set(table, "1", "comment", "x")); err == nil || !strings.Contains(err.Error(), why) {
				t.Errorf("%s: %v, want %q", table, err, why)
			}
			if _, _, err := w.dev.sendSetting(t.Context(), set(table, "1", "comment", "x").Steps[0]); !errors.Is(err, change.ErrRefused) {
				t.Errorf("%s was sent: %v", table, err)
			}
			r, _ := http.NewRequestWithContext(t.Context(), http.MethodPut, "https://192.0.2.1", nil)
			r.URL.Path = cmdb + table + "/1"
			if (setting{table, "1", []byte(`{"a":1}`)}).allows(r, []byte(`{"a":1}`)) {
				t.Errorf("the last check lets %s through", table)
			}
		}
	}
	for _, one := range []struct {
		table, why string
		f          anysetting.Field
	}{
		{"system/interface", noWay, anysetting.Field{Name: "allowaccess", Type: "option"}},
		{"system/interface", noWay, anysetting.Field{Name: "ipv6", Fields: []anysetting.Field{{Name: "ip6-allowaccess", Type: "option"}}}},
		{"system/global", noWay, anysetting.Field{Name: "admin-sport", Type: "integer"}},
		{"system/global", noWay, anysetting.Field{Name: "rest-api-key-url-query", Type: "option"}},
		{"system/global", noLicense, anysetting.Field{Name: "daily-restart", Type: "option"}},
		{"system/global", noLicense, anysetting.Field{Name: "vdom-mode", Type: "option"}},
		{"system/settings", noLicense, anysetting.Field{Name: "opmode", Type: "option"}},
		{"system/Global", noLicense, anysetting.Field{Name: "vdom-mode", Type: "option"}},
		{"system/GLOBAL", noWay, anysetting.Field{Name: "strong-crypto", Type: "option"}},
		{"system/Settings", noLicense, anysetting.Field{Name: "opmode", Type: "option"}},
		{"system/dns", noCerts, anysetting.Field{Name: "ssl-certificate", Type: "string"}},
		{"vpn.ipsec/phase1-interface", noSecret, anysetting.Field{Name: "psksecret", Type: "password"}},
		{"system/ddns", noSecret, anysetting.Field{Name: "ddns-token", Type: "string"}},
		{"system/ddns", noSecret, anysetting.Field{Name: "other", Type: "string", Secret: true}},
		{"vpn.ipsec/phase1-interface", noAccounts, anysetting.Field{Name: "who", Type: "string", PointsTo: []string{"user.group.name"}}},
		{"firewall/vip", noAccounts, anysetting.Field{Name: "shown-as", Type: "string", PointsTo: []string{"vpn.certificate.local.name"}}},
		{"log.fortianalyzer/setting", noWay, anysetting.Field{Name: "access-config", Type: "option"}},
		{"log.fortiguard/setting", noWay, anysetting.Field{Name: "access-config", Type: "option"}},
		{"system/link-monitor", noHA, anysetting.Field{Name: "ha-priority", Type: "integer"}},
		{"system/interface", noHA, anysetting.Field{Name: "stp-ha-secondary", Type: "option"}},
		{"system/global", noHA, anysetting.Field{Name: "ipsec-ha-seqjump-rate", Type: "integer"}},
		{"switch-controller/switch-profile", noAccounts, anysetting.Field{Name: "login", Type: "option"}},
		{"system/global", noAccounts, anysetting.Field{Name: "fortitoken-cloud", Type: "option"}},
		{"system/interface", "", anysetting.Field{Name: "alias", Type: "string"}},
		{"system/dhcp6", "", anysetting.Field{Name: "shared-subnet", Type: "option"}},
		{"system/modem", noCommand, anysetting.Field{Name: "start-script", Type: "integer"}},
	} {
		if why := neverField(one.table, &one.f); why != one.why {
			t.Errorf("%s %s: %q, want %q", one.table, one.f.Name, why, one.why)
		}
	}
	for _, one := range []struct {
		wish change.Wish
		why  string
	}{
		{set("system/ntp", "system/ntp", "key", "made-up"), noSecret},
		{set("system/ntp", "system/ntp", "ntpserver", "made-up"), noSecret},
		{set("system/ntp", "system/ntp", "no-such", "1"), "no such field"},
		{set("system/ntp", "system/ntp", "new-field", "1"), "no such field"},
		{set("system/ntp", "system/ntp", "syncinterval", "often"), "a whole number"},
		{set("system/ntp", "system/ntp", "syncinterval", "007"), "a whole number"},
		{set("system/ntp", "system/ntp", "syncinterval", "-0"), "a whole number"},
		{set("system/ntp", "system/ntp", "ntpsync", "maybe"), "only these words: enable, disable"},
		{set("system/ntp", "1", "syncinterval", "9"), "has no entries"},
		{set("system/ntp", "system/ntp", "syncinterval", "60"), "is like this already"},
		{set("router/static", "router/static", "comment", "x"), "several entries"},
		{set("router/static", "9", "comment", "x"), "can't read this entry"},
		{set("router/static", "2", "seq-num", "9"), "names the entry"},
		{set("router/static", "2", "dst", "10.0.0.0/8"), "255.255.255.0"},
		{set("router/static", "2", "comment", "https://a:made-up@example.net/"), "password"},
		{set("router/static", "2", "comment", "(long text, not shown: it can hold a password)"), "stands in the place of something"},
		{set("system/interface", "port1", "alias", "x"), "can't read what system/interface consists of"},
	} {
		if _, err := w.relay.Prepare(t.Context(), one.wish); err == nil || !strings.Contains(err.Error(), one.why) || strings.Contains(err.Error(), "made-up") {
			t.Errorf("%+v: %v, want %q", one.wish.Steps, err, one.why)
		}
	}
	for _, x := range []change.Wish{set("router/static", "router/static", "comment", "x"), set("system/ntp", "1", "syncinterval", "9"), set("system/ntp", "system/ntp", "key", "x")} {
		if _, _, err := w.dev.sendSetting(t.Context(), x.Steps[0]); !errors.Is(err, change.ErrRefused) {
			t.Errorf("%+v was sent: %v", x.Steps, err)
		}
	}
	for _, action := range []string{change.Add, change.Delete, change.Move} {
		x := set("system/ntp", "system/ntp")
		x.Steps[0].Action = action
		if _, err := w.relay.Prepare(t.Context(), x); err == nil || !strings.Contains(err.Error(), "one page of settings") {
			t.Errorf("%s: %v", action, err)
		}
		if _, _, err := w.dev.sendSetting(t.Context(), x.Steps[0]); !errors.Is(err, change.ErrRefused) {
			t.Errorf("%s was sent: %v", action, err)
		}
	}
	two := set("router/static", "2", "comment", "x")
	two.Steps = append(two.Steps, change.Step{Action: change.Edit, Object: change.RuleObject, ID: "5", Values: []change.Value{{Field: change.Comment, After: []string{"x"}}}})
	if _, err := w.relay.Prepare(t.Context(), two); err == nil || !strings.Contains(err.Error(), "a change of its own") {
		t.Error(err)
	}
	if got := w.fgt.Changes(); len(got) != 0 {
		t.Errorf("the device got %q", got)
	}
}

// A key that the FortiGate refuses is not tried over and over while the relay looks: the FortiGate would block the relay.
func TestARefusedKeyIsNotTriedAgain(t *testing.T) {
	w := anySetting(t)
	w.fgt.After = func() bool { w.fgt.Token = "another"; return true }
	before := w.fgt.Requests[http.MethodGet]
	s := w.approved(w.wish(set("router/static", "2", "comment", "new")))
	if n := w.fgt.Requests[http.MethodGet] - before; s.Where != change.Started || n > 40 {
		t.Errorf("%s after %d questions", s.Where, n)
	}
}

// It is off until somebody switches it on, also for a change that waits, and while the addresses of the device are hidden.
func TestSettingsAreOff(t *testing.T) {
	w := anySetting(t)
	p := w.wish(set("router/static", "2", "comment", "x"))
	on := w.relay.Settings
	w.hide = true
	if _, err := w.relay.Prepare(t.Context(), set("router/static", "2", "comment", "y")); err == nil || !strings.Contains(err.Error(), "hide_users_and_public_addresses") {
		t.Error(err)
	}
	w.hide, w.relay.Settings = false, nil
	if _, err := w.relay.Prepare(t.Context(), set("router/static", "2", "comment", "y")); err == nil || !strings.Contains(err.Error(), "any_setting") {
		t.Error(err)
	}
	if _, err := w.relay.Approve(t.Context(), p.ID, p.Hash(), "ann"); err == nil {
		t.Error("it began")
	}
	w.relay.Settings, w.dev.anySetting = on, false
	if s := w.approved(p); s.Where != change.NotDone || len(w.fgt.Changes()) != 0 {
		t.Error(s.Where)
	}
}

// The relay doesn't write over a value that it can't show.
func TestAValueThatCantBeShown(t *testing.T) {
	w := anySetting(t)
	w.fgt.SetEntry("router/static", "2", map[string]any{"comment": "two\nlines"})
	if _, err := w.relay.Prepare(t.Context(), set("router/static", "2", "comment", "x")); err == nil || !strings.Contains(err.Error(), "did not say what the comment") {
		t.Error(err)
	}
}

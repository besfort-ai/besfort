// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/connectors/opnsense"
)

func TestReadSettings(t *testing.T) {
	m, c, _, _ := start(t, 0, nil)
	m.Answers["cron/settings/search_jobs"] = []any{object{"uuid": "u-1", "enabled": "1", "%enabled": "yes", "hours": "3", "command": "made up", "description": "nightly", "new": "made-up-1"}}
	m.Answers["auth/user/search"] = []any{object{"uuid": "u-2", "name": "anna", "password": "made-up-2", "%password": "made-up-3", "otp_seed": "made-up-4", "apikeys": "made-up-5", "authorizedkeys": ""}}
	m.Answers["trust/cert/search"] = []any{object{"uuid": "u-3", "descr": "web page", "prv": "made-up-6", "prv_payload": "made-up-7", "key_type": "2048"}}
	m.Answers["wireguard/server/search_server"] = []any{object{"uuid": "u-4", "name": "wg0", "privkey": "made-up-8", "pubkey": "the public one"}}
	m.Answers["interfaces/wireless_settings/search_item"] = []any{object{"uuid": "u-5", "wpa": object{"passphrase": "made-up-9"}, "wep": object{"keys": "made-up-10"}}}
	m.Answers["monit/settings/get"] = object{"monit": object{"general": object{"enabled": "1", "httpdPassword": "made-up-11", "interval": "120",
		"ssl": object{"auto": object{"value": "Auto", "selected": 1}, "tlsv1": object{"value": "TLS 1", "selected": 0}}}, "alert": object{"u": object{"recipient": "made-up-12"}}}}
	for name, w := range map[string]struct {
		args      string
		with, not []string
	}{
		"a list":           {`{"kind":"cron/job"}`, []string{`"named_by":"uuid"`, `"uuid":"u-1"`, `"hours":"3"`, `"description":"nightly"`, `"not_described":["new"]`}, []string{"yes"}},
		"one entry":        {`{"kind":"cron/job","entry":"u-1"}`, []string{`"total":1`}, nil},
		"people":           {`{"kind":"auth/user"}`, []string{`"name":"anna"`, `"password":"(secret, not shown)"`, `"otp_seed":"(secret, not shown)"`, `"apikeys":"(secret, not shown)"`}, nil},
		"a certificate":    {`{"kind":"trust/cert"}`, []string{`"prv":"(secret, not shown)"`, `"prv_payload":"(secret, not shown)"`, `"key_type":"2048"`}, nil},
		"a tunnel":         {`{"kind":"wireguard/server"}`, []string{`"privkey":"(secret, not shown)"`, `"pubkey":"the public one"`}, nil},
		"inside something": {`{"kind":"interfaces/wireless/clone"}`, []string{`"wpa.passphrase":"(secret, not shown)"`, `"wep.keys":"(secret, not shown)"`}, nil},
		"one page":         {`{"kind":"monit"}`, []string{`"general.interval":"120"`, `"general.ssl":["auto"]`, `"general.httpdPassword":"(secret, not shown)"`}, []string{"recipient", "alert"}},
		"the fields":       {`{"kind":"cron/job","describe":true}`, []string{`{"name":"enabled","type":"boolean"}`}, []string{"nightly"}},
	} {
		t.Run(name, func(t *testing.T) {
			out, err := call(t, c, "read_settings", w.args)
			if err != nil {
				t.Fatal(err)
			}
			for _, want := range w.with {
				if !strings.Contains(out, want) {
					t.Errorf("without %s: %s", want, out)
				}
			}
			for _, wrong := range append(w.not, "made-up-") {
				if strings.Contains(out, wrong) {
					t.Errorf("with %s: %s", wrong, out)
				}
			}
		})
	}
	if m.Changes.Load() != 0 {
		t.Error("something else than reading was asked")
	}
	m.Refused["cron/settings/search_jobs"] = 403
	for args, want := range map[string]string{
		`{"kind":"cron/job"}`:                `the right "System: Settings: Cron"`,
		`{"kind":"cron/jobs"}`:               "doesn't know this kind",
		`{"kind":"cron/settings/set"}`:       "doesn't know this kind",
		`{"kind":"trust/cert","entry":"no"}`: "no entry of trust/cert has this uuid",
		`{"kind":"unbound/host"}`:            "does not know the address",
	} {
		if out, err := call(t, c, "read_settings", args); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v %s", args, err, out)
		}
	}
	if out, err := call(t, c, "list_settings", `{"search":"dhcpv4"}`); err != nil || !strings.Contains(out, `"kea/dhcpv4/reservation"`) || strings.Contains(out, "cron") {
		t.Errorf("%v %s", err, out)
	}
}

// A cut list in read_settings returns the entries that arrived with a note first;
// other tools still fail closed with ErrIncomplete.
func TestReadSettingsPartialList(t *testing.T) {
	m, c, _, _ := start(t, 0, nil)
	m.Answers["cron/settings/search_jobs"] = object{
		"total": 5,
		"rows":  []any{object{"uuid": "u-1", "enabled": "1", "hours": "3", "description": "nightly"}},
	}
	m.Answers["interfaces/overview/interfaces_info"] = object{
		"total": 5,
		"rows":  []any{object{"identifier": "wan", "device": "vtnet0"}},
	}
	out, err := call(t, c, "read_settings", `{"kind":"cron/job"}`)
	if err != nil {
		t.Fatal(err)
	}
	wantPrefix := `{"note":"1 of 5, this key may not see the rest",`
	if !strings.HasPrefix(out, wantPrefix) {
		t.Errorf("got %s, want prefix %s", out, wantPrefix)
	}
	if !strings.Contains(out, `"nightly"`) {
		t.Errorf("missing entry in %s", out)
	}
	if _, err := call(t, c, "list_interfaces", `{}`); !errors.Is(err, opnsense.ErrIncomplete) {
		t.Errorf("list_interfaces err = %v, want %v", err, opnsense.ErrIncomplete)
	}
}

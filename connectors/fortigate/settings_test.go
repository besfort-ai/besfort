// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/connectors/fortigate"
	"github.com/besfort-ai/besfort/mock/fortios"
)

func askSettings(t *testing.T, conn *fortigate.Connector, tool, args string) (string, error) {
	t.Helper()
	out, err := toolByName(t, conn, tool).Call(t.Context(), json.RawMessage(args))
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	return string(b), nil
}

func settingsLab(t *testing.T, hide bool) (*fortios.Server, *fortigate.Connector) {
	t.Helper()
	m, ts, pin := newLab(t)
	c, err := fortigate.NewClient(fortigate.DeviceConfig{Name: "lab", URL: ts.URL, VDOM: "root", Token: token, PinSHA256: pin, Hide: hide})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := fortigate.New(c)
	if err != nil {
		t.Fatal(err)
	}
	return m, conn
}

func TestReadSettings(t *testing.T) {
	t.Parallel()
	m, conn := settingsLab(t, false)
	for name, c := range map[string]struct {
		args      string
		with, not []string
	}{
		"one page": {`{"kind":"system/ntp"}`,
			[]string{`"ntpsync":"enable"`, `"key":"(secret, not shown)"`, `"key":"(empty)"`, `"server":"ntp1.example.net"`, `"not_described":["new-field"]`, `"fields_at_default":2`, `"total":1`},
			[]string{"syncinterval", "q_origin_key"}},
		"one page with defaults": {`{"kind":"system/ntp","with_defaults":true}`, []string{`"syncinterval":60`, `"key-id":0`}, []string{"fields_at_default"}},
		"a list":                 {`{"kind":"router/static"}`, []string{`"total":2`, `"dst":"10.20.0.0 255.255.0.0"`, `"comment":"old office"`, `"named_by":"seq-num"`}, nil},
		"one entry":              {`{"kind":"router/static","entry":"2"}`, []string{`"total":1`, `"status":"disable"`}, []string{"192.0.2.1"}},
		"a page of a list":       {`{"kind":"router/static","limit":1}`, []string{`"total":2`, `"more":true`, "192.0.2.1"}, []string{"old office"}},
		"a certificate":          {`{"kind":"vpn.certificate/local"}`, []string{`"private-key":"(secret, not shown)"`, `"password":"(secret, not shown)"`, "made-up public part"}, nil},
		"a community":            {`{"kind":"system.snmp/community"}`, []string{`"name":"(secret, not shown)"`, `"id":1`}, nil},
		"a user":                 {`{"kind":"user/local"}`, []string{`"name":"anna"`, `"passwd":"(secret, not shown)"`, `"passwd-policy":"strict"`}, nil},
		"what the fields are":    {`{"kind":"system/ntp","describe":true}`, []string{`{"name":"ntpserver.server","type":"string"}`, `"values":["enable","disable"]`, `"help":"Take the time from a server."`, `{"name":"key","type":"password","secret":true}`}, []string{"ntp1"}},
	} {
		t.Run(name, func(t *testing.T) {
			out, err := askSettings(t, conn, "read_settings", c.args)
			if err != nil {
				t.Fatal(err)
			}
			for _, want := range c.with {
				if !strings.Contains(out, want) {
					t.Errorf("without %s: %s", want, out)
				}
			}
			for _, wrong := range append(c.not, "made-up-") {
				if strings.Contains(out, wrong) {
					t.Errorf("with %s: %s", wrong, out)
				}
			}
		})
	}
	if len(m.Requests) != 1 || m.Requests[http.MethodGet] == 0 {
		t.Errorf("asked with %v", m.Requests)
	}
}

func TestSettingsThatAreNotRead(t *testing.T) {
	t.Parallel()
	m, conn := settingsLab(t, false)
	m.Hidden["/api/v2/cmdb/user/local"] = true
	for args, want := range map[string]string{
		`{}`:                                          "kind",
		`{"kind":"system/ntp?with_meta=1"}`:           "kind must be",
		`{"kind":"../monitor/system/status"}`:         "kind must be",
		`{"kind":"system/ntp/../../log"}`:             "kind must be",
		`{"kind":"system%2fntp"}`:                     "kind must be",
		`{"kind":"system"}`:                           "kind must be",
		`{"kind":"system/no-such"}`:                   "not found on this FortiOS version",
		`{"kind":"firewall/address"}`:                 "not found on this FortiOS version", // has entries, but no description
		`{"kind":"user/local"}`:                       "permission denied",
		`{"kind":"router/static","entry":"9"}`:        "no entry of router/static has this seq-num",
		`{"kind":"router/static","limit":101}`:        "limit at most 100",
		`{"kind":"router/static","offset":-1}`:        "offset must be 0 or more",
		`{"kind":"router/static","device":"another"}`: "lab",
	} {
		if out, err := askSettings(t, conn, "read_settings", args); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v %s", args, err, out)
		}
	}
}

// With hide, a table with accounts isn't read, because nobody can say which of its fields hold a person.
func TestSettingsWithPeople(t *testing.T) {
	t.Parallel()
	_, conn := settingsLab(t, true)
	for kind, stays := range map[string]bool{"user/local": true, "system/admin": true, "vpn.ssl/settings": true, "system/saml": true, "system.snmp/user": true, "switch-controller/snmp-user": true, "system/ntp": false} {
		_, err := askSettings(t, conn, "read_settings", `{"kind":"`+kind+`"}`)
		if got := err != nil && strings.Contains(err.Error(), "about people"); got != stays {
			t.Errorf("%s: %v", kind, err)
		}
	}
}

// A cut list in read_settings returns the entries that arrived with a note first;
// other tools still fail closed with ErrIncomplete.
func TestReadSettingsPartialList(t *testing.T) {
	t.Parallel()
	m, err := fortios.New(token)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/v2/cmdb/router/static" && r.URL.Query().Get("action") == "":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"success","vdom":"root","size":5,"results":[{"seq-num":1,"dst":"10.20.0.0 255.255.0.0","gateway":"192.0.2.1","comment":"old office"}]}`))
		case r.URL.Path == "/api/v2/cmdb/firewall/policy" && r.URL.Query().Get("action") == "":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"success","vdom":"root","size":5,"results":[{"policyid":1,"name":"allow"}]}`))
		default:
			m.ServeHTTP(w, r)
		}
	}))
	t.Cleanup(ts.Close)
	sum := sha256.Sum256(ts.Certificate().Raw)
	c, err := fortigate.NewClient(fortigate.DeviceConfig{Name: "lab", URL: ts.URL, VDOM: "root", Token: token, PinSHA256: hex.EncodeToString(sum[:])})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := fortigate.New(c)
	if err != nil {
		t.Fatal(err)
	}
	out, err := askSettings(t, conn, "read_settings", `{"kind":"router/static"}`)
	if err != nil {
		t.Fatal(err)
	}
	wantPrefix := `{"note":"1 of 5, this key may not see the rest",`
	if !strings.HasPrefix(out, wantPrefix) {
		t.Errorf("got %s, want prefix %s", out, wantPrefix)
	}
	if !strings.Contains(out, `"old office"`) {
		t.Errorf("missing entry in %s", out)
	}
	if _, err := askSettings(t, conn, "list_firewall_rules", `{}`); !errors.Is(err, fortigate.ErrIncomplete) {
		t.Errorf("list_firewall_rules err = %v, want %v", err, fortigate.ErrIncomplete)
	}
}

func TestListSettings(t *testing.T) {
	t.Parallel()
	_, conn := settingsLab(t, false)
	out, err := askSettings(t, conn, "list_settings", `{"search":"DHCP server"}`)
	if err != nil || !strings.Contains(out, `"kinds":["system.dhcp/server","system.dhcp6/server"]`) || !strings.Contains(out, "can have others") {
		t.Errorf("%v %s", err, out)
	}
	if out, err := askSettings(t, conn, "list_settings", `{}`); err != nil || len(out) > 4000 || !strings.Contains(out, `"firewall":`) || !strings.Contains(out, `"kinds":[]`) {
		t.Errorf("without a search: %v %s", err, out)
	}
	if out, err := askSettings(t, conn, "list_settings", `{"search":"nothing like this"}`); err != nil || !strings.Contains(out, `"kinds":[]`) {
		t.Errorf("%v %s", err, out)
	}
}

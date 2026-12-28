// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func write(t *testing.T, s string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoad(t *testing.T) {
	p := write(t, `{"fortigate":[{"name":"fw1","url":"https://10.0.0.1","credential":"env:X","ca_file":"ca.pem"},{"name":"fw2","url":"https://10.0.0.2","credential":"env:X","hide_users_and_public_addresses":true}],
		"active_directory":[{"name":"office","url":"ldaps://dc1.example.lan","user":"besfort@example.lan","credential":"env:Y","ca_file":"ad.pem"}],
		"veeam":[{"name":"backup","url":"https://backup.example.lan:9419","user":"urn:made-up:app","credential":"env:Z","ca_file":"veeam.pem"},
			{"name":"backup2","url":"https://192.0.2.9:9419","user":"urn:made-up:app","credential":"env:Z","timeout_seconds":7,"hide_users_and_public_addresses":true}],
		"unifi":[{"name":"home","url":"https://192.0.2.1","credential":"env:U","ca_file":"unifi.pem"},{"name":"shop","url":"https://192.0.2.2","credential":"env:U","timeout_seconds":7}],
		"entra":[{"name":"cloud","directory_id":"a","application_id":"b","credential":"env:E","certificate_file":"entra.cer"},{"name":"cloud2","directory_id":"a","application_id":"b","credential":"env:E","certificate_file":"/keys/entra.cer","hide_users_and_public_addresses":true}],
		"azure":[{"name":"rented","directory_id":"a","application_id":"b","credential":"env:E","certificate_file":"azure.cer"}]}`)
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.AuditFile != filepath.Join(filepath.Dir(p), "audit.jsonl") || c.FortiGate[0].CAFile != filepath.Join(filepath.Dir(p), "ca.pem") {
		t.Errorf("paths = %q %q", c.AuditFile, c.FortiGate[0].CAFile)
	}
	if c.FortiGate[0].HideUsersAndPublicAddresses || !c.FortiGate[1].HideUsersAndPublicAddresses {
		t.Errorf("hidden = %+v", c.FortiGate)
	}
	if ad := c.ActiveDirectory[0]; ad.CAFile != filepath.Join(filepath.Dir(p), "ad.pem") || ad.Timeout() != 20*time.Second {
		t.Errorf("active directory = %+v", ad)
	}
	if v := c.Veeam[0]; v.CAFile != filepath.Join(filepath.Dir(p), "veeam.pem") || v.Timeout() != 20*time.Second || c.Veeam[1].Timeout() != 7*time.Second || c.Devices() != 10 {
		t.Errorf("veeam = %+v, %d devices", c.Veeam, c.Devices())
	}
	if u := c.UniFi[0]; u.CAFile != filepath.Join(filepath.Dir(p), "unifi.pem") || u.Timeout() != 20*time.Second || c.UniFi[1].Timeout() != 7*time.Second {
		t.Errorf("the consoles: %+v", c.UniFi)
	}
	if e := c.Entra[0]; e.CertificateFile != filepath.Join(filepath.Dir(p), "entra.cer") || filepath.IsAbs("/keys") && c.Entra[1].CertificateFile != "/keys/entra.cer" || e.HideUsersAndPublicAddresses || !c.Entra[1].HideUsersAndPublicAddresses {
		t.Errorf("the directories: %+v", c.Entra)
	}
	if a := c.Azure[0]; a.CertificateFile != filepath.Join(filepath.Dir(p), "azure.cer") {
		t.Errorf("Azure: %+v", a)
	}
	if c.Veeam[0].HideUsersAndPublicAddresses || !c.Veeam[1].HideUsersAndPublicAddresses {
		t.Errorf("hidden = %+v", c.Veeam)
	}
	if c.MaxResultBytes() != 256<<10 {
		t.Error("defaults wrong")
	}
}

// Only an AI client that doesn't get public addresses must not get one in the name.
func TestAddressInTheName(t *testing.T) {
	if _, err := Load(write(t, `{"fortigate":[{"name":"fw-198-51-100-7","url":"https://10.0.0.1","credential":"env:X"},{"name":"fw-10-0-0-1","url":"https://10.0.0.1","credential":"env:X","hide_users_and_public_addresses":true}]}`)); err != nil {
		t.Error(err)
	}
}

// What is missing for a directory of Microsoft Entra or for Azure is named, and so is where it comes from.
func TestEntraAndAzure(t *testing.T) {
	for _, kind := range []string{"entra", "azure"} {
		t.Run(kind, func(t *testing.T) { testApp(t, kind) })
	}
	const both = `"name":"cloud","directory_id":"a","application_id":"b","credential":"env:E","certificate_file":"entra.cer"`
	if _, err := Load(write(t, `{"entra":[{`+both+`}],"azure":[{`+both+`}]}`)); err == nil || !strings.Contains(err.Error(), "name used twice") {
		t.Errorf("one name in both: %v", err)
	}
}

func testApp(t *testing.T, kind string) {
	const good = `"name":"cloud","directory_id":"a","application_id":"b","credential":"env:E","certificate_file":"entra.cer"`
	for _, c := range []struct{ from, to, want string }{
		{`"directory_id":"a",`, "", `entra "cloud": directory_id is missing: Microsoft's portal shows it`},
		{`"application_id":"b",`, "", `entra "cloud": application_id is missing: Microsoft's portal shows it`},
		{`"credential":"env:E",`, "", `entra "cloud": credential is missing: besfort entra-key makes the key`},
		{`,"certificate_file":"entra.cer"`, "", `entra "cloud": certificate_file is missing: besfort entra-key writes this file`},
		{"entra.cer", `C:\\new\\test.cer`, `config`},
		{"entra.cer", `C:\new\test.cer`, `entra "cloud": certificate_file: in a path, \ has to stand twice`},
		{"env:E", "dpapi:besfort-relay", "is for the relay's own key"},
		{"env:E", "openbao:entra", `the config has no part "openbao"`},
		{`"name":"cloud"`, `"name":"c-198-51-100-7","hide_users_and_public_addresses":true`, "name can't have a public address"},
		{`"name":"cloud"`, `"name":"cloud","url":"https://login.example.com"`, `doesn't know the setting "url"`},
		{`"name":"cloud"`, `"name":"cloud","client_secret":"zebra"`, `doesn't know the setting "client_secret"`},
	} {
		_, err := Load(write(t, `{"`+kind+`":[{`+strings.Replace(good, c.from, c.to, 1)+`}]}`))
		if c.want == "config" {
			if err != nil {
				t.Errorf("%s: %v", c.to, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), strings.Replace(c.want, `entra "cloud"`, kind+` "cloud"`, 1)) || strings.Contains(err.Error(), "zebra") {
			t.Errorf("%q in place of %q: %v", c.to, c.from, err)
		}
	}
	if _, err := Load(write(t, `{"`+kind+`":[{`+good+`},{`+good+`}]}`)); err == nil || !strings.Contains(err.Error(), "name used twice") {
		t.Errorf("one name twice: %v", err)
	}
}

func TestRejects(t *testing.T) {
	cases := map[string]string{
		"token in config":                      `{"fortigate":[{"name":"fw1","url":"https://10.0.0.1","credential":"env:X","token":"abc"}]}`,
		"one that hides, with an address":      `{"fortigate":[{"name":"fw-198-51-100-7","url":"https://10.0.0.1","credential":"env:X","hide_users_and_public_addresses":true}]}`,
		"a Veeam that hides, with an address":  `{"veeam":[{"name":"b-198-51-100-7","url":"https://1","user":"b","credential":"env:X","hide_users_and_public_addresses":true}]}`,
		"a UniFi that hides, with an address":  `{"unifi":[{"name":"u-198-51-100-7","url":"https://1","credential":"env:X","hide_users_and_public_addresses":true}]}`,
		"bad name":                             `{"fortigate":[{"name":"FW 1","url":"https://10.0.0.1","credential":"env:X"}]}`,
		"duplicate":                            `{"fortigate":[{"name":"a","url":"https://1","credential":"env:X"},{"name":"a","url":"https://2","credential":"env:X"}]}`,
		"no credential":                        `{"fortigate":[{"name":"a","url":"https://1"}]}`,
		"relay's own key":                      `{"fortigate":[{"name":"a","url":"https://1","credential":"dpapi:besfort-relay"}]}`,
		"relay's own key for a domain":         `{"active_directory":[{"name":"a","url":"ldaps://1","user":"b@c","credential":"dpapi:besfort-relay"}]}`,
		"pin and ca":                           `{"fortigate":[{"name":"a","url":"https://1","credential":"env:X","pin_sha256":"x","ca_file":"y"}]}`,
		"password in config":                   `{"active_directory":[{"name":"a","url":"ldaps://1","user":"b@c","credential":"env:X","password":"abc"}]}`,
		"no user":                              `{"active_directory":[{"name":"a","url":"ldaps://1","credential":"env:X"}]}`,
		"no key of a UniFi console":            `{"unifi":[{"name":"a","url":"https://1"}]}`,
		"no key of an OPNsense":                `{"opnsense":[{"name":"a","url":"https://1","credential":"env:X"}]}`,
		"no ID for a Veeam":                    `{"veeam":[{"name":"a","url":"https://1","credential":"env:X"}]}`,
		"no secret for a Veeam":                `{"veeam":[{"name":"a","url":"https://1","user":"b"}]}`,
		"no address of a Veeam":                `{"veeam":[{"name":"a","user":"b","credential":"env:X"}]}`,
		"pin and ca for a Veeam":               `{"veeam":[{"name":"a","url":"https://1","user":"b","credential":"env:X","pin_sha256":"x","ca_file":"y"}]}`,
		"relay's own key for a Veeam":          `{"veeam":[{"name":"a","url":"https://1","user":"b","credential":"dpapi:besfort-relay"}]}`,
		"secret of a Veeam in config":          `{"veeam":[{"name":"a","url":"https://1","user":"b","credential":"env:X","secret":"abc"}]}`,
		"user without a domain":                `{"active_directory":[{"name":"a","url":"ldaps://1","user":"besfort","credential":"env:X"}]}`,
		"one name for a firewall and a domain": `{"fortigate":[{"name":"a","url":"https://1","credential":"env:X"}],"active_directory":[{"name":"a","url":"ldaps://1","user":"b@c","credential":"env:X"}]}`,
		"one account for two domains":          `{"active_directory":[{"name":"a","url":"ldaps://1","user":"b@c","credential":"env:X"},{"name":"d","url":"ldaps://2","user":"B@c","credential":"env:X"}]}`,
		"rate":                                 `{"calls_per_minute":100000,"fortigate":[]}`,
	}
	for name, s := range cases {
		if _, err := Load(write(t, s)); err == nil {
			t.Errorf("%s: accepted", name)
		} else if name == "token in config" && !strings.Contains(err.Error(), "token") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestAPIDeviceTwice(t *testing.T) {
	const fw, box = `"fortigate":[{"name":"fw","url":"https://10.0.0.1:8443","credential":"env:X"}],`, `{"name":"%s","url":"%s","credential":"env:X"}`
	for urls, want := range map[[2]string]string{
		{"https://10.0.0.2", "https://10.0.0.3"}:                   "",
		{"https://10.0.0.2", "https://10.0.0.2:8443"}:              "",
		{"https://box.example.lan", "https://BOX.example.lan:443"}: "has the same address",
		{"https://10.0.0.2", "https://10.0.0.1"}:                   "with the reader that the relay has for it",
	} {
		_, err := Load(write(t, "{"+fw+`"api_devices":[`+fmt.Sprintf(box, "a", urls[0])+","+fmt.Sprintf(box, "b", urls[1])+"]}"))
		if (want == "") != (err == nil) || want != "" && !strings.Contains(err.Error(), want) {
			t.Errorf("%v: %v, want %q", urls, err, want)
		}
	}
}

// A call names only the device, so a name is there once, whatever kind of device has it.
func TestOneNameForTwoKinds(t *testing.T) {
	entries := map[string]string{
		"fortigate":        `{"name":"a","url":"https://1","credential":"env:X"}`,
		"switches":         `{"name":"a","address":"1","allow_unencrypted_snmp_v2c":true,"community_credential":"env:X"}`,
		"active_directory": `{"name":"a","url":"ldaps://1","user":"b@c","credential":"env:X"}`,
		"opnsense":         `{"name":"a","url":"https://1","user":"b","credential":"env:X"}`,
		"veeam":            `{"name":"a","url":"https://1","user":"b","credential":"env:X"}`,
	}
	for one, first := range entries {
		if _, err := Load(write(t, `{"`+one+`":[`+first+`]}`)); err != nil {
			t.Errorf("%s: %v", one, err)
		}
		for other, second := range entries {
			if one == other {
				continue
			}
			if _, err := Load(write(t, `{"`+one+`":[`+first+`],"`+other+`":[`+second+`]}`)); err == nil || !strings.Contains(err.Error(), "name used twice") {
				t.Errorf("%s and %s: %v", one, other, err)
			}
		}
	}
}

func TestUserOfADomain(t *testing.T) {
	for kind, want := range map[string]string{
		"active_directory": `,"url":"ldaps://dc1" user is missing: the account of the relay, for example besfort@example.lan`,
		"opnsense":         `,"url":"https://1" user is missing: the key from the file of the API key, without key= in front`,
		"veeam":            `,"url":"https://1" user is missing: the clientId of the application that you made in Veeam`,
	} {
		url, want, _ := strings.Cut(want, " ")
		if _, err := Load(write(t, `{"`+kind+`":[{"name":"a"`+url+`,"credential":"env:X"}]}`)); err == nil || !strings.HasSuffix(err.Error(), want) {
			t.Errorf("%s, no user: %v", kind, err)
		}
	}
	for _, user := range []string{"besfort@example.lan", `EXAMPLE\\besfort`, "CN=besfort,DC=example,DC=lan"} {
		if _, err := Load(write(t, `{"active_directory":[{"name":"a","url":"ldaps://dc1","credential":"env:X","user":"`+user+`"}]}`)); err != nil {
			t.Errorf("%s: %v", user, err)
		}
	}
}

func TestInfisical(t *testing.T) {
	const (
		device = `"fortigate":[{"name":"fw1","url":"https://10.0.0.1","credential":"infisical:fw1"}]`
		place  = `"url":"https://keys","project_id":"6f1c-made-up","environment":"prod","client_id":"9a2b-made-up"`
		rest   = place + `,"credential":"env:X"`
	)
	p := write(t, `{"infisical":{`+place+`,"path":"/network/firewalls/","credential":"systemd:infisical","ca_file":"ca.pem"},`+device+`}`)
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.Infisical.CAFile != filepath.Join(filepath.Dir(p), "ca.pem") {
		t.Errorf("%+v", c.Infisical)
	}
	// The secret that opens Infisical must not go to a FortiGate, also beside an OpenBao.
	mixed := `{"openbao":{"url":"https://bao","credential":"env:X"},"infisical":{` + place + `,"credential":"systemd:infisical"},"fortigate":[{"name":"fw1","url":"https://10.0.0.1","credential":"SYSTEMD:Infisical"}]}`
	if _, err := Load(write(t, mixed)); err == nil || !strings.Contains(err.Error(), "the one that opens Infisical") {
		t.Errorf("the same credential twice: %v", err)
	}
	// And neither to the other server.
	if _, err := Load(write(t, `{"openbao":{"url":"https://bao","credential":"ENV:x"},"infisical":{`+rest+`},`+device+`}`)); err == nil || !strings.Contains(err.Error(), "the secret that opens the other") {
		t.Errorf("one credential for both servers: %v", err)
	}
	for _, other := range []string{"", `"openbao":{"url":"https://bao","credential":"env:X"},`} {
		if _, err := Load(write(t, `{`+other+device+`}`)); err == nil || !strings.Contains(err.Error(), `no part "infisical"`) {
			t.Errorf("without the part: %v", err)
		}
	}
	for part, want := range map[string]string{
		`"credential":"env:X"`:                              "url must be",
		strings.Replace(rest, "https", "http", 1):           "url must be",
		strings.Replace(rest, "keys", "me:hunter2@keys", 1): "url must be",
		strings.Replace(rest, "keys", "keys/api", 1):        "url must be",
		place:                                                       "client secret for Infisical is kept",
		place + `,"credential":"infisical:x"`:                       "can't be in Infisical itself",
		place + `,"credential":"openbao:x"`:                         "can't be in OpenBao itself",
		place + `,"credential":"dpapi:besfort-relay"`:               "for the relay's own key",
		rest + `,"path":"../x"`:                                     "path may hold only",
		rest + `,"path":"a//b"`:                                     "path may hold only",
		rest + `,"pin_sha256":"x","ca_file":"y"`:                    "not both",
		rest + `,"client_secret":"hunter2"`:                         "know the setting",
		strings.Replace(rest, "6f1c-made-up", "", 1):                "project_id is missing",
		strings.Replace(rest, "prod", "a b", 1):                     "environment is missing, or holds",
		strings.Replace(rest, `"client_id":"9a2b-made-up",`, "", 1): "client_id is missing",
	} {
		if _, err := Load(write(t, `{"infisical":{`+part+`},`+device+`}`)); err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: %v", part, err)
		}
	}
}

func TestOpenBao(t *testing.T) {
	const device = `"fortigate":[{"name":"fw1","url":"https://10.0.0.1","credential":"openbao:fw1"}]`
	p := write(t, `{"openbao":{"url":"https://bao.example.lan:8200/","folder":"network/firewalls","credential":"systemd:openbao","ca_file":"ca.pem"},`+device+`}`)
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.OpenBao.MountOrDefault() != "secret" || c.OpenBao.CAFile != filepath.Join(filepath.Dir(p), "ca.pem") {
		t.Errorf("%+v", c.OpenBao)
	}
	// The secret that opens OpenBao must not go to a FortiGate.
	mixed := `{"openbao":{"url":"https://bao","credential":"systemd:openbao"},"fortigate":[{"name":"fw1","url":"https://10.0.0.1","credential":"SYSTEMD:OpenBao"}]}`
	if _, err := Load(write(t, mixed)); err == nil || !strings.Contains(err.Error(), "the one that opens OpenBao") {
		t.Errorf("the same credential twice: %v", err)
	}
	// Nor to a switch, in any of its three settings.
	const sw = `"switches":[{"name":"sw1","address":"10.0.0.2","user":"b","auth_credential":"openbao:a","priv_credential":"openbao:p"},{"name":"sw2","address":"10.0.0.3","allow_unencrypted_snmp_v2c":true,"community_credential":"openbao:c"}]`
	const infisical = `"infisical":{"url":"https://keys","project_id":"6f1c-made-up","environment":"prod","client_id":"9a2b-made-up","credential":"systemd:infisical"},`
	for _, name := range []string{"", "openbao:a", "openbao:p", "openbao:c"} {
		for server, own := range map[string]string{"OpenBao": "systemd:openbao", "Infisical": "systemd:infisical"} {
			body := `{"openbao":{"url":"https://bao","credential":"systemd:openbao"},` + infisical + sw + `}`
			if name != "" {
				body = strings.Replace(body, name, own, 1)
			}
			if _, err := Load(write(t, body)); (err == nil) != (name == "") || name != "" && !strings.Contains(err.Error(), "the one that opens "+server) {
				t.Errorf("switches, with the credential of %s for %q: %v", server, name, err)
			}
		}
	}
	if _, err := Load(write(t, `{`+strings.ReplaceAll(sw, "openbao:", "infisical:")+`}`)); err == nil || strings.Count(err.Error(), `no part "infisical"`) != 3 {
		t.Errorf("switches without the part infisical: %v", err)
	}
	if _, err := Load(write(t, `{`+sw+`}`)); err == nil || strings.Count(err.Error(), `no part "openbao"`) != 3 {
		t.Errorf("switches without the part: %v", err)
	}
	// Nor to a domain controller, another firewall or a backup server.
	for _, list := range []string{"active_directory", "opnsense", "veeam", "unifi"} {
		entry := `"` + list + `":[{"name":"a","url":"https://dc1.example.lan","credential":"systemd:openbao","ca_file":"ca.pem"`
		if list != "unifi" { // it has a key and no user
			entry += `,"user":"b@example.lan"`
		}
		entry += "}]"
		if _, err := Load(write(t, `{"openbao":{"url":"https://bao","credential":"systemd:openbao"},`+entry+`}`)); err == nil || !strings.Contains(err.Error(), "the one that opens OpenBao") {
			t.Errorf("%s with the credential of OpenBao: %v", list, err)
		}
	}
	if _, err := Load(write(t, `{`+device+`}`)); err == nil || !strings.Contains(err.Error(), `no part "openbao"`) {
		t.Errorf("without the part: %v", err)
	}
	for part, want := range map[string]string{
		`"credential":"env:X"`:                                                    "url must be",
		`"url":"http://bao","credential":"env:X"`:                                 "url must be",
		`"url":"https://me:hunter2@bao","credential":"env:X"`:                     "url must be",
		`"url":"https://bao/ui","credential":"env:X"`:                             "url must be",
		`"url":"https://bao"`:                                                     "credential is missing",
		`"url":"https://bao","credential":"openbao:x"`:                            "can't be in OpenBao itself",
		`"url":"https://bao","credential":"dpapi:besfort-relay"`:                  "for the relay's own key",
		`"url":"https://bao","credential":"env:X","folder":"../sys"`:              "folder may hold only",
		`"url":"https://bao","credential":"env:X","folder":"a/../b"`:              "folder may hold only",
		`"url":"https://bao","credential":"env:X","mount":"/secret"`:              "mount may hold only",
		`"url":"https://bao","credential":"env:X","namespace":"a b"`:              "namespace may hold only",
		`"url":"https://bao","credential":"env:X","pin_sha256":"x","ca_file":"y"`: "not both",
		`"url":"https://bao","credential":"env:X","token":"hunter2"`:              "know the setting",
	} {
		if _, err := Load(write(t, `{"openbao":{`+part+`},`+device+`}`)); err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: %v", part, err)
		}
	}
}

func TestSwitches(t *testing.T) {
	const good = `"name":"sw1","address":"10.0.0.2","user":"besfort","auth_credential":"env:A","priv_credential":"env:P"`
	c, err := Load(write(t, `{"switches":[{`+good+`},{"name":"sw2","address":"10.0.0.3","allow_unencrypted_snmp_v2c":true,"community_credential":"env:C"}]}`))
	if err != nil || c.Devices() != 2 {
		t.Fatalf("%+v, %v", c, err)
	}
	for body, want := range map[string]string{
		`{` + good + `},{` + good + `}`: `switch "sw1": name used twice`,
		`{"name":"fw1","address":"10.0.0.2","user":"b","auth_credential":"env:A","priv_credential":"env:P"}`: `switch "fw1": name used twice`,
		`{"name":"a","user":"b","auth_credential":"env:A","priv_credential":"env:P"}`:                        "address is missing",
		`{"name":"a","address":"1","user":"b","auth_credential":"env:A"}`:                                    "priv_credential is missing",
		`{"name":"a","address":"1"}`: "user is missing",
		`{"name":"A 1","address":"1","user":"b","auth_credential":"env:A","priv_credential":"env:P"}`:                 "switch number 1: name must be lowercase",
		`{"name":"a","address":"https://10.0.0.2","user":"b","auth_credential":"env:A","priv_credential":"env:P"}`:    "address must be only",
		`{"name":"a","address":"1","allow_unencrypted_snmp_v2c":true,"community_credential":"env:C","auth":"sha512"}`: "remove it",
		`{"name":"a","address":"1","allow_unencrypted_snmp_v2c":true,"community_credential":"env:C","priv":"aes256"}`: "remove it",
		`{"name":"a","address":"1","community_credential":"env:C"}`:                                                   "allow_unencrypted_snmp_v2c",
		`{"name":"a","address":"1","allow_unencrypted_snmp_v2c":true}`:                                                "community_credential is missing",
		`{` + good + `,"community_credential":"env:C"}`:                                                               "allow_unencrypted_snmp_v2c",
		`{` + good + `,"allow_unencrypted_snmp_v2c":true,"community_credential":"env:C"}`:                             "remove it",
		`{` + good + `,"password":"a-long-password"}`:                                                                 "know the setting",
		// The relay's own key is never sent to a switch.
		`{"name":"a","address":"1","user":"b","auth_credential":"dpapi:besfort-relay","priv_credential":"env:P"}`:     "relay's own key",
		`{"name":"a","address":"1","user":"b","auth_credential":"env:A","priv_credential":"systemd:besfort-relay-2"}`: "relay's own key",
		`{"name":"a","address":"1","allow_unencrypted_snmp_v2c":true,"community_credential":"dpapi:besfort-relay"}`:   "relay's own key",
	} {
		_, err := Load(write(t, `{"fortigate":[{"name":"fw1","url":"https://10.0.0.1","credential":"env:X"}],"switches":[`+body+`]}`))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s\n got %v\nwant %s", body, err, want)
		}
	}
}

// Go fills the gaps of a second list from the first one: a switch would be read unencrypted with
// the community of another, and the devices of the first list would be gone.
func TestAFieldThatIsThereTwice(t *testing.T) {
	const open = `{"name":"a","address":"1","allow_unencrypted_snmp_v2c":true,"community_credential":"env:C"}`
	const fw = `{"name":"fw1","url":"https://10.0.0.1","credential":"env:X"}`
	for body, want := range map[string]string{
		`{"switches":[` + open + `],"switches":[{"name":"b","address":"2"}]}`:                       `"switches" stands here for the second time: keep one`,
		`{"switches":[` + open + `],"Switches":[{"name":"b","address":"2"}]}`:                       `"Switches" stands here for the second time: keep one`,
		`{"fortigate":[` + fw + `],"calls_per_minute":5,"fortigate":[]}`:                            `"fortigate" stands here for the second time: keep one`,
		`{"fortigate":[` + fw + `,{"name":"b","url":"https://1","name":"c","credential":"env:X"}]}`: `"name" stands here for the second time: keep one`,
		`{"fortigate":[` + fw + `]}{"switches":[` + open + `]}`:                                     "something stands behind the last bracket",
	} {
		if _, err := Load(write(t, body)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s\n got %v\nwant %s", body, err, want)
		}
	}
	if c, err := Load(write(t, `{"fortigate":[`+fw+`],"switches":[`+open+`]}`+"\n\n")); err != nil || c.Devices() != 2 {
		t.Errorf("a good config: %+v, %v", c, err)
	}
}

// A key that somebody pasted as the name of a device is in no message, whatever else is missing.
func TestAKeyInPlaceOfTheName(t *testing.T) {
	for _, kind := range []string{"fortigate", "switches", "active_directory", "opnsense", "veeam", "unifi", "entra", "azure"} {
		_, err := Load(write(t, `{"`+kind+`":[{"name":"Hunter2 Secret\u001b[31m"}]}`))
		if err == nil || !strings.Contains(err.Error(), "name must be") || strings.Contains(err.Error(), "Hunter2") || strings.Contains(err.Error(), "\x1b") {
			t.Errorf("%s: %q", kind, err)
		}
	}
	if _, err := Load(write(t, `{"fortigate":[{"name":"branch","url":"https://192.0.2.1"}]}`)); err == nil || !strings.Contains(err.Error(), "keychain:branch") {
		t.Errorf("a right name: %v", err)
	}
}

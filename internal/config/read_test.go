// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package config

import (
	"reflect"
	"slices"
	"strings"
	"testing"
)

// Each mistake people make by hand gets the line where they have to look, and what to do there.
func TestMistakes(t *testing.T) {
	utf16 := func(s string) string { return strings.Join(strings.Split(s, ""), "\x00") + "\x00" }
	for text, want := range map[string]string{
		"":                       "line 1: the file is empty",
		" \n\n":                  "line 1: the file is empty",
		"{":                      "line 1: the end of the file is missing",
		"{\n \"fortigate\": [\n": "line 3: the end of the file is missing",
		"{\n \"audit_file\": \"a\"\n \"fortigate\": []\n}":                              "line 2: a comma is missing at the end",
		"{\r\n \"audit_file\": \"a\"\r\n\r\n \"fortigate\": []\r\n}":                    "line 2: a comma is missing at the end",
		"{\"fortigate\": [\n {\"name\":\"a\"}\n {\"name\":\"b\"}\n]}":                   "line 2: a comma is missing at the end",
		"{\n \"audit_file\": \"a\",\n}":                                                 "line 2: a comma is too many",
		"{\n \"audit_file\": \"a\",,\n \"fortigate\": []}":                              "line 2: a comma is too many",
		"{\"fortigate\": [\n {\"name\":\"a\"},\n]}":                                     "line 2: a comma is too many",
		"{\n \"audit_file\" \"a\"\n}":                                                   "line 2: a colon is missing",
		"{\n \"audit_file\":\n}":                                                        "line 3: something is missing in front of }",
		"{\n \"fortigate\": [\n {\"name\":\"a\"}\n}":                                    "line 4: a ] is missing in front of }",
		"{\n \"fortigate\": [\n {\"name\":\"a\"\n]}":                                    "line 4: a } is missing in front of ]",
		"{\n \"audit_file\": \"a,\n \"fortigate\": []}":                                 "line 2: a quotation mark is missing at the end of a text",
		"{\n \"audit_file\": \"a,\r\n \"fortigate\": []}":                               "line 2: a quotation mark is missing at the end of a text",
		"{\n \"audit_file\": a\n}":                                                      "line 2: a text or a name has no quotation marks",
		"{\n \"audit_file\": fw1\n}":                                                    "line 2: a text or a name has no quotation marks",
		"{\n \"audit_file\": /srv/a.jsonl\n}":                                           "line 2: a text or a name has no quotation marks",
		"{\n \"audit_file\": -fw1\n}":                                                   "line 2: a text or a name has no quotation marks",
		"{\n /* office */\n \"fortigate\": []}":                                         "line 2: a comment",
		"{\"switches\": [{\n \"allow_unencrypted_snmp_v2c\": \"true\"}]}":               `line 2: "allow_unencrypted_snmp_v2c" needs true or false`,
		"{\"switches\": [{\n \"allow_unencrypted_snmp_v2c\": true\n \"user\": \"a\"}]}": "line 2: a comma is missing at the end",
		"{\"switches\": [{\n \"allow_unencrypted_snmp_v2c\": true\"user\": \"a\"}]}":    "line 2: a comma is missing at the end",
		"{\"switches\": [{\n \"allow_unencrypted_snmp_v2c\": yes}]}":                    "line 2: a text or a name has no quotation marks",
		"{\"switches\": [{\n \"allow_unencrypted_snmp_v3\": true}]}":                    "line 2: the relay doesn't know this setting",
		"{\"switches\": [{\n \"hide_users_and_public_addresses\": true}]}":              "line 2: hide_users_and_public_addresses doesn't belong here: it goes into the entry of a device, and only for azure, entra, fortigate, unifi and veeam",
		"{\n \"hide_users_and_public_addresses\": true}":                                "line 2: hide_users_and_public_addresses doesn't belong here",
		"{\n \"audit_file\": north/a\n}":                                                "line 2: a text or a name has no quotation marks",
		"{\n \"audit_file\": null\"fortigate\": []}":                                    "line 2: a comma is missing at the end",
		"{\n audit_file: \"a\"\n}":                                                      "line 2: a text or a name has no quotation marks",
		"{\n \"audit_file\": \"a\"b\"\n}":                                               "line 2: a comma or a quotation mark is missing",
		"{\n 'audit_file': 'a'\n}":                                                      "line 2: only straight quotation marks",
		"{\n \"audit_file\": “a”\n}":                                                    "line 2: only straight quotation marks",
		"{\n \"audit_file\": \"a\tb\"\n}":                                               "line 2: a tab",
		"{\n // office\n \"fortigate\": []}":                                            "line 2: a comment",
		"{\n # office\n \"fortigate\": []}":                                             "line 2: a comment",
		"{\n \"audit_file\": \"C:\\Besfort\\Users\"\n}":                                 "line 2: in a text, \\ has to stand twice",
		"{\n}\n{}":                        "line 3: something stands behind the last bracket",
		"{\n}}":                           "line 2: something stands behind the last bracket",
		"{\n \"audit_file\": \"\xe9\"\n}": "line 2: a letter is saved in another encoding",
		"\xff\xfe" + utf16("{\n}"):        "line 1: the file is saved in another encoding",
		utf16("{\n}"):                     "line 1: the file is saved in another encoding",
		"[]":                              "line 1: the file has to begin with {",
		"{\n \"fortigate\": [],\n \"fortigate\": []\n}":                                                                                 `line 3: "fortigate" stands here for the second time`,
		"{\"fortigate\": [\n {\"name\":\"a\",\n \"name\":\"b\"}]}":                                                                      `line 3: "name" stands here for the second time`,
		"{\"fortigate\": [{\n \"urll\":\"a\"}]}":                                                                                        `line 2: the relay doesn't know the setting "urll"`,
		"{\"fortigate\": [{\n \"Hn3kd93mzp05tbx4Lw8rcj26vfgyQQ\":\"a\"}]}":                                                              "line 2: the relay doesn't know this setting",
		"{\n \"calls_per_minute\": \"60\"}":                                                                                             `line 2: "calls_per_minute" needs a whole number`,
		"{\n \"calls_per_minute\": 60.5}":                                                                                               `line 2: "calls_per_minute" needs a whole number`,
		"{\"fortigate\": [{\n \"name\":5}]}":                                                                                            `line 2: "name" needs a text in quotation marks`,
		"{\n \"fortigate\": {\"name\":\"a\"}}":                                                                                          `line 2: "fortigate" needs a list in [ ]`,
		"{\n \"fortigate\": [\"Hn3kd93mzp05tbx4Lw8rcj26vfgyQQ\"]}":                                                                      `line 2: "fortigate" needs settings in { }`,
		"{\"fortigate\": [\n {\"name\":\"a\"\n {\"name\":\"b\"}\n]}":                                                                    "line 3: a } and a comma are missing before this {",
		"{\"fortigate\": [\n {\"name\":\"a\",\n {\"name\":\"b\"}\n]}":                                                                   "line 3: a } is missing before this {, in front of the comma",
		"{\"fortigate\": [\n {\"name\":\"a\"},\n \"calls_per_minute\": 60\n}":                                                           `line 3: "fortigate" needs settings in { }, or a ] is missing at the end of its list`,
		"{\"fortigate\": [\n {\"name\":\"a\"}\n \"calls_per_minute\": 60\n}":                                                            "line 2: a ] and a comma are missing at the end",
		"{\"fortigate\": [{\n \"1234\":\"a\"}]}":                                                                                        "line 2: the relay doesn't know this setting",
		"{\n \"audit_file\": \"/srv/B\xfcro/audit.jsonl\"\n}":                                                                           "line 2: a letter is saved in another encoding",
		"{\"fortigate\": [{\"name\":\"Hn3kd93mzp05tbx4Lw8rcj26vfgyQQ\",\"ca_file\":\"C:\\new.pem\"}]}":                                  "fortigate number 1: ca_file: in a path, \\ has to stand twice",
		"{\n \"openbao\": \"https://192.0.2.1\"}":                                                                                       `line 2: "openbao" needs settings in { }`,
		"{\n \"audit_file\": \"C:\\new\\test.jsonl\"}":                                                                                  "audit_file: in a path, \\ has to stand twice",
		"{\"active_directory\": [{\"name\":\"office\",\"ca_file\":\"C:\\temp\\new.pem\"}]}":                                             "active_directory \"office\": ca_file: in a path, \\ has to stand twice",
		"{\"active_directory\": [{\"name\":\"office\",\"url\":\"ldaps://dc1\",\"credential\":\"env:A\",\"user\":\"OFFICE\\besfort\"}]}": "active_directory \"office\": user: \\ has to stand twice",
		`{"active_directory":[{"name":"office","url":"ldaps://dc1","credential":"env:A","user":"besfort"}]}`:                            `active_directory "office": user needs the domain, too: besfort@example.lan, or "EXAMPLE\\besfort" with \ twice`,
		"{\"active_directory\": [{\"name\":\"office\",\n\"url\":\"a\"\n\"user\":\"b\"}]}":                                               "line 2: a comma is missing at the end",
		"{\"opnsense\": [{\"name\":\"edge\",\"ca_file\":\"C:\\temp\\new.pem\"}]}":                                                       "opnsense \"edge\": ca_file: in a path, \\ has to stand twice",
		"{\"veeam\": [{\"name\":\"backup\",\"ca_file\":\"C:\\temp\\new.pem\"}]}":                                                        "veeam \"backup\": ca_file: in a path, \\ has to stand twice",
		`{"veeam":[{"name":"backup","url":"https://192.0.2.1:9419","credential":"env:X"}]}`:                                             `veeam "backup": user is missing`,
		`{"veeam":[{"name":"backup"}]}`:                                                                                                 `veeam "backup": url is missing: the address of the device, for example https://192.0.2.1:9419`,
		`{"opnsense":[{"name":"edge","url":"https://192.0.2.1","credential":"env:X"}]}`:                                                 `opnsense "edge": user is missing`,
		"{\"fortigate\": [{\"name\":\"fw1\",\"ca_file\":\"C:\\temp\\new.pem\"}]}":                                                       "fortigate \"fw1\": ca_file: in a path, \\ has to stand twice",
		`{"openbao":{"ca_file":"C:\new.pem"}}`:                                                                                          "ca_file of the server with the keys: in a path, \\ has",
		`{"infisical":{"ca_file":"C:\new.pem"}}`:                                                                                        "ca_file of the server with the keys: in a path, \\ has",
		`{"fortigate":[{"name":"fw1"}]}`:                                                                                                `fortigate "fw1": url is missing`,
		`{"fortigate":[{"name":"fw1","url":"https://192.0.2.1","credential":"env:X"},{"name":"fw1","url":"https://192.0.2.1","credential":"env:X"}]}`:                                                       `fortigate "fw1": name used twice`,
		`{"fortigate":[{"name":"Hn3kd93mzp05tbx4Lw8rcj26vfgyQQ","url":"https://192.0.2.1","credential":"env:X"},{"name":"Hn3kd93mzp05tbx4Lw8rcj26vfgyQQ","url":"https://192.0.2.1","credential":"env:X"}]}`: "fortigate number 1: name must be lowercase",
		`{"fortigate":[{"name":"FW 1","url":"https://192.0.2.1","credential":"env:X"}]}`:                                                                                                                    "fortigate number 1: name must be lowercase",
	} {
		_, err := Load(write(t, text))
		if err == nil || !strings.Contains(err.Error(), "config.json: "+want) || strings.Contains(err.Error(), "Hn3kd93") {
			t.Errorf("%q:\n got %v\nwant %s", text, err, want)
		}
	}
}

// What the relay took before, it still takes.
func TestNoMistakes(t *testing.T) {
	for _, text := range []string{
		"\ufeff{\r\n}\r\n", // the way some editors on Windows save it
		`{"fortigate":null,"audit_file":null,"openbao":null}`,
		`{"FortiGate":[{"Name":"fw1","URL":"https://192.0.2.1","credential":"env:X"}],"Calls_Per_Minute":60}`,
		`{"audit_file":"C:\\Besfort\\new\\audit.jsonl"}`,
	} {
		if _, err := Load(write(t, text)); err != nil {
			t.Errorf("%s: %v", text, err)
		}
	}
}

// A word without a colon is no setting. It can be a password that somebody wrote in the wrong place.
func TestWordWithoutAColon(t *testing.T) {
	for _, text := range []string{
		`{"switches":[{"community_credential":"env:C",` + "\n" + ` "commx7q"}]}`,
		`{"switches":[{"community_credential":"env:C",` + "\n" + ` "commx7q", "user":"a"}]}`,
		`{"switches":[{"community_credential":"env",` + "\n" + `"commx7q"]}`,
		`{"fortigate":[{"credential":"env:C",` + "\n" + ` "commx7q" }]}`,
		`{"audit_file":"a",` + "\n" + ` "commx7q" "b"}`,
		`{"audit_file":"a",` + "\n" + ` "commx7q"`,
	} {
		err := decode([]byte(text), new(Config))
		if err == nil || err.Error() != "line 2: a colon is missing behind a name" {
			t.Errorf("%s: %v", text, err)
		}
	}
	for _, text := range []string{`{"loud":1}`, "{\n \"loud\"\n : 1}", "{\"audit_file\":\"a\",\n\n\"loud\" :1}"} {
		if err := decode([]byte(text), new(Config)); err == nil || !strings.Contains(err.Error(), `the relay doesn't know the setting "loud"`) {
			t.Errorf("%s: %v", text, err)
		}
	}
}

// The message names every kind of device that has the setting, and no other.
func TestWhoCanHide(t *testing.T) {
	var have []string
	for _, f := range reflect.VisibleFields(reflect.TypeFor[Config]()) {
		if f.Type.Kind() != reflect.Slice || f.Type.Elem().Kind() != reflect.Struct {
			continue
		}
		if _, ok := f.Type.Elem().FieldByName("HideUsersAndPublicAddresses"); ok {
			name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			have = append(have, name)
		}
	}
	slices.Sort(have)
	if n := len(have) - 1; n < 1 || strings.Join(have[:n], ", ")+" and "+have[n] != canHide {
		t.Errorf("%q, and the message says %s", have, canHide)
	}
}

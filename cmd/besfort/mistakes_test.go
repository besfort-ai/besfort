// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/internal/config"
	"github.com/besfort-ai/besfort/internal/secrets"
)

func configWith(t *testing.T, text string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// wantLines wants each line once and in this order, and no other line that begins like one of a device.
func wantLines(t *testing.T, out string, want ...string) {
	t.Helper()
	var got []string
	for line := range strings.Lines(out) {
		if strings.Contains(line, ": FAILED: ") {
			got = append(got, strings.TrimSpace(line))
		}
	}
	if len(got) != len(want) {
		t.Errorf("%d mistakes, want %d:\n%s", len(got), len(want), out)
		return
	}
	for i := range want {
		if !strings.HasPrefix(got[i], want[i]) {
			t.Errorf("got  %q\nwant %q", got[i], want[i])
		}
	}
}

// Somebody who fills in the example step by step hears about everything that is left, also without the key.
func TestCheckOfTheExample(t *testing.T) {
	path := configWith(t, strings.Replace(exampleConfig, "%s", "env:NOT_THERE", 1))
	out, _, code := runCLI(t, "--config", path, "check")
	if code != 1 || strings.Contains(out, "is valid") || !strings.Contains(out, "Config "+path+" has mistakes. Audit file: ") {
		t.Errorf("%d %s", code, out)
	}
	wantLines(t, out, "fw1: FAILED: FortiGate fw1: pin_sha256 must be", "fw1: FAILED: credential in env: there is no secret under this name")

	// A key that is not there is no mistake in the config.
	edit(t, path, "paste the output of: besfort fingerprint https://192.168.1.99", strings.Repeat("ab", 32))
	out, _, code = runCLI(t, "--config", path, "check")
	if code != 1 || !strings.Contains(out, "is valid") {
		t.Errorf("%d %s", code, out)
	}
	wantLines(t, out, "fw1: FAILED: credential in env: there is no secret under this name")
}

// With a mistake in one device the relay starts, so the check still asks the others. It names each mistake once.
func TestCheckNamesAllMistakes(t *testing.T) {
	path := labConfig(t)
	const more = `"timeout_seconds":1,"credential":"env:NOT_THERE"`
	edit(t, path, `{"fortigate":[`, `{
		"switches":[
			{"name":"sw1","address":"sw1:port","user":"`+strings.Repeat("u", 33)+`","auth":"md5","priv":"des","auth_credential":"nothing","priv_credential":"env:NOT_THERE"},
			{"name":"sw2","address":"192.0.2.2","user":"u","auth":"sha224","priv":"aes256","auth_credential":"env:NOT_THERE","priv_credential":"env:NOT_THERE"},
			{"name":"sw3","address":"sw 3","allow_unencrypted_snmp_v2c":true,"community_credential":"env:NOT_THERE"}],
		"active_directory":[{"name":"office","url":"ldap://dc1.example.lan","user":"besfort@example.lan","pin_sha256":"`+strings.Repeat("ab", 20)+`",`+more+`}],
		"opnsense":[{"name":"edge","url":"http://192.0.2.3","user":"key=abc","ca_file":"none.pem",`+more+`}],
		"veeam":[{"name":"backup","url":"192.0.2.4","user":"a b","pin_sha256":"zz",`+more+`}],
		"unifi":[{"name":"wifi","url":"https://api.ui.com","pin_sha256":"zz",`+more+`}],
		"fortigate":[{"name":"fw1","url":"192.0.2.1","pin_sha256":"zz",`+more+`},`)
	out, errOut, code := runCLI(t, "--config", path, "check")
	if code != 1 || strings.Contains(out, "is valid") || !strings.Contains(out, "\n  lab: ok, ") || !strings.Contains(errOut, "8 of 9 devices failed: fw1, sw1, sw2, sw3, office, edge, backup, wifi\n") {
		t.Errorf("%d %s%s", code, out, errOut)
	}
	const missing = "FAILED: credential in env: there is no secret"
	wantLines(t, out,
		"fw1: FAILED: FortiGate fw1: url must start with https://", "fw1: FAILED: FortiGate fw1: pin_sha256 must be", "fw1: "+missing,
		"sw1: FAILED: switch sw1: address must be", "sw1: FAILED: switch sw1: SNMPv3 needs a user, with at most 32",
		"sw1: FAILED: switch sw1: the sign-in must be", "sw1: FAILED: switch sw1: the encryption must be", "sw1: FAILED: the credential must begin with",
		"sw2: FAILED: switch sw2: aes256 needs", "sw2: "+missing,
		"sw3: FAILED: switch sw3: address must be", "sw3: "+missing,
		"office: FAILED: Active Directory office: url must be", "office: FAILED: Active Directory office: pin_sha256 has 40", "office: "+missing,
		"edge: FAILED: OPNsense edge: url must be", "edge: FAILED: OPNsense edge: user must be", "edge: FAILED: OPNsense edge: read ca_file: open "+filepath.Join(filepath.Dir(path), "none.pem"), "edge: "+missing,
		"backup: FAILED: Veeam backup: url must be", "backup: FAILED: Veeam backup: user must be", "backup: FAILED: Veeam backup: pin_sha256 must be", "backup: "+missing,
		"wifi: FAILED: UniFi wifi: url must be the address of the console", "wifi: FAILED: UniFi wifi: pin_sha256 must be", "wifi: "+missing)
	for _, setting := range []string{"(setting auth)", "(setting priv)"} {
		if !strings.Contains(out, setting) {
			t.Errorf("no %s in %s", setting, out)
		}
	}
}

// With one of these mistakes the relay doesn't start at all. The message still names those of the single devices.
func TestCheckNamesTheMistakesOfTheWholeConfigToo(t *testing.T) {
	path := configWith(t, `{"max_result_kb":-1,
		"openbao":{"url":"https://192.0.2.9","role_id":"a","credential":"vault:b","pin_sha256":"zz"},
		"infisical":{"url":"https://192.0.2.8","client_id":"a","project_id":"b","environment":"c","credential":"env:B","ca_file":"none.pem"},
		"fortigate":[{"name":"fw1","url":"http://192.0.2.1","credential":"openbao:fw1"},{"name":"fw2","pin_sha256":"zz"}],
		"switches":[{"name":"sw1","address":"https://192.0.2.2","auth":"md5"},{"name":"sw2","address":"192.0.2.3","allow_unencrypted_snmp_v2c":true,"user":"u"}],
		"veeam":[{"name":"backup","credential":"env:A"}]}`)
	out, errOut, code := runCLI(t, "--config", path, "check")
	if code != 1 || strings.Contains(out, "Config ") {
		t.Errorf("%d %s", code, out)
	}
	got := strings.Split(strings.TrimSpace(errOut), "\n")
	want := []string{
		"error: config " + path + ": max_result_kb must be",
		`fortigate "fw2": url is missing`, `fortigate "fw2": credential is missing`,
		`switch "sw1": address must be only`, `switch "sw1": user is missing`, `switch "sw1": auth_credential is missing`, `switch "sw1": priv_credential is missing`, `switch "sw2": allow_unencrypted_snmp_v2c is for`,
		`veeam "backup": url is missing`, `veeam "backup": user is missing`,
		"openbao: pin_sha256 must be", "infisical: read ca_file: open ", "openbao: the server with the keys: the credential must begin with",
		"FortiGate fw1: url must start with", "FortiGate fw2: pin_sha256 must be", "switch sw1: the sign-in must be",
		"To ask others for help",
	}
	if len(got) != len(want) {
		t.Fatalf("%d lines, want %d:\n%s", len(got), len(want), errOut)
	}
	for i := range want {
		if !strings.HasPrefix(got[i], want[i]) {
			t.Errorf("got  %q\nwant %q", got[i], want[i])
		}
	}
}

// Each message names the device and the setting, also with two mistakes in one device.
func TestMessagesNameTheDeviceAndTheSetting(t *testing.T) {
	t.Setenv("THERE", "abc")
	odd := rand.Text // a new text each time
	says := map[string]string{"name": "name must be", "url": "url", "user": "user", "credential": "the credential must begin with", "pin_sha256": "pin_sha256 must be", "ca_file": "read ca_file: ",
		"auth": "(setting auth)", "priv": "(setting priv)", "auth_credential": "(setting auth_credential)", "priv_credential": "(setting priv_credential)"}
	type settings = map[string]any
	check := func(where, value string, config settings, want ...string) {
		t.Helper()
		text, err := json.Marshal(config)
		if err != nil {
			t.Fatal(err)
		}
		out, errOut, code := runCLI(t, "--config", configWith(t, string(text)), "check")
		if code != 1 {
			t.Errorf("%s: exit code %d", where, code)
		}
		for _, w := range want {
			if !strings.Contains(out+errOut, w) {
				t.Errorf("%s: no %q in %s%s", where, w, out, errOut)
			}
		}
		for part := range strings.FieldsFuncSeq(value, func(r rune) bool { return strings.ContainsRune(" ./:@", r) }) {
			if len(part) > 20 && strings.Contains(out+errOut, part) {
				t.Errorf("%s: more than the names in %s%s", where, out, errOut)
			}
		}
	}
	files := map[string]string{
		"a word": odd(), "a dot": "abc." + odd(), "a slash": odd() + "/" + odd() + "." + odd(), "an address": "https://" + odd() + ":" + odd() + "@192.0.2.1",
	}
	for _, kind := range []string{"fortigate", "active_directory", "opnsense", "veeam", "unifi", "switches"} {
		right := settings{"name": "x1", "url": "https://192.0.2.1", "credential": "env:THERE"}
		switch kind {
		case "active_directory":
			right["url"], right["user"] = "ldaps://192.0.2.1", "abc@example.lan"
		case "opnsense", "veeam":
			right["user"] = "abc"
		case "switches":
			right = settings{"name": "x1", "address": "192.0.2.1", "user": "abc", "auth": "sha256", "priv": "aes128", "auth_credential": "env:THERE", "priv_credential": "env:THERE"}
		}
		wrong := map[[2]string]string{} // by the setting, and what is odd about it
		for field := range right {
			if field != "address" { // it can be the name of a computer
				wrong[[2]string{field}] = odd()
			}
		}
		if _, there := right["user"]; there {
			wrong[[2]string{"user"}] = odd() + " " + odd() // too long for a switch, and a blank is too much for the others
		}
		if kind != "switches" {
			wrong[[2]string{"pin_sha256"}] = odd()
			for what, file := range files {
				wrong[[2]string{"ca_file", what}] = file
			}
		}
		for at, value := range wrong {
			field := at[0]
			device := maps.Clone(right)
			device[field] = value
			// The second mistake in the same device.
			second := settings{"pin_sha256": "zz"}
			switch {
			case kind == "switches" && field == "auth":
				second = settings{"priv": "des"}
			case kind == "switches":
				second = settings{"auth": "md5"}
			case field == "pin_sha256" || field == "ca_file":
				second = settings{"url": "http://192.0.2.1"}
			}
			both := maps.Clone(device)
			maps.Copy(both, second)
			name := "x1"
			if field == "name" {
				name = "number 1"
			}
			also := map[string]string{"pin_sha256": name + ": pin_sha256 must be", "url": name + ": url must ", "auth": name + ": the sign-in must be", "priv": name + ": the encryption must be"}[slices.Collect(maps.Keys(second))[0]]
			where := kind + ", " + field + " " + at[1]
			if field != "user" || kind != "switches" {
				check(where, value, settings{kind: []any{device}}, name, says[field])
			}
			check(where+" and a second mistake", value, settings{kind: []any{both}}, name, says[field], also)
			// The second device makes the whole config wrong, so that the message has another way.
			check(where+" and a second device", value, settings{kind: []any{both, settings{"name": "x2"}}}, name, says[field], also, "is missing")
		}
	}
	for part, right := range map[string]settings{
		"openbao":   {"url": "https://192.0.2.9", "role_id": "a", "credential": "env:B"},
		"infisical": {"url": "https://192.0.2.9", "client_id": "a", "project_id": "b", "environment": "c", "credential": "env:B"},
	} {
		for what, file := range files {
			both := maps.Clone(right)
			both["ca_file"], both["credential"] = file, odd()
			check(part+", "+what, file+" "+both["credential"].(string), settings{part: both}, part+": read ca_file: ", part+": the server with the keys: the credential must begin with")
		}
	}
}

// A mistake that only a device with its key on such a server would notice doesn't keep the check from asking the others.
func TestCheckGoesOnWithAMistakeAtTheServerWithTheKeys(t *testing.T) {
	const bao, infisical = `"openbao":{"url":"%s","role_id":"a","credential":"%s"}`, `"infisical":{"url":"%s","client_id":"a","project_id":"b","environment":"c","credential":"%s"}`
	const credential, address = "the server with the keys: the credential must begin with", "url needs a name or an IP address, and a port from 1 to 65535"
	for name, form := range map[string]string{"openbao": bao, "infisical": infisical} {
		for _, c := range []struct{ url, credential, want string }{
			{"https://192.0.2.9", "vault:b", credential},
			{"https://192.0.2.9:99999", "env:B", address},
			{"https://192.0.2.9:0", "env:B", address},
			{"https://:8200", "env:B", address},
		} {
			path := labConfig(t)
			edit(t, path, `{"fortigate":[`, `{`+fmt.Sprintf(form, c.url, c.credential)+`,"fortigate":[`)
			out, errOut, code := runCLI(t, "--config", path, "check")
			if code != 0 || errOut != "" || !strings.Contains(out, "Config "+path+" has mistakes. ") || !strings.Contains(out, "\n  "+name+": "+c.want) || !strings.Contains(out, "\n  lab: ok, ") {
				t.Errorf("%s %+v: %d %s%s", name, c, code, out, errOut)
			}
			if got := call(t, overStdio(t, path), "list_interfaces", "lab"); !strings.Contains(got, `"name"`) {
				t.Errorf("%s %+v: the relay doesn't serve the device: %s", name, c, got)
			}
			// Before the code is used, somebody has to repair it.
			if out, errOut, code := runCLI(t, "--config", path, "connect", "https://192.0.2.1", "code"); code != 1 || !strings.Contains(errOut, "the code was not used: config "+path+": "+name+": "+c.want) {
				t.Errorf("%s %+v: %d %s%s", name, c, code, out, errOut)
			}

			// The exit code is that of the devices.
			edit(t, path, "env:BESFORT_LAB_TOKEN", "env:NOT_THERE")
			if out, errOut, code := runCLI(t, "--config", path, "check"); code != 1 || !strings.Contains(errOut, "1 of 1 devices failed: lab") {
				t.Errorf("%s %+v: %d %s%s", name, c, code, out, errOut)
			}
		}
	}
}

// Somebody saves the config while the check runs. All that it says is about the one that it has read.
func TestCheckReadsTheConfigOnce(t *testing.T) {
	path := labConfig(t)
	right, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	const more = `{"name":"fw1","url":"https://192.0.2.1","credential":"env:NOT_THERE","pin_sha256":"zz"},`
	working := openStores
	t.Cleanup(func() { openStores = working })
	check := func(before, after string) (string, string, int) {
		t.Helper()
		write := func(start string) {
			if err := os.WriteFile(path, []byte(strings.Replace(string(right), `{"fortigate":[`, start, 1)), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		write(before)
		openStores = func() *secrets.Resolver { // the first thing after the config was read
			write(after)
			return working()
		}
		return runCLI(t, "--config", path, "check")
	}
	// A device more.
	out, errOut, code := check(`{"fortigate":[`+more, `{"fortigate":[`+more+strings.Replace(more, "fw1", "fw2", 1))
	if code != 1 || !strings.Contains(out, "\n  lab: ok, ") || !strings.Contains(errOut, "1 of 2 devices failed: fw1\n") {
		t.Errorf("%d %s%s", code, out, errOut)
	}
	// The mistake is repaired.
	out, errOut, code = check(`{"max_result_kb":-1,"fortigate":[`, `{"fortigate":[`)
	if code != 1 || !strings.Contains(errOut, "max_result_kb must be") {
		t.Errorf("%d %s%s", code, out, errOut)
	}
}

// Go takes such an address, but nothing can answer there.
func TestAnAddressThatCantWork(t *testing.T) {
	path := labConfig(t)
	const user = `"user":"abc@example.lan"`
	kinds := map[string]struct{ start, more, want string }{
		"fortigate":        {"https://", "", "url must be just https://host[:port]"},
		"active_directory": {"ldaps://", user, "url must be just ldaps://host[:port]"},
		"opnsense":         {"https://", `"user":"abc"`, "url must be just https://host or"},
		"veeam":            {"https://", `"user":"abc"`, "url must be just https://host:port"},
		"unifi":            {"https://", "", "url must be just https://host or"},
		"switches":         {"", user + `,"auth_credential":"env:LONG_ENOUGH","priv_credential":"env:LONG_ENOUGH"`, "address must be just"},
	}
	t.Setenv("LONG_ENOUGH", "abcdefgh")
	var devices, failed []string
	for kind, k := range kinds {
		var entries []string
		for i, host := range []string{"192.0.2.1:99999", "192.0.2.1:0", ":443"} {
			name, setting := fmt.Sprintf("%s%d", kind, i), "url"
			if kind == "switches" {
				setting = "address"
			}
			failed = append(failed, name)
			entry := fmt.Sprintf(`{"name":%q,%q:%q`, name, setting, k.start+host)
			if kind != "switches" {
				entry += `,"credential":"env:LONG_ENOUGH"`
			}
			if k.more != "" {
				more := k.more
				if i > 0 {
					more = strings.Replace(more, "abc@", fmt.Sprintf("abc%d@", i), 1)
				}
				entry += "," + more
			}
			entries = append(entries, entry+"}")
		}
		if kind == "fortigate" {
			edit(t, path, `{"fortigate":[`, `{"fortigate":[`+strings.Join(entries, ",")+",")
		} else {
			devices = append(devices, fmt.Sprintf(`%q:[%s]`, kind, strings.Join(entries, ",")))
		}
	}
	edit(t, path, `{"fortigate":[`, "{"+strings.Join(devices, ",")+`,"fortigate":[`)
	out, errOut, code := runCLI(t, "--config", path, "check")
	if code != 1 || !strings.Contains(out, " has mistakes. ") || !strings.Contains(out, "\n  lab: ok, ") || !strings.Contains(errOut, "18 of 19 devices failed") {
		t.Errorf("%d %s%s", code, out, errOut)
	}
	for _, name := range failed {
		want := "  " + name + ": FAILED: "
		_, text, _ := strings.Cut(out, want)
		line, _, _ := strings.Cut(text, "\n")
		if strings.Count(out, want) != 1 || !strings.Contains(line, name+": "+kinds[name[:len(name)-1]].want) {
			t.Errorf("%s: %q", name, line)
		}
	}
	// The relay starts and serves the other device.
	if got := call(t, overStdio(t, path), "list_interfaces", "lab"); !strings.Contains(got, `"name"`) {
		t.Errorf("the relay doesn't serve the device: %s", got)
	}
}

// One mistake can look like a secret and take the text around it along. The others stay in the file for somebody who helps.
func TestSupportNamesEachMistake(t *testing.T) {
	const config = `"opnsense":[{"name":"edge","url":"https://192.0.2.1","user":"key=abc","credential":"env:NOT_THERE","pin_sha256":"zz"}],
		"unifi":[{"name":"wifi","url":"https://192.0.2.2","credential":"env:NOT_THERE","pin_sha256":"zz"}]}`
	for start, label := range map[string]string{"{": "There is a mistake in the config: ", `{"max_result_kb":-1,`: "The config: FAILED: "} {
		got := supportFile(t, configWith(t, start+config))
		for text, want := range map[string]int{"user must be the key of the API key": 1, "pin_sha256 must be the fingerprint": 2} {
			n := 0
			for line := range strings.Lines(got) {
				if strings.HasPrefix(line, label) && strings.Contains(line, text) {
					n++
				}
			}
			if n != want {
				t.Errorf("%q stands there %d times, want %d:\n%s", text, n, want, got)
			}
		}
	}
}

func TestTwoDomainsWithTheSameUser(t *testing.T) {
	const user = "abc@example.lan"
	entry := func(name string) string {
		return `{"name":"` + name + `","url":"ldaps://192.0.2.1","user":"` + user + `","credential":"env:NOT_THERE"}`
	}
	out, errOut, code := runCLI(t, "--config", configWith(t, `{"active_directory":[`+entry("x1")+`,`+entry("x2")+`]}`), "check")
	if code != 1 || !strings.Contains(errOut, "x2") || !strings.Contains(errOut, "another entry has the same user") || strings.Contains(out+errOut, user) {
		t.Errorf("%d %s%s", code, out, errOut)
	}
}

// closedStore is /etc/credstore.encrypted for somebody who is not root.
type closedStore struct {
	folderStore
	why error
}

func (s closedStore) Has(context.Context, string) (bool, error) {
	return false, &os.PathError{Op: "stat", Path: "/closed/NAME", Err: s.why}
}

func (s closedStore) Delete(context.Context, string) error {
	return &os.PathError{Op: "remove", Path: "/closed/NAME", Err: s.why}
}

func TestOnlyRootKeepsTheRelaysKeyOnLinux(t *testing.T) {
	s := newBesfortServer(t)
	working, person := openStores, ordinaryUser
	t.Cleanup(func() { openStores, ordinaryUser = working, person })
	why := os.ErrPermission
	openStores = func() *secrets.Resolver {
		r := working()
		for _, backend := range []string{"keychain", "dpapi", "systemd"} {
			r.With(backend, closedStore{why: why})
		}
		return r
	}
	connect := []string{"connect", "--ca-file", s.ca, s.url, "good-code"}
	connected := func(place string) {
		t.Helper()
		if err := replaceFile(connectionPath(s.cfg), connection{Server: s.url, Relay: "r", Name: "n", Key: place + ":" + secrets.RelayKey}); err != nil {
			t.Fatal(err)
		}
	}
	const oldConnect = "the code was not used, because the place for the relay's key cannot be read: stat /closed/NAME: permission denied"
	const oldDisconnect = "the relay's key is still there: remove /closed/NAME: permission denied"

	ordinaryUser = func() bool { return true }
	want := oldConnect
	if runtime.GOOS == "linux" {
		want = "the code was not used, because on Linux only root can keep the relay's key. Run this command as root, for example with sudo. The code is still good, as long as its time isn't over. In a container, use the option --key-in-file instead\n"
	}
	s.cli(1, want, connect...)
	connected("systemd")
	s.cli(1, "this relay is still connected, because on Linux only root can delete its key. Run this command as root", "disconnect")
	connected("keychain")
	s.cli(1, oldDisconnect, "disconnect")

	ordinaryUser = func() bool { return false }
	connected("systemd")
	s.cli(1, oldDisconnect, "disconnect")
	if err := os.Remove(connectionPath(s.cfg)); err != nil {
		t.Fatal(err)
	}
	s.cli(1, oldConnect, connect...)

	// Root would not get further with another error.
	ordinaryUser, why = func() bool { return true }, os.ErrInvalid
	s.cli(1, "the code was not used, because the place for the relay's key cannot be read: stat /closed/NAME: invalid argument", connect...)
	if n := s.requests.Load(); n != 0 {
		t.Errorf("the server got %d requests", n)
	}
}

// Root's relay is in a folder that nobody else may open.
func TestTheFolderOfTheConfigIsClosed(t *testing.T) {
	s := newBesfortServer(t)
	read, person := readConnection, ordinaryUser
	t.Cleanup(func() { readConnection, ordinaryUser = read, person })
	why := os.ErrPermission
	readConnection = func(path string) ([]byte, error) { return nil, &os.PathError{Op: "open", Path: path, Err: why} }
	plain := "open " + connectionPath(s.cfg) + ": permission denied"
	const more = ". If the relay was set up as root, run this command as root too, for example with sudo"
	want := func(end string) {
		t.Helper()
		s.cli(1, "error: the code was not used: "+plain+end+"\n", "connect", "--ca-file", s.ca, s.url, "good-code")
		s.cli(1, "error: "+plain+end+"\n", "disconnect")
	}
	ordinaryUser = func() bool { return true }
	if runtime.GOOS == "windows" { // there is no root
		want("")
		return
	}
	want(more)
	ordinaryUser = func() bool { return false }
	want("")
	ordinaryUser, why = func() bool { return true }, os.ErrInvalid
	s.cli(1, "server.json: invalid argument\n", "disconnect")
}

func TestNotConnectedForSomebodyElseThanRoot(t *testing.T) {
	read, person := readConnection, ordinaryUser
	t.Cleanup(func() { readConnection, ordinaryUser = read, person })
	readConnection = func(string) ([]byte, error) { return nil, os.ErrNotExist } // whatever is on this computer
	const more = ". A relay that was set up as root shows only for root"
	for _, c := range []struct {
		ordinary bool
		path     string
		want     bool
	}{{true, config.DefaultPath(), runtime.GOOS != "windows"}, {true, "other/config.json", false}, {false, config.DefaultPath(), false}} {
		ordinaryUser = func() bool { return c.ordinary }
		if _, err := loadConnection(c.path); !errors.Is(err, errNotConnected) || strings.HasSuffix(err.Error(), more) != c.want {
			t.Errorf("%+v: %v", c, err)
		}
	}
}

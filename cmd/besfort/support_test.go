// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/config"
	"github.com/besfort-ai/besfort/internal/devicetls"
	"github.com/besfort-ai/besfort/internal/support"
	"github.com/besfort-ai/besfort/mock/directory"
	"github.com/besfort-ai/besfort/mock/fortios"
	"github.com/besfort-ai/besfort/mock/opnsense"
	"github.com/besfort-ai/besfort/mock/veeam"
)

// supportFile runs the command in a new folder and returns what it wrote.
func supportFile(t *testing.T, cfg string) string {
	t.Helper()
	dir := t.TempDir()
	t.Chdir(dir)
	out, errOut, code := runCLI(t, "--config", cfg, "support")
	if code != 0 || !strings.Contains(out, "Written: besfort-support-") || !strings.Contains(out, "is public") {
		t.Fatalf("%d %s %s", code, out, errOut)
	}
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 1 {
		t.Fatal(files, err)
	}
	if info, err := files[0].Info(); err != nil || runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Error("others can read the file", info, err)
	}
	b, err := os.ReadFile(files[0].Name())
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func holdsNone(t *testing.T, text string, marks ...string) {
	t.Helper()
	for _, m := range marks {
		if strings.Contains(strings.ToLower(text), strings.ToLower(m)) {
			t.Errorf("%q is in the file:\n%s", m, text)
		}
	}
}

// Every setting and every answer holds a marked word, and none of them comes through.
func TestSupportKeepsTheNetworkOut(t *testing.T) {
	m, err := fortios.New("lab-token")
	if err != nil {
		t.Fatal(err)
	}
	good := httptest.NewTLSServer(m)
	defer good.Close()
	angry := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, "zebra-answer 10.99.1.2")
	}))
	defer angry.Close()
	cfg := writeConfig(t, good, "office", "zebra-north")
	b, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(cfg)
	text := strings.Replace(string(b), good.URL, "https://zebra-host.invalid:8443", 1)
	text = strings.Replace(text, `"vdom":"root"`, `"vdom":"zebra-vdom"`, 1)
	text = strings.Replace(text, "env:BESFORT_LAB_TOKEN", "env:ZEBRA_KEY", 1)
	text = strings.TrimSuffix(text, "]}") + `,{"name":"accounts","url":"` + angry.URL + `","credential":"env:BESFORT_LAB_TOKEN","pin_sha256":"` + strings.Repeat("ab", 32) + `"},` +
		`{"name":"zebra-refused","url":"https://127.0.0.1:1","credential":"env:BESFORT_LAB_TOKEN","ca_file":"` + filepath.ToSlash(dir) + `/zebra-ca.pem"}],` +
		`"audit_file":"` + filepath.ToSlash(dir) + `/zebra-audit.jsonl"}`
	if err := os.WriteFile(cfg, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "server.json"), []byte(`{"server":"https://zebra-server.example","relay":"zebra-id","name":"zebra-relay","key":"env:ZEBRA_RELAY_KEY"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	log, err := audit.Open(filepath.Join(dir, "zebra-audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range []audit.Event{
		{Time: time.Now(), Tool: "list_interfaces", Device: "office", Decision: audit.Allowed, Outcome: audit.OK, Args: json.RawMessage(`{"device":"office","name":"zebra-args"}`)},
		{Time: time.Now(), Tool: "list_interfaces", Device: "office", Client: "zebra-client", Person: &audit.Party{Name: "Zebra Person"}, Decision: audit.Allowed, Outcome: audit.Failed,
			Error: `device office: GET /api/v2/cmdb/system/interface: dial tcp 10.99.3.4:8443: connect: connection refused by zebra-host.invalid, user zebra@example.com, C:\Users\zebra\x`},
		{Time: time.Now(), Tool: "zebra_tool", Decision: audit.Denied, Reason: `unknown tool "zebra_tool"`},
		{Time: time.Now(), Tool: "list_interfaces", Device: "zebra-old", Decision: audit.Allowed, Outcome: "zebra-outcome"},
	} {
		if _, err := log.Append(e); err != nil {
			t.Fatal(err)
		}
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}

	got := supportFile(t, cfg)
	holdsNone(t, got, "zebra", "office", "accounts", "10.99", "127.0.0.1", "8443", "FGT-LAB", dir, "lab-token", good.URL, "abab", "lab_token")
	for _, want := range []string{
		"Version:  " + shownVersion(version) + ", go1.",
		"device 1: FortiGate, key in env, fingerprint set, VDOM set, time limit 20 s",
		"device 2: ", "FortiOS 7.", "device 3: ", "device 4: FortiGate, key in env, own certificate authority",
		"credential in env: there is no secret under this name",
		"Record of calls: intact, 4 lines",
		"failed, list_interfaces, device 1, 0 ms",
		"dial tcp [...]: connect: connection refused by [address 1], user [...]",
		"refused, [...], no device in the config",
		"[...], list_interfaces, no device in the config",
		"set up, but the relay is not running",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("%q is missing:\n%s", want, got)
		}
	}
	if strings.Count(got, "\n  2026-")+strings.Count(got, time.Now().UTC().Format("\n  2006-")) == 0 {
		t.Error("no time in the list of calls")
	}
}

// A switch is asked like a firewall, and nothing of it comes through either.
func TestSupportWithSwitches(t *testing.T) {
	cfg := labConfig(t) // one firewall
	addSwitches(t, cfg)
	b, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	text := strings.TrimSuffix(string(b), "]}") + `,{"name":"office","address":"zebra.invalid:1610","user":"zebra-user","auth":"zebra-key","auth_credential":"env:SW_AUTH","priv_credential":"env:SW_PRIV"},
		{"name":"company","address":"127.0.0.1:1","user":"zebra-user","auth_credential":"env:ZEBRA_A","priv_credential":"env:SW_PRIV"},
		{"name":"quiet","address":"127.0.0.1:1","user":"zebra-user","auth":"SHA512","auth_credential":"env:SW_AUTH","priv_credential":"env:SW_PRIV"},
		{"name":"silent","address":"127.0.0.1:1","timeout_seconds":1,"user":"zebra-user","auth":"sha1","auth_credential":"env:SW_AUTH","priv_credential":"env:SW_PRIV"}]}`
	if err := os.WriteFile(cfg, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	log, err := audit.Open(filepath.Join(filepath.Dir(cfg), "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = log.Append(audit.Event{Time: time.Now(), Tool: "list_power_ports", Device: "sw2", Decision: audit.Allowed, Outcome: audit.Failed, Error: "device sw2: the device did not answer in time"})
	if err = errors.Join(err, log.Close()); err != nil {
		t.Fatal(err)
	}
	got := supportFile(t, cfg)
	holdsNone(t, got, "zebra", "office", "company", "sw1", "sw2", "127.0.0.1", "1610", "besfort\"", "sw_auth", "lab-community", "auth-password")
	for _, want := range []string{
		"Devices, asked now: 7",
		"device 1: FortiGate, ", "device 2: switch, SNMPv3 with sha256 and aes128, passwords in env and env, time limit 10 s\n    ok after ",
		"device 3: switch, SNMPv2c without encryption, community in env, time limit 10 s\n    ok after ",
		"device 4: switch, SNMPv3 with [...] and aes128", "the sign-in must be sha224, sha256, sha384 or sha512, or sha1 when the device has nothing better",
		"start the relay from there (setting auth_credential)",
		"device 7: switch, SNMPv3 with sha1 and aes128, ",
		"failed, list_power_ports, device 3, 0 ms\n    device device 3: the device did not answer in time",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("%q is missing:\n%s", want, got)
		}
	}
	if _, last, _ := strings.Cut(got, "device 7: switch"); !strings.Contains(strings.SplitN(last, "\n", 3)[1], "FAILED after ") {
		t.Errorf("a switch that doesn't answer:\n%s", got)
	}
}

// Nor does anything of a domain. Its password goes to the domain controller once for each file.
func TestSupportWithDomains(t *testing.T) {
	const password = "zebra-right-4Tz8nQ1v"
	web := httptest.NewUnstartedServer(http.NotFoundHandler())
	web.StartTLS() // only for its certificate
	defer web.Close()
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: web.TLS.Certificates})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	dir := directory.New(password, time.Now(), 30)
	go directory.Serve(l, dir)
	t.Setenv("AD_RIGHT", password)
	t.Setenv("AD_WRONG", "zebra-wrong")
	sum := sha256.Sum256(web.Certificate().Raw)
	entry := func(name, url, user, key string) string {
		return fmt.Sprintf(`{"name":%q,"url":%q,"user":%q,"credential":%q,"pin_sha256":%q}`, name, url, user, key, devicetls.FormatPin(sum[:]))
	}
	url := "ldaps://" + l.Addr().String()
	cfg := labConfig(t)
	addSwitches(t, cfg)
	edit(t, cfg, "}]}", `}],"active_directory":[`+strings.Join([]string{
		entry("office", url, directory.User, "env:AD_RIGHT"),
		entry("company", url, "zebra@company.example", "env:AD_WRONG"),
		entry("north", "ldaps://dc1.zebra.invalid", "ZEBRA\\account", "env:AD_RIGHT"),
		entry("server", url, "zebra-2@company.example", "env:ZEBRA_NONE"),
	}, ",")+"]}")
	log, err := audit.Open(filepath.Join(filepath.Dir(cfg), "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = log.Append(audit.Event{Time: time.Now(), Tool: "list_directory_users", Device: "office", Decision: audit.Allowed, Outcome: audit.Failed, Error: "Active Directory office: search: the domain controller did not answer in time"})
	if err = errors.Join(err, log.Close()); err != nil {
		t.Fatal(err)
	}
	got := supportFile(t, cfg)
	holdsNone(t, got, "zebra", "office", "company", "north", "birkholm", "dc1", "127.0.0.1", "ad_right", "ad_wrong", "example", "lab", "sw1", "sw2")
	if in := strings.Count(strings.Join(dir.Requests(), "\n"), "bind"); in != 2 { // the domain may lock an account after a few
		t.Errorf("%d sign-ins, want one for each of the two accounts", in)
	}
	for _, want := range []string{
		"Devices, asked now: 7",
		"device 4: Active Directory, password in env, fingerprint set, time limit 20 s\n    ok after ",
		"Active Directory device 5: sign in: the domain controller refuses the account",
		"Active Directory device 6: ",
		"credential in env: there is no secret under this name",
		"failed, list_directory_users, device 4, 0 ms\n    Active Directory device 4: search: the domain controller did not answer in time",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("%q is missing:\n%s", want, got)
		}
	}
}

// Nor does anything of an OPNsense, also not the name of its key.
func TestSupportWithOPNsense(t *testing.T) {
	const secret = "zebra-right-7Hs2kW9c"
	sim := opnsense.New(secret, 0)
	srv := httptest.NewTLSServer(sim)
	defer srv.Close()
	odd := opnsense.New(secret, 0)
	odd.Answers["diagnostics/system/system_information"] = map[string]any{"name": "zebra", "versions": []any{"OPNsense 26.7.11-zebra"}}
	odd.Refused["routes/gateway/status"] = http.StatusForbidden
	second := httptest.NewTLSServer(odd)
	defer second.Close()
	t.Setenv("OPN_RIGHT", secret)
	t.Setenv("OPN_WRONG", "zebra-wrong")
	entry := func(name string, srv *httptest.Server, key string) string {
		sum := sha256.Sum256(srv.Certificate().Raw)
		return fmt.Sprintf(`{"name":%q,"url":%q,"user":%q,"credential":%q,"pin_sha256":%q}`, name, srv.URL, opnsense.Key, key, devicetls.FormatPin(sum[:]))
	}
	cfg := labConfig(t)
	edit(t, cfg, "}]}", `}],"opnsense":[`+strings.Join([]string{
		entry("office", srv, "env:OPN_RIGHT"), entry("company", srv, "env:OPN_WRONG"), entry("north", srv, "env:ZEBRA_NONE"), entry("south", second, "env:OPN_RIGHT"),
	}, ",")+"]}")
	log, err := audit.Open(filepath.Join(filepath.Dir(cfg), "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = log.Append(audit.Event{Time: time.Now(), Tool: "list_interfaces", Device: "office", Decision: audit.Allowed, Outcome: audit.Failed, Error: "OPNsense office: the device did not answer in time"})
	if err = errors.Join(err, log.Close()); err != nil {
		t.Fatal(err)
	}
	got := supportFile(t, cfg)
	holdsNone(t, got, "zebra", "office", "company", "north", "south", "fw.example", "127.0.0.1", "opn_right", "opn_wrong", opnsense.Key)
	for _, want := range []string{
		"Devices, asked now: 5",
		"device 2: OPNsense, key in env, fingerprint set, time limit ",
		"device 3: OPNsense, ",
		"OPNsense device 3: ",
		"credential in env: there is no secret under this name",
		"failed, list_interfaces, device 2, 0 ms\n    OPNsense device 2: the device did not answer in time",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("%q is missing:\n%s", want, got)
		}
	}
	for device, want := range map[string]string{"device 2": "    ok after [0-9.]+ s, OPNsense 26\\.7\\.11p3\n", "device 3": "    FAILED after ", "device 4": "    FAILED after ", "device 5": "    ok after [^\n]*, but its gateways could not be read\n"} {
		if !regexp.MustCompile(device + ": OPNsense, [^\n]*\n" + want).MatchString(got) {
			t.Errorf("%s without %q:\n%s", device, want, got)
		}
	}
}

// Nor does anything of a Veeam: its name, its address, the ID of the application, and what the server says.
func TestSupportWithVeeam(t *testing.T) {
	const secret = "zebra-right-7Hs2kW9c"
	sim := veeam.New(secret)
	sim.Time["timeZone"] = "zebra time"
	srv := httptest.NewTLSServer(sim)
	defer srv.Close()
	t.Setenv("VEEAM_RIGHT", secret)
	t.Setenv("VEEAM_WRONG", "zebra-wrong")
	sum := sha256.Sum256(srv.Certificate().Raw)
	entry := func(name, key string) string {
		return fmt.Sprintf(`{"name":%q,"url":%q,"user":%q,"credential":%q,"pin_sha256":%q}`, name, srv.URL, veeam.ID, key, devicetls.FormatPin(sum[:]))
	}
	cfg := labConfig(t)
	edit(t, cfg, "}]}", `}],"veeam":[`+strings.Join([]string{entry("office", "env:VEEAM_RIGHT"), entry("company", "env:VEEAM_WRONG"), entry("north", "env:ZEBRA_NONE")}, ",")+"]}")
	log, err := audit.Open(filepath.Join(filepath.Dir(cfg), "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = log.Append(audit.Event{Time: time.Now(), Tool: "get_device_status", Device: "office", Decision: audit.Allowed, Outcome: audit.Failed, Error: "Veeam office: GET /api/v1/serverTime: HTTP 403: something refuses the request, although everybody may read the clock"})
	if err = errors.Join(err, log.Close()); err != nil {
		t.Fatal(err)
	}
	got := supportFile(t, cfg)
	if len(sim.Tokens()) == 0 {
		t.Error("nobody signed in, so this shows nothing about tokens")
	}
	holdsNone(t, got, append(sim.Tokens(), "zebra", "office", "company", "north", "127.0.0.1", "veeam_right", "veeam_wrong", veeam.ID)...)
	for _, want := range []string{
		"Devices, asked now: 4",
		"device 2: Veeam, secret in env, fingerprint set, time limit 20 s\n    ok after ",
		"Veeam device 3: [...]: HTTP 401: the sign-in was refused; check the ID and the secret of the application, and whether the secret has expired",
		"credential in env: there is no secret under this name",
		"failed, get_device_status, device 2, 0 ms\n    Veeam device 2: GET [...]: HTTP 403: something refuses the request, although everybody may read the clock",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("%q is missing:\n%s", want, got)
		}
	}
}

// A broken config is when people need help most. Its values stay out, whatever is wrong with it.
func TestSupportWithABrokenConfig(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "config.json")
	for _, c := range []struct{ text, want string }{
		{`{"fortigate":[{"name":"office","url":"https://zebra.example" "vdom":"root"}]}`, "line 1: a comma is missing"},
		{`{"fortigate":[{"name":"office",}]}`, "line 1: a comma is too many"},
		{`{"audit_file":"C:\Office"}`, `a text, \ has to stand twice`},
		{`{"fortigate":[{"timeout_seconds":"zebra"}]}`, "timeout_seconds"},
		{`{"fortigate":[{"name":"office","url":"http://zebra.example","credential":"env:zebra"}]}`, "https"},
		{`{"fortigate":[{"name":"office","url":"https://zebra.example","credential":"zebra-the-key-itself"}]}`, "must begin with"},
		{"{\"fortigate\":[{\"name\":\"office\",\"url\":\"zebra\nexample", "FAILED: "},
		{`{"fortigate":[{"company":"https://zebra.example"}]}`, ` "[...]"`},
		// "company" is also a word in the relay's messages.
		{`{"fortigate":[{"name":"company","url":"https://zebra.example","credential":"env:X"},{"name":"company","url":"https://zebra.example","credential":"env:X"}]}`, "FAILED: "},
		// It says in which part of the config the mistake is.
		{`{"fortigate":[{"name":"office","credential":"env:X"}]}`, `fortigate "[...]": url is missing`},
		{`{"opnsense":[{"name":"office","credential":"env:X"}]}`, `opnsense "[...]": url is missing`},
		{`{"active_directory":[{"name":"office","credential":"env:X"}]}`, `active_directory "[...]": url is missing`},
		{`{"unifi":[{"name":"office","credential":"env:X"}]}`, `unifi "[...]": url is missing`},
		{`{"veeam":[{"name":"office","credential":"env:X"}]}`, `veeam "[...]": url is missing`},
		{`{"switches":[{"name":"office"}]}`, `switch "[...]": address is missing`},
	} {
		if err := os.WriteFile(cfg, []byte(c.text), 0o600); err != nil {
			t.Fatal(err)
		}
		got := supportFile(t, cfg)
		holdsNone(t, got, "zebra", "office", "company")
		if !strings.Contains(got, c.want) || !strings.Contains(got, "Version: ") {
			t.Errorf("%q is missing:\n%s", c.want, got)
		}
	}
	if got := supportFile(t, filepath.Join(t.TempDir(), "zebra.json")); !strings.Contains(got, "The config: FAILED") {
		t.Error(got)
	} else {
		holdsNone(t, got, "zebra")
	}
}

// What a device, a server or a broken record says, and folders with normal words in their names, stay out too.
func TestSupportWhenThingsAreBroken(t *testing.T) {
	odd := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"status":"success","version":"v7.4.8 zebra-version","build":1,"serial":"FGTZEBRA","results":{"hostname":"zebra"}}`)
	}))
	defer odd.Close()
	b, err := os.ReadFile(writeConfig(t, odd, "a1"))
	if err != nil {
		t.Fatal(err)
	}
	devices := strings.TrimPrefix(strings.TrimSpace(string(b)), "{")

	for _, c := range []struct {
		name, settings, server, state, record string
		want                                  []string
	}{
		{
			name: "a version and a record that say too much", settings: `"audit_file":"audit.jsonl",`,
			record: `{"seq":1,"time":"zebra-time"}` + "\n",
			want:   []string{"version unknown", "Record of calls: 0 lines, then FAILED: line 1: not an audit event"},
		},
		{
			name: "a server with a foreign certificate", settings: `"audit_file":"audit.jsonl",`,
			server: `{"server":"https://company.example","relay":"network","name":"management","key":"env:K"}`,
			state:  `"problem":"company.example: the certificate is for \"Company Network\" and zebra.example, says management for network"`,
			want:   []string{`[the server]: the certificate is for "[...] [the relay]" and [...], says [the relay] for [the relay]`},
		},
		{
			name: "no place for the record", settings: `"audit_file":"config.json/Our Management Network/audit.jsonl",`,
			want: []string{"The record of calls can't be written: "},
		},
		{
			name: "a closed file with other signs in its path", settings: `"openbao":{"url":"https://b.example","role_id":"r","credential":"env:K","ca_file":"../Our \u0026 19\" Company \/\/Management Files\/ca.pem"},`,
			want: []string{"FAILED: "},
		},
		{
			name:     "a file of OpenBao",
			settings: `"openbao":{"url":"https://company.example","role_id":"management","credential":"env:K","ca_file":"../Our Company Network/ca.pem"},`,
			want:     []string{"FAILED: "},
		},
		{
			name: "OpenBao doesn't answer", settings: `"openbao":{"url":"https://[::1]:1","role_id":"management","credential":"env:BESFORT_LAB_TOKEN"},`,
			want: []string{"[OpenBao]", "Keys can come from OpenBao."},
		},
		{
			name: "a certificate file with normal words", settings: `"infisical":{"url":"https://company.example","project_id":"p","environment":"e","client_id":"c","credential":"env:K","ca_file":"../certs/Network Company"},`,
			want: []string{"FAILED: "},
		},
		{
			name: "a folder in the place of the file for the server", settings: `"audit_file":"ELSEWHERE/audit.jsonl",`, server: "folder",
			want: []string{"Besfort server: FAILED: "},
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "Our Company Management")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			write := func(name, text string) {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			cfg := filepath.Join(dir, "config.json")
			own := devices
			if strings.Contains(c.name, "answer") {
				own = strings.Replace(devices, "env:BESFORT_LAB_TOKEN", "openbao:one", 1)
			}
			write("config.json", "{"+strings.Replace(c.settings, "ELSEWHERE", filepath.ToSlash(t.TempDir()), 1)+own)
			if c.record != "" {
				write("audit.jsonl", c.record)
			}
			if c.server == "folder" {
				if err := os.Mkdir(filepath.Join(dir, "server.json"), 0o700); err != nil {
					t.Fatal(err)
				}
			} else if c.server != "" {
				write("server.json", c.server)
				state := statePath(&config.Config{AuditFile: filepath.Join(dir, "audit.jsonl")}, "network")
				now := time.Now().Format(time.RFC3339)
				if err := os.MkdirAll(filepath.Dir(state), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(state, []byte(`{"since":"`+now+`","written":"`+now+`",`+c.state+`}`), 0o600); err != nil {
					t.Fatal(err)
				}
				defer os.Remove(state)
			}
			got := supportFile(t, cfg)
			holdsNone(t, got, "zebra", "company", "management", " Our ", "/Our", "::1", "127.0.0.1")
			if strings.Contains(got, "then FAILED") && strings.Contains(got, "worked") {
				t.Error("a broken record counts as good", got)
			}
			for _, want := range c.want {
				if !strings.Contains(got, want) {
					t.Errorf("%q is missing:\n%s", want, got)
				}
			}
		})
	}
}

// A name in the place of a setting is a name, also without quotation marks around it.
func TestSettingsKnowsItsFields(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(cfg, []byte(`{"fortigate":[{"management":"x","name":"company"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var clean support.Cleaner
	settings(&clean, cfg)
	if got := clean.Clean(`the name of management, company, "url"`); got != `the name of [...], "url"` {
		t.Error(got)
	}
}

// An error can name each folder of each file alone. "no file can be made in" is such an error.
func TestSupportKnowsAllFolders(t *testing.T) {
	top := t.TempDir()
	t.Setenv("HOME", filepath.Join(top, "Our Company Network Home"))
	t.Setenv("USERPROFILE", filepath.Join(top, "Our Company Network Home"))
	t.Setenv("BESFORT_SECRETS", filepath.Join(top, "Our Company Network Keys", "Management"))
	work := filepath.Join(top, "Our Company Network Work", "Management")
	if err := os.MkdirAll(work, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Chdir(work)
	in := func(folder string) string { return filepath.Join(top, folder, "Management", "file") }
	json := func(folder string) string { return filepath.ToSlash(in(folder)) }
	for name, c := range map[string]struct {
		text    string
		folders []string
	}{
		"plain": {
			`{"fortigate":[{"name":"a","url":"https://a.example","credential":"env:K","ca_file":"` + json("Our Company Network Device") + `"}],"audit_file":"` + json("Our Company Network Record") + `",
			"openbao":{"url":"https://b.example","role_id":"r","credential":"env:K","ca_file":"` + json("Our Company Network Bao") + `"},
			"infisical":{"url":"https://c.example","project_id":"p","environment":"e","client_id":"c","credential":"env:K","ca_file":"` + json("Our Company Network Infisical") + `"}}`,
			[]string{in("Our Company Network Device"), in("Our Company Network Record"), in("Our Company Network Bao"), in("Our Company Network Infisical")},
		},
		"written in other ways": {
			`{"audit_file":"` + strings.NewReplacer("/", `\/`, "&", `\u0026`).Replace(json("Our & Company Network Record")) + `","openbao":{"ca_file":"` + strings.NewReplacer("/Management", "//Management", `"`, `\"`).Replace(json(`Our 19" Company Network Bern`)) + `"},
			"infisical":{"ca_file":"../B\u00fcro Company Network Bern//My Company Network file"}}`,
			[]string{in("Our & Company Network Record"), in(`Our 19" Company Network Bern`), filepath.Join(top, "Büro Company Network Bern", "My Company Network file"), filepath.FromSlash("../Büro Company Network Bern/My Company Network file")},
		},
		"no path":         {"{}", nil},
		"other spaces":    {`{"audit_file":"/Our  Company\u00a0Network\u200b  Bern/Management/file"}`, []string{"/Our  Company\u00a0Network\u200b  Bern/Management/file"}},
		"Latin-1":         {"{\"audit_file\":\"/Our Company Network B\xfcro/Management/file\"}", []string{"/Our Company Network B\xfcro/Management/file"}},
		"two backslashes": {`{"audit_file":"C:\\Our Company Network Bern\\Management\\file"}`, []string{`C:\Our Company Network Bern\Management\file`}},
		"one backslash":   {`{"audit_file":"C:\Our Company Network Bern\Management\file"}`, []string{`C:\Our Company Network Bern\Management\file`}},
	} {
		cfgPath := filepath.Join(top, "Our Company Network Config", "config.json")
		if err := os.MkdirAll(filepath.Dir(cfgPath), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cfgPath, []byte(c.text), 0o600); err != nil {
			t.Fatal(err)
		}
		var clean support.Cleaner
		settings(&clean, cfgPath)
		folders := append([]string{cfgPath, filepath.Join(top, "Our Company Network Home", "x"), filepath.Join(work, "x"), filepath.Join(top, "Our Company Network Keys", "Management", "x")}, c.folders...)
		for _, file := range folders {
			for p := file; filepath.Dir(p) != p && strings.Contains(p, "Company"); p = filepath.Dir(p) {
				got := clean.Clean("no file can be made in " + p + ": permission denied")
				if strings.Contains(got, "Company") || strings.Contains(got, "Management") || strings.Contains(got, "Network") || !strings.HasSuffix(got, " permission denied") {
					t.Errorf("%s: %q became %q", name, p, got)
				}
			}
		}
	}
}

// Of many calls without an answer, the last 20 are enough.
func TestSupportShowsTheLastCalls(t *testing.T) {
	file := filepath.Join(t.TempDir(), "audit.jsonl")
	log, err := audit.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 25 {
		if _, err := log.Append(audit.Event{Time: time.Now(), Tool: "list_interfaces", Decision: audit.Allowed, Outcome: audit.Failed, DurationMS: int64(100 + i)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	recordOfCalls(t.Context(), func(format string, args ...any) { fmt.Fprintf(&out, format+"\n", args...) }, new(support.Cleaner), &config.Config{AuditFile: file}, nil)
	if got := out.String(); strings.Count(got, "list_interfaces") != 20 || strings.Contains(got, "104 ms") || !strings.Contains(got, "124 ms") {
		t.Error(got)
	}
}

// After a failed check, one line names this command.
func TestCheckNamesSupport(t *testing.T) {
	if _, errOut, code := runCLI(t, "--config", filepath.Join(t.TempDir(), "none.json"), "check"); code != 1 || !strings.Contains(errOut, "besfort support writes a file") {
		t.Error(code, errOut)
	}
}

// A second file on the same day gets its own name.
func TestSupportWritesOverNothing(t *testing.T) {
	t.Chdir(t.TempDir())
	now := time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC)
	for _, want := range []string{"besfort-support-2026-12-24.txt", "besfort-support-2026-12-24-2.txt", "besfort-support-2026-12-24-3.txt"} {
		f, err := newSupportFile(now)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil || f.Name() != want {
			t.Error(f.Name(), err)
		}
	}
}

// A device that never answers takes no time of the others, and ends with the command.
func TestSupportDoesNotWaitForever(t *testing.T) {
	ctx, cancel := context.WithCancelCause(t.Context())
	cancel(errors.New("over"))
	cfg := writeConfig(t, httptest.NewTLSServer(nil), "a", "b")
	if got := supportReport(ctx, cfg, time.Now()); strings.Count(got, "FAILED after") != 2 {
		t.Error(got)
	}
}

// Ctrl+C ends the command, and no file stays that looks like an answer.
func TestSupportStopped(t *testing.T) {
	ctx, stop := context.WithCancel(t.Context())
	srv := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		stop()
		<-r.Context().Done()
	}))
	cfg := writeConfig(t, srv, "a")
	dir := t.TempDir()
	t.Chdir(dir)
	mine := "besfort-support-" + time.Now().Format(time.DateOnly) + ".txt" // from an earlier time, and not to be touched
	if err := os.WriteFile(mine, []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	begin := time.Now()
	if err := cmdSupport(ctx, cfg, &out); err == nil || err.Error() != "stopped, so it wrote no file" || out.Len() != 0 {
		t.Errorf("%v %s", err, out.String())
	}
	if took := time.Since(begin); took > 15*time.Second { // the time limit of the device is 20 seconds
		t.Errorf("it ended after %s", took)
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 1 || files[0].Name() != mine {
		t.Errorf("%v %v", files, err)
	}
	if b, err := os.ReadFile(mine); err != nil || string(b) != "mine" {
		t.Errorf("%s %v", b, err)
	}
}

// A long record doesn't hold up the stop.
func TestSupportStoppedInTheRecord(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	log, err := audit.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = log.Append(audit.Event{Time: time.Now(), Tool: "list_vlans", Decision: audit.Allowed, Outcome: audit.OK})
	if err = errors.Join(err, log.Close()); err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(t.Context())
	stop()
	var out strings.Builder
	recordOfCalls(ctx, func(format string, args ...any) { fmt.Fprintf(&out, format+"\n", args...) }, new(support.Cleaner), &config.Config{AuditFile: path}, nil)
	if got := out.String(); !strings.Contains(got, "Record of calls: 0 lines, then FAILED: ") {
		t.Error(got)
	}
}

// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/besfort-ai/besfort/connectors/switches"
	"github.com/besfort-ai/besfort/internal/config"
	"github.com/besfort-ai/besfort/internal/secrets"
	mock "github.com/besfort-ai/besfort/mock/snmp"
)

// addSwitches adds two simulated switches to a config: sw1 with SNMPv3, and sw2 with SNMPv2c.
func addSwitches(t *testing.T, cfg string) {
	t.Helper()
	start := func(a *mock.Agent) string {
		conn, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		go a.Serve(conn, mock.Switch().Handler())
		return conn.LocalAddr().String()
	}
	v3 := &mock.Agent{User: "besfort", Auth: "sha256", AuthPassword: "auth-password", Priv: "aes128", PrivPassword: "priv-password", Engine: "\x80\x00\x1f\x88\x04made-up"}
	v3.SetClock(3, 200_000)
	b, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	b = fmt.Appendf(b[:len(b)-1], `,"switches":[
		{"name":"sw1","address":%q,"user":"besfort","auth_credential":"env:SW_AUTH","priv_credential":"env:SW_PRIV"},
		{"name":"sw2","address":%q,"allow_unencrypted_snmp_v2c":true,"community_credential":"env:SW_COMMUNITY"}]}`,
		start(v3), start(&mock.Agent{Community: "lab-community"}))
	if err := os.WriteFile(cfg, b, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SW_AUTH", "auth-password")
	t.Setenv("SW_PRIV", "priv-password")
	t.Setenv("SW_COMMUNITY", "lab-community")
}

// addSNMPDevice adds a simulated storage system to a config that has the switches: nas-1 with SNMPv2c.
func addSNMPDevice(t *testing.T, cfg string) {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	go (&mock.Agent{Community: "lab-community"}).Serve(conn, mock.Storage().Handler())
	b, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	b = fmt.Appendf(b[:len(b)-1], `,"snmp_devices":[{"name":"nas-1","address":%q,"allow_unencrypted_snmp_v2c":true,"community_credential":"env:SW_COMMUNITY"}]}`, conn.LocalAddr().String())
	if err := os.WriteFile(cfg, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// A device of any kind stands beside the switches, and each place says what kind of support it has.
func TestAnySNMPDevice(t *testing.T) {
	cfg := labConfig(t)
	addSwitches(t, cfg)
	addSNMPDevice(t, cfg)
	out, errOut, code := runCLI(t, "--config", cfg, "check")
	if code != 0 || !strings.Contains(out, "sw2: ok, switch sw-floor-1\n") || !strings.Contains(out, "nas-1: ok, device nas-1\n    General support. A value can be missing or wrong, so compare important ones with the device. SNMP v2c isn't encrypted:") {
		t.Errorf("check: %d %s %s", code, out, errOut)
	}
	cs := overStdio(t, cfg)
	for _, c := range []struct{ tool, device, want string }{
		{"get_device_health", "nas-1", "/volume1"},
		{"get_device_health", "nas-1", "General support. A value can be missing or wrong, so compare important ones with the device."},
		{"get_device_health", "sw1", "does not work for sw1 (Switch)"},
		{"review_switch", "nas-1", "does not work for nas-1 (SNMP device (general support))"},
		{"get_device_status", "sw1", "sw-floor-1"},
	} {
		if got := call(t, cs, c.tool, c.device); !strings.Contains(got, c.want) {
			t.Errorf("%s of %s: %s", c.tool, c.device, got)
		}
	}
	if got := call(t, cs, "get_device_status", "sw1"); strings.Contains(got, "support") {
		t.Error("a switch says general support:", got)
	}
	edit(t, cfg, `"snmp_devices":[{"name":"nas-1"`, `"snmp_devices":[{"name":"nas-2","address":""},{"name":"nas-1"`)
	if _, errOut, code := runCLI(t, "--config", cfg, "check"); code == 0 || !strings.Contains(errOut, `snmp_devices "nas-2": address is missing: the name or the IP address of the device`) {
		t.Errorf("%d %s", code, errOut)
	}
}

func TestCheckOfSwitches(t *testing.T) {
	cfg := labConfig(t)
	addSwitches(t, cfg)
	out, errOut, code := runCLI(t, "--config", cfg, "check")
	if code != 0 || !strings.Contains(out, "lab: ok, FGT-LAB") || !strings.Contains(out, "sw1: ok, switch sw-floor-1\n  sw2: ok, switch sw-floor-1\n    SNMP v2c isn't encrypted:") {
		t.Errorf("check: %d %s %s", code, out, errOut)
	}
	t.Setenv("SW_PRIV", "another-password")
	out, errOut, code = runCLI(t, "--config", cfg, "check")
	if code == 0 || !strings.Contains(out, "sw1: FAILED") || !strings.Contains(errOut, "1 of 3 devices failed") || strings.Contains(out+errOut, "another-password") {
		t.Errorf("check with a wrong password: %d %s %s", code, out, errOut)
	}
}

// dated is the environment, with a day for each secret in it.
type dated map[string]time.Time

func (dated) Get(_ context.Context, key string) (string, error)         { return os.Getenv(key), nil }
func (d dated) Stored(_ context.Context, key string) (time.Time, error) { return d[key], nil }

// A switch can have two passwords. The check names the older one and its day, and none it doesn't know. It does so too
// when the switch refuses them.
func TestCheckSaysHowOldAPasswordIs(t *testing.T) {
	before := openStores
	t.Cleanup(func() { openStores = before })
	cfg := labConfig(t)
	addSwitches(t, cfg)
	day := func(d int) time.Time { return time.Date(2020, 1, d, 12, 0, 0, 0, time.Local) }
	const auth, priv = "Password for the sign-in", "Password for the encryption"
	for _, c := range []struct {
		days  dated
		older string
	}{{dated{"SW_AUTH": day(2), "SW_PRIV": day(3)}, auth}, {dated{"SW_AUTH": day(3), "SW_PRIV": day(2)}, priv}, {dated{"SW_AUTH": day(2)}, auth}, {dated{"SW_PRIV": day(2)}, priv}} {
		days := c.days
		days["SW_COMMUNITY"] = day(4)
		openStores = func() *secrets.Resolver { return secrets.NewResolver().With("env", days) }
		out, errOut, code := runCLI(t, "--config", cfg, "check")
		if code != 0 || !strings.Contains(out, "sw1: ok, switch sw-floor-1\n    "+c.older+" stored on 2 Jan 2020, ") || !strings.Contains(out, "    Community stored on 4 Jan 2020, ") || strings.Count(out, "stored on") != 2 {
			t.Errorf("%v: %d %s %s", days, code, out, errOut)
		}
	}
	t.Setenv("SW_PRIV", "another-password")
	out, _, code := runCLI(t, "--config", cfg, "check")
	_, failed, _ := strings.Cut(out, "sw1: FAILED")
	failed, _, _ = strings.Cut(failed, "sw2:")
	if code != 1 || !strings.Contains(failed, "\n    Password for the encryption stored on 2 Jan 2020, ") {
		t.Errorf("a switch that refuses its password: %d %s", code, out)
	}
}

// edit changes one place of the config.
func edit(t *testing.T, cfg, from, to string) {
	t.Helper()
	b, err := os.ReadFile(cfg)
	if err != nil || strings.Count(string(b), from) != 1 {
		t.Fatalf("%v, %d times %s", err, strings.Count(string(b), from), from)
	}
	if err := os.WriteFile(cfg, []byte(strings.Replace(string(b), from, to, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
}

// A device without its password takes no other device away.
func TestADeviceThatIsNotSetUp(t *testing.T) {
	cfg := labConfig(t)
	addSwitches(t, cfg)
	edit(t, cfg, "env:SW_AUTH", "env:SW_NONE")
	const missing = "sw1: FAILED: credential in env: there is no secret under this name. The variable is only there in the terminal where you set it: set it here, or start the relay from there (setting auth_credential)\n"
	out, errOut, code := runCLI(t, "--config", cfg, "check")
	if code == 0 || !strings.Contains(out, "lab: ok") || !strings.Contains(out, missing) || !strings.Contains(out, "sw2: ok") || !strings.Contains(errOut, "1 of 3 devices failed") {
		t.Errorf("check: %d %s %s", code, out, errOut)
	}
	edit(t, cfg, "env:SW_PRIV", "env:SW_NONE")
	if out, _, _ := runCLI(t, "--config", cfg, "check"); !strings.Contains(out, "there is no secret under this name. The variable is only there in the terminal where you set it: set it here, or start the relay from there (setting auth_credential), and the same for the setting priv_credential\n") {
		t.Errorf("both passwords are missing: %s", out)
	}
	edit(t, cfg, `"priv_credential":"env:SW_NONE"`, `"priv_credential":"nowhere:SW_NONE"`)
	if out, _, _ := runCLI(t, "--config", cfg, "check"); !strings.Contains(out, "(setting auth_credential); ") || !strings.Contains(out, "(setting priv_credential)\n") {
		t.Errorf("both are missing, each for a reason of its own: %s", out)
	}
	edit(t, cfg, `"priv_credential":"nowhere:SW_NONE"`, `"priv_credential":"env:SW_NONE"`)
	if out, errOut, code := runCLI(t, "--config", cfg, "review", "--device", "lab"); code != 0 || !strings.Contains(out, "Firewall review") {
		t.Errorf("review of the FortiGate: %d %s", code, errOut)
	}
	cs := overStdio(t, cfg)
	for _, c := range []struct{ tool, device, want string }{
		{"get_device_status", "lab", "FGT-LAB"},
		{"get_device_status", "sw2", "sw-floor-1"},
		{"get_device_status", "sw1", "error: "},
		{"list_vlans", "sw1", "besfort check says why"},
	} {
		if got := call(t, cs, c.tool, c.device); !strings.Contains(got, c.want) || strings.Contains(got, "SW_NONE") || strings.Contains(got, "credential") {
			t.Errorf("%s of %s: %s", c.tool, c.device, got)
		}
	}

	// The other way round: the switches work without the FortiGate.
	t.Setenv("BESFORT_LAB_TOKEN", "")
	out, _, _ = runCLI(t, "--config", cfg, "check")
	if !strings.Contains(out, "lab: FAILED: credential in env: ") || !strings.Contains(out, "sw2: ok") {
		t.Errorf("check without the token: %s", out)
	}
	if _, errOut, code := runCLI(t, "--config", cfg, "review", "--device", "lab"); code == 0 || !strings.Contains(errOut, "credential in env") {
		t.Errorf("review without the token: %d %s", code, errOut)
	}
	cs = overStdio(t, cfg)
	if got := call(t, cs, "get_device_status", "lab"); !strings.Contains(got, "besfort check says why") {
		t.Errorf("the FortiGate without its token: %s", got)
	}
	if got := call(t, cs, "get_device_status", "sw2"); !strings.Contains(got, "sw-floor-1") {
		t.Errorf("a switch next to it: %s", got)
	}
	// Each call stands in the audit file with its device, also when the device is not set up. For lab
	// there are both reviews and the two calls.
	b, err := os.ReadFile(filepath.Join(filepath.Dir(cfg), "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	asked := map[string]int{}
	for line := range strings.Lines(string(b)) {
		var r struct{ Device string }
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatal(err)
		}
		asked[r.Device]++
	}
	if asked["sw1"] != 2 || asked["sw2"] != 2 || asked["lab"] != 4 {
		t.Errorf("calls by device in the audit file: %v\n%s", asked, b)
	}

	// When nothing works, the relay doesn't start.
	t.Setenv("SW_COMMUNITY", "")
	if _, errOut, code := runCLI(t, "--config", cfg, "mcp"); code == 0 || !strings.Contains(errOut, "device lab: credential in env") {
		t.Errorf("no device works: %d %s", code, errOut)
	}
}

// Without its community a switch is never asked, and the list of devices still says that it is set to SNMPv2c.
func TestNoteWithoutCommunity(t *testing.T) {
	var broken []notSetUp
	clients := loadSwitches(t.Context(), []config.Switch{
		{Name: "v2c", Address: "192.0.2.10", AllowUnencrypted: true, CommunityCredential: "env:SW_NONE"},
		{Name: "v3", Address: "192.0.2.11", User: "besfort", AuthCredential: "env:SW_NONE", PrivCredential: "env:SW_NONE"},
	}, secrets.NewResolver(), &broken)
	c, err := switches.New(clients...)
	if err != nil {
		t.Fatal(err)
	}
	if list := c.Devices(); len(broken) != 2 || list[0].AccessNote == "" || list[1].AccessNote != "" {
		t.Errorf("%+v %v", list, broken)
	}
}

// A connected server sees the switches too, also the one that is not set up, with a text that
// says nothing about this computer.
func TestSwitchesOfAConnectedRelay(t *testing.T) {
	s := newBesfortServer(t)
	addSwitches(t, s.cfg)
	edit(t, s.cfg, "env:SW_AUTH", "env:SW_NONE")
	s.cli(0, "as", "connect", "--ca-file", s.ca, s.url, "good-code")
	first := s.start()
	c := s.next()
	devices, _ := c.Devices()
	for end := time.Now().Add(20 * time.Second); len(devices) < 3 && time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		devices, _ = c.Devices()
	}
	got := map[string]bool{}
	for _, d := range devices {
		got[d.Name] = d.Reachable
		if d.Name == "sw1" && (!strings.Contains(d.Problem, "besfort check says why") || strings.Contains(d.Problem, "credential")) {
			t.Errorf("the server hears about sw1: %+v", d)
		}
	}
	if len(got) != 3 || !got["lab"] || !got["sw2"] || got["sw1"] {
		t.Errorf("the server hears of these devices: %+v", devices)
	}
	_ = first.Process.Kill()
	<-first.done
	if out := first.out.String(); !strings.Contains(out, "this device is not set up, the others are") || !strings.Contains(out, `"device":"sw1"`) || !strings.Contains(out, "setting auth_credential") {
		t.Errorf("the log says nothing about sw1: %s", out)
	}
	// When nothing works, it ends, so that whatever keeps it running starts it again later.
	t.Setenv("BESFORT_LAB_TOKEN", "")
	t.Setenv("SW_COMMUNITY", "")
	s.wantEnd(s.start(), 1, "device lab: credential in env")
}

// Every setting of a switch reaches the connection.
func TestSettingsOfASwitch(t *testing.T) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	agent := mock.Switch()
	agent.Set("1.3.6.1.2.1.1.5.0", "text", "sw\x1b[31m-red\nsw9: ok")
	v3 := &mock.Agent{User: "besfort", Auth: "sha512", AuthPassword: "auth-password", Priv: "aes256", PrivPassword: "priv-password", Engine: "\x80\x00\x1f\x88\x04made-up"}
	v3.SetClock(3, 200_000)
	var says atomic.Value
	says.Store(agent.Handler())
	go v3.Serve(conn, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { says.Load().(http.Handler).ServeHTTP(w, r) }))
	silent, err := net.ListenPacket("udp", "127.0.0.1:0") // never answers
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	t.Setenv("SW_AUTH", "auth-password")
	t.Setenv("SW_PRIV", "priv-password")
	cfg := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(cfg, fmt.Appendf(nil, `{"switches":[
		{"name":"sw1","address":%q,"user":"besfort","auth":"sha512","auth_credential":"env:SW_AUTH","priv":"aes256","priv_credential":"env:SW_PRIV"},
		{"name":"sw2","address":%q,"user":"besfort","auth_credential":"env:SW_AUTH","priv_credential":"env:SW_PRIV","timeout_seconds":1}]}`,
		conn.LocalAddr(), silent.LocalAddr()), 0o600); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	out, errOut, _ := runCLI(t, "--config", cfg, "check")
	if took := time.Since(start); took > 8*time.Second { // without the setting it is 10 seconds for one try
		t.Errorf("sw2 has one second for an answer, the check took %s", took)
	}
	if !strings.Contains(out, "sw1: ok, switch ") || !strings.Contains(out, "sw2: FAILED") || strings.Contains(out, "No device is configured") {
		t.Errorf("check: %s %s", out, errOut)
	}
	if strings.Contains(out, "\x1b") || strings.Contains(out, "\nsw9") {
		t.Errorf("the name of the switch reached the terminal as it is: %q", out)
	}
	out, errOut, code := runCLI(t, "--config", cfg, "review", "--device", "sw1")
	if code != 0 || !strings.HasPrefix(out, "# Switch review: sw1\n") || !strings.Contains(out, "5 ports, 3 of them up.") || !strings.Contains(out, "still are: 1/1/3.") {
		t.Errorf("review: %d %s %s", code, out, errOut)
	}
	delete(agent, "1.3.6.1.2.1.10.7.2.1.19.101")
	says.Store(agent.Handler())
	whole := agent.Handler()
	says.Store(http.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { // it stops in the middle of a table
		if strings.Contains(r.URL.RawQuery, "1.3.6.1.2.1.2.2.1.8") {
			_ = json.NewEncoder(w).Encode(mock.Answer{Rows: []mock.Row{}})
			return
		}
		whole.ServeHTTP(w, r)
	})))
	if out, errOut, code := runCLI(t, "--config", cfg, "review", "--device", "sw1"); code != 3 || out != "" || !strings.Contains(errOut, "There is no report, because it would have gaps") {
		t.Errorf("review with a table that stops: %d %s %s", code, out, errOut)
	}
	says.Store(whole)
	if out, errOut, code := runCLI(t, "--config", cfg, "review", "--device", "sw1"); code != 3 || !strings.Contains(out, "## Could not be checked, or only in part\n\n- SW-002, ") || !strings.HasPrefix(errOut, "note: the report is there, but some checks have no answer") {
		t.Errorf("review with a gap: %d %s %s", code, out, errOut)
	}
	if out, errOut, code := runCLI(t, "--config", cfg, "review", "--device", "sw2"); code != 1 || out != "" || !strings.Contains(errOut, "sw2") {
		t.Errorf("review of a switch that is silent: %d %s %s", code, out, errOut)
	}
	if _, errOut, code := runCLI(t, "--config", cfg, "review", "--device", "sv1"); code != 1 || !strings.Contains(errOut, `unknown device "sv1"; these can be reviewed: sw1, sw2`) {
		t.Errorf("a typo in the name: %d, %s", code, errOut)
	}
	if _, errOut, code := runCLI(t, "--config", cfg, "review"); code != 1 || !strings.Contains(errOut, "pass --device with a name that can be reviewed: sw1, sw2") {
		t.Errorf("review without a name: %d %s", code, errOut)
	}
}

// overStdio starts the relay as an AI client does.
func overStdio(t *testing.T, cfg string) *mcp.ClientSession {
	t.Helper()
	cmd := exec.Command(os.Args[0], "--config", cfg, "mcp")
	cmd.Env = append(os.Environ(), "BESFORT_RELAY_RUN_MAIN=1")
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "stdio-test", Version: "1"}, nil).Connect(context.Background(), &mcp.CommandTransport{Command: cmd}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

// call returns the text of an answer, with "error: " before a failed one.
func call(t *testing.T, cs *mcp.ClientSession, tool, device string) string {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: tool, Arguments: map[string]any{"device": device}})
	if err != nil {
		t.Fatal(err)
	}
	got := res.Content[0].(*mcp.TextContent).Text
	if res.IsError {
		got = "error: " + got
	}
	return got
}

// One relay reads a FortiGate and switches. Tools that both have are there once, and a call goes
// to the device it names.
func TestSwitchesNextToAFortiGate(t *testing.T) {
	cfg := labConfig(t)
	addSwitches(t, cfg)
	cs := overStdio(t, cfg)
	list, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	tools := map[string]*mcp.Tool{}
	for _, tl := range list.Tools {
		if tools[tl.Name] != nil {
			t.Errorf("%s is there twice", tl.Name)
		}
		tools[tl.Name] = tl
	}
	schema, err := json.Marshal(tools["list_interfaces"])
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Works for FortiGate firewalls.", "Works for network switches.", "Only for: Switch."} {
		if !strings.Contains(string(schema), want) {
			t.Errorf("list_interfaces doesn't say %q: %s", want, schema)
		}
	}
	for _, c := range []struct{ tool, device, want string }{
		{"list_interfaces", "lab", `"name":"port1"`},
		{"list_interfaces", "sw1", `"name":"1/1/1"`},
		{"get_device_status", "lab", "FGT-LAB"},
		{"get_device_status", "sw2", "sw-floor-1"},
		{"list_vlans", "sw1", `"name":"phones"`},
		{"list_mac_addresses", "sw2", "00:1b:21:00:00:02"},
		{"list_vlans", "lab", "error: "},
		{"list_firewall_rules", "sw1", "error: "},
	} {
		got := call(t, cs, c.tool, c.device)
		if !strings.Contains(got, c.want) || strings.HasPrefix(got, "error: ") != (c.want == "error: ") {
			t.Errorf("%s of %s: got %.600s, want %s", c.tool, c.device, got, c.want)
		}
	}
}

// newBao is an OpenBao that holds these secrets, and the part of the config that says where it is.
func newBao(t *testing.T, secrets map[string]string) (*httptest.Server, string) {
	t.Helper()
	bao := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		value := secrets[strings.TrimPrefix(r.URL.Path, "/v1/secret/data/")]
		if value == "" || r.Header.Get("X-Vault-Token") != "bao-token" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		fmt.Fprintf(w, `{"data":{"data":{"token":%q}}}`, value)
	}))
	t.Cleanup(bao.Close)
	t.Setenv("BAO", "bao-token")
	return bao, fmt.Sprintf(`"openbao":{"url":%q,"credential":"env:BAO","pin_sha256":"%x"}`, bao.URL, sha256.Sum256(bao.Certificate().Raw))
}

// The passwords of a switch can be in OpenBao, like the key of a FortiGate. When it is away, the devices with
// their keys on this computer still work.
func TestSwitchesWithOpenBao(t *testing.T) {
	bao, part := newBao(t, map[string]string{"sw1-auth": "auth-password", "sw1-priv": "priv-password"})
	cfg := labConfig(t)
	addSwitches(t, cfg)
	b, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	b = fmt.Appendf(b[:len(b)-1], `,%s}`, part)
	b = []byte(strings.NewReplacer("env:SW_AUTH", "openbao:sw1-auth", "env:SW_PRIV", "openbao:sw1-priv").Replace(string(b)))
	if err := os.WriteFile(cfg, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, errOut, code := runCLI(t, "--config", cfg, "check"); code != 0 || !strings.Contains(out, "sw1: ok, switch sw-floor-1") {
		t.Errorf("check: %d %s %s", code, out, errOut)
	}
	bao.Close()
	if out, errOut, code := runCLI(t, "--config", cfg, "check"); code == 0 || !strings.Contains(out, "lab: ok") || !strings.Contains(out, "sw2: ok") || !strings.Contains(out, "sw1: FAILED") || !strings.Contains(out, "OpenBao") {
		t.Errorf("check without OpenBao: %d %s %s", code, out, errOut)
	}
}

// The same with Infisical.
func TestSwitchesWithInfisical(t *testing.T) {
	keys := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/auth/universal-auth/login":
			fmt.Fprint(w, `{"accessToken":"infisical-token"}`)
		case "/api/v4/secrets/sw2":
			fmt.Fprint(w, `{"secret":{"secretValue":"lab-community"}}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer keys.Close()
	t.Setenv("KEYS", "made-up-client-secret")
	cfg := labConfig(t)
	addSwitches(t, cfg)
	edit(t, cfg, "env:SW_COMMUNITY", "infisical:sw2")
	edit(t, cfg, `,"switches":`, fmt.Sprintf(`,"infisical":{"url":%q,"project_id":"network","environment":"prod","client_id":"relay","credential":"env:KEYS","pin_sha256":"%x"},"switches":`, keys.URL, sha256.Sum256(keys.Certificate().Raw)))
	if out, errOut, code := runCLI(t, "--config", cfg, "check"); code != 0 || !strings.Contains(out, "sw2: ok, switch sw-floor-1") {
		t.Errorf("check: %d %s %s", code, out, errOut)
	}
}

// A firewall and switches can be reviewed, each by its name.
func TestReviewNextToSwitches(t *testing.T) {
	cfg := labConfig(t)
	addSwitches(t, cfg)
	if _, errOut, code := runCLI(t, "--config", cfg, "review"); code != 1 || !strings.Contains(errOut, "pass --device with a name that can be reviewed: lab, sw1, sw2") {
		t.Errorf("review without a name: %d %s", code, errOut)
	}
	if out, errOut, code := runCLI(t, "--config", cfg, "review", "--device", "lab"); code != 0 || !strings.Contains(out, "# Firewall review: lab") {
		t.Errorf("review: %d %.300s %s", code, out, errOut)
	}
	if out, errOut, code := runCLI(t, "--config", cfg, "review", "--device", "sw2"); code != 0 || !strings.Contains(out, "# Switch review: sw2") || !strings.Contains(out, "(SW-003)") {
		t.Errorf("review of a switch: %d %.300s %s", code, out, errOut)
	}
}

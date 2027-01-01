// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/besfort-ai/besfort/internal/devicetls"
	"github.com/besfort-ai/besfort/mock/fortios"
)

const extensionTestKey = "Qh7dkq93nzmp05tbx4Lw8rcj26vfgy" // as long as a real one

// extensionLab is a simulated FortiGate that counts the requests it gets.
func extensionLab(t *testing.T) (ts *httptest.Server, pin string, asked *atomic.Int64) {
	t.Helper()
	m, err := fortios.New(extensionTestKey)
	if err != nil {
		t.Fatal(err)
	}
	asked = new(atomic.Int64)
	ts = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		m.ServeHTTP(w, r)
	}))
	t.Cleanup(ts.Close)
	sum := sha256.Sum256(ts.Certificate().Raw)
	return ts, devicetls.FormatPin(sum[:]), asked
}

// extensionSession starts the relay the way Claude Desktop does with the extension: with the
// arguments and variables that the manifest names, and with what a person entered. A field that
// isn't in entered arrives as its placeholder. After end, seen holds everything that the relay left
// behind: its messages and the record of the calls.
func extensionSession(t *testing.T, entered map[string]string) (cs *mcp.ClientSession, end func() (seen string)) {
	t.Helper()
	b, err := os.ReadFile("../../scripts/pack/claude-desktop.json")
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		Server struct {
			Start struct {
				Args []string          `json:"args"`
				Env  map[string]string `json:"env"`
			} `json:"mcp_config"`
		} `json:"server"`
		Fields map[string]struct {
			Sensitive bool `json:"sensitive"`
		} `json:"user_config"`
	}
	if err := json.Unmarshal(b, &manifest); err != nil {
		t.Fatal(err)
	}
	if !manifest.Fields["key"].Sensitive {
		t.Error("the window would show the key, and Claude Desktop would keep it in a normal file")
	}
	for field := range entered {
		if _, there := manifest.Fields[field]; !there {
			t.Fatalf("the manifest has no field %q", field)
		}
	}
	dir := t.TempDir()
	cmd := exec.Command(os.Args[0], append([]string{"--config", filepath.Join(dir, "config.json")}, manifest.Server.Start.Args...)...)
	cmd.Env = append(os.Environ(), "BESFORT_RELAY_RUN_MAIN=1")
	for name, value := range manifest.Server.Start.Env {
		for field, text := range entered {
			value = strings.ReplaceAll(value, "${user_config."+field+"}", text)
		}
		cmd.Env = append(cmd.Env, name+"="+value)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	cs, err = mcp.NewClient(&mcp.Implementation{Name: "extension-test", Version: "1"}, nil).Connect(t.Context(), &mcp.CommandTransport{Command: cmd}, nil)
	if err != nil {
		t.Fatalf("connect: %v\n%s", err, stderr.String())
	}
	return cs, func() string {
		if err := cs.Close(); err != nil {
			t.Logf("close: %v", err)
		}
		files, err := os.ReadDir(dir)
		if err != nil || len(files) != 1 || files[0].Name() != "audit.jsonl" {
			t.Errorf("the relay left other files than the record of the calls: %v, %v", files, err)
		}
		record, err := os.ReadFile(filepath.Join(dir, "audit.jsonl"))
		if err != nil {
			t.Fatal(err)
		}
		return stderr.String() + string(record)
	}
}

func answerOf(t *testing.T, cs *mcp.ClientSession, tool string) (text string, failed bool) {
	t.Helper()
	res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: tool})
	if err != nil {
		t.Fatalf("%s: %v", tool, err)
	}
	for _, c := range res.Content {
		text += c.(*mcp.TextContent).Text
	}
	return text, res.IsError
}

func TestExtension(t *testing.T) {
	ts, pin, _ := extensionLab(t)
	cs, end := extensionSession(t, map[string]string{
		"address":     strings.TrimPrefix(ts.URL, "https://") + "/ng/system/dashboard?vdom=root#top", // as people copy it
		"key":         " " + extensionTestKey + "\n",
		"fingerprint": pin,
	})
	text, failed := answerOf(t, cs, "list_vpn_tunnels")
	if failed || !strings.Contains(text, "to_datacenter") {
		t.Errorf("tunnels: %s", text)
	}
	// Somebody puts the key into the wrong place, and it doesn't come back.
	res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "get_device_status", Arguments: map[string]any{"device": extensionTestKey}})
	if err != nil || !res.IsError || strings.Contains(res.Content[0].(*mcp.TextContent).Text, extensionTestKey) {
		t.Errorf("a device with the name of the key: %v, %+v", err, res)
	}
	if seen := end(); !strings.Contains(seen, `"device":"fortigate"`) || strings.Contains(seen, extensionTestKey) {
		t.Errorf("the record names no device, or the key is in it:\n%s", seen)
	}
}

// Until every setting is there, one tool says what is missing, and nobody gets the key.
func TestExtensionSaysWhatIsMissing(t *testing.T) {
	ts, pin, asked := extensionLab(t)
	closed := httptest.NewTLSServer(http.NotFoundHandler())
	closed.Close()
	all := map[string]string{"address": ts.URL, "key": extensionTestKey, "fingerprint": pin}
	for name, c := range map[string]struct {
		change map[string]string
		want   string
		failed bool
	}{
		"no fingerprint":                 {map[string]string{"fingerprint": ""}, pin, false},
		"a fingerprint nobody filled in": {map[string]string{"fingerprint": "${user_config.fingerprint}"}, pin, false},
		"half a fingerprint":             {map[string]string{"fingerprint": pin[:20]}, "fingerprint must have 64", false},
		"no key":                         {map[string]string{"key": ""}, "the key is missing", false},
		"no address":                     {map[string]string{"address": ""}, "the address is missing", false},
		"an address without encryption":  {map[string]string{"address": "http://192.0.2.1"}, `"problem":"url must start with https://"`, false},
		"key and address swapped":        {map[string]string{"address": extensionTestKey, "key": ts.URL}, "the address looks like a key", false},
		"swapped, no fingerprint yet":    {map[string]string{"address": extensionTestKey, "key": ts.URL, "fingerprint": ""}, "the address looks like a key", false},
		"a key behind https://":          {map[string]string{"address": "https://" + extensionTestKey + ":443/", "fingerprint": ""}, "the address looks like a key", false},
		"a key as the virtual domain":    {map[string]string{"vdom": extensionTestKey}, "the virtual domain looks like a key", false},
		"the same, no fingerprint yet":   {map[string]string{"vdom": extensionTestKey, "fingerprint": ""}, "the virtual domain looks like a key", false},
		"key and virtual domain swapped": {map[string]string{"vdom": extensionTestKey, "key": "root"}, "the virtual domain looks like a key", false},
		"an address as the key":          {map[string]string{"key": "192.0.2.1"}, "the key looks like an address", false},
		"an address with https as key":   {map[string]string{"key": ts.URL}, "the key looks like an address", false},
		"nobody at the address":          {map[string]string{"address": closed.URL, "fingerprint": ""}, "can't reach", true},
	} {
		t.Run(name, func(t *testing.T) {
			env := map[string]string{}
			for _, from := range []map[string]string{all, c.change} {
				for k, v := range from {
					env[k] = v
				}
			}
			cs, end := extensionSession(t, env)
			tools, err := cs.ListTools(t.Context(), nil)
			if err != nil {
				t.Fatal(err)
			}
			var names []string
			for _, tool := range tools.Tools {
				names = append(names, tool.Name)
			}
			if !strings.Contains(strings.Join(names, " "), "finish_setup") || strings.Contains(strings.Join(names, " "), "review_firewall") {
				t.Errorf("tools: %v", names)
			}
			text, failed := answerOf(t, cs, "finish_setup")
			if failed != c.failed || !strings.Contains(text, c.want) || strings.Contains(text, extensionTestKey) {
				t.Errorf("failed is %v, answer: %s", failed, text)
			}
			for _, tool := range names {
				if text, _ := answerOf(t, cs, tool); strings.Contains(text, extensionTestKey) {
					t.Errorf("%s shows the key: %s", tool, text)
				}
			}
			if seen := end(); !strings.Contains(seen, `"device":"fortigate"`) || strings.Contains(seen, extensionTestKey) {
				t.Errorf("the record names no device, or the key is in it:\n%s", seen)
			}
		})
	}
	if n := asked.Load(); n != 0 {
		t.Errorf("the FortiGate got %d requests before the setup was complete", n)
	}
}

// A long name is no key, and a key is found wherever it stands.
func TestLikeKey(t *testing.T) {
	for value, want := range map[string]bool{
		"https://fw.stadtwerkemusterstadt.de":       false,
		"https://FW.STADTWERKEMUSTERSTADT.DE:8443":  false,
		"https://fw1-office.example.com":            false,
		"https://[2001:db8:1234:5678:9abc:def0::1]": false,
		"root":                            false,
		"":                                false,
		extensionTestKey:                  true,
		strings.ToLower(extensionTestKey): true,
		"https://fw.example.com:" + extensionTestKey: true,
		"QhdkqnzmptbxLwrcjvfgyabcdefghi":             true, // no digit, but large and small letters
	} {
		if got := likeKey(value); got != want {
			t.Errorf("%q: %v", value, got)
		}
	}
}

// Another certificate than the entered one: the relay doesn't sign in, and says what to do.
func TestExtensionWithAnotherCertificate(t *testing.T) {
	ts, _, asked := extensionLab(t)
	cs, end := extensionSession(t, map[string]string{
		"address": ts.URL, "key": extensionTestKey, "fingerprint": strings.Repeat("AB:", 31) + "AB",
	})
	text, failed := answerOf(t, cs, "list_vpn_tunnels")
	if !failed || !strings.Contains(text, "does not match") || asked.Load() != 0 {
		t.Errorf("%d requests, answer: %s", asked.Load(), text)
	}
	if seen := end(); strings.Contains(seen+text, extensionTestKey) {
		t.Error("the key is in what the relay left behind")
	}
}

func TestExtensionShortKeyWarning(t *testing.T) {
	ts, pin, _ := extensionLab(t)
	const warn = "too short or too simple"
	for name, c := range map[string]struct {
		key  string
		want bool
	}{
		"short key":         {strings.Join([]string{"ab", "c1", "234"}, ""), true},
		"one char repeated": {strings.Repeat("a", 12), true},
		"long varied key":   {extensionTestKey, false},
		"empty key":         {"", false},
	} {
		t.Run(name, func(t *testing.T) {
			cs, end := extensionSession(t, map[string]string{
				"address": ts.URL, "key": c.key, "fingerprint": pin,
			})
			if _, err := cs.ListTools(t.Context(), nil); err != nil {
				t.Fatal(err)
			}
			seen := end()
			if got := strings.Contains(seen, warn); got != c.want {
				t.Errorf("warn=%v, want %v:\n%s", got, c.want, seen)
			}
			if c.key != "" && strings.Contains(seen, c.key) {
				t.Errorf("the key is in what the relay left behind:\n%s", seen)
			}
		})
	}
}

func TestExtensionTakesTheKeyOutOfTheEnvironment(t *testing.T) {
	for _, name := range []string{extensionAddress, extensionKey, extensionFingerprint, extensionVDOM} {
		t.Setenv(name, "x"+name)
	}
	device, key := fromExtension()
	if key != "x"+extensionKey || device.URL != "https://x"+extensionAddress || device.PinSHA256 != "x"+extensionFingerprint || device.VDOM != "x"+extensionVDOM {
		t.Errorf("got %+v, %s", device, key)
	}
	for _, name := range []string{extensionAddress, extensionKey, extensionFingerprint, extensionVDOM} {
		if v, there := os.LookupEnv(name); there {
			t.Errorf("%s is still %q, so a program that the relay starts would get it", name, v)
		}
	}
}

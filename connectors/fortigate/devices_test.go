// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate_test

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/connectors/fortigate"
	"github.com/besfort-ai/besfort/internal/devicetls"
	"github.com/besfort-ai/besfort/internal/guard"
	"github.com/besfort-ai/besfort/mock/fortios"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

// A device can have a name that sounds like a secret. What the relay says about it stays readable.
func TestNameLikeASecret(t *testing.T) {
	t.Parallel()
	off := httptest.NewTLSServer(nil)
	off.Close()
	for _, name := range []string{"fw-secret", "fw-brennerpass", "fw-pw", "fw_password", "vault-secrets", "token-server", "site-token"} {
		c, err := fortigate.NewClient(fortigate.DeviceConfig{Name: name, URL: off.URL, Token: "tok"})
		if err != nil {
			t.Fatal(err)
		}
		_, err = c.SystemStatus(t.Context())
		if msg, removed := guard.Error(err); removed != 0 || msg != err.Error() {
			t.Errorf("%s: %s", name, msg)
		}
	}
	const url = "https://vault-secrets:8443"
	c, err := fortigate.NewClient(fortigate.DeviceConfig{Name: "vault-secrets", URL: url, VDOM: "guests", Token: "tok"})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := fortigate.New(c)
	if err != nil {
		t.Fatal(err)
	}
	if d := conn.Devices(); len(d) != 1 || d[0].URL != url || d[0].VDOM != "guests" {
		t.Errorf("devices: %+v", d)
	}
}

func TestDevicesThatAnswerAndNot(t *testing.T) {
	t.Parallel()
	m, err := fortios.New("tok")
	if err != nil {
		t.Fatal(err)
	}
	up, off := httptest.NewTLSServer(m), httptest.NewTLSServer(m)
	defer up.Close()
	sum := sha256.Sum256(up.Certificate().Raw)
	off.Close()
	var clients []*fortigate.Client
	for _, d := range []fortigate.DeviceConfig{{Name: "a", URL: up.URL, Token: "tok"}, {Name: "b", URL: off.URL, Token: "tok"}, {Name: "c", URL: up.URL, Token: "wrong"}} {
		d.PinSHA256 = devicetls.FormatPin(sum[:])
		c, err := fortigate.NewClient(d)
		if err != nil {
			t.Fatal(err)
		}
		clients = append(clients, c)
	}
	why := errors.New("it is not set up")
	c, err := fortigate.New(append(clients, fortigate.Unusable(fortigate.DeviceConfig{Name: "d", URL: "https://fw.example:8443/"}, why))...)
	if err != nil {
		t.Fatal(err)
	}
	got := c.Devices()
	if len(got) != 4 || "https://"+got[1].Address != off.URL {
		t.Fatalf("%+v", got)
	}
	for i, answers := range []bool{true, false, false} {
		if version, err := got[i].Check(t.Context()); (err == nil) != answers || (version != "") != answers {
			t.Errorf("%s: %q %v", got[i].Name, version, err)
		}
	}
	if got[3].URL != "https://fw.example:8443" || got[3].Address != "fw.example:8443" {
		t.Errorf("the address of a device that is not set up: %+v", got[3])
	}
	for _, wrong := range []string{
		"https://admin:hunter22@fw.example", "https://admin:4815/x@fw.example", "https://admin:4815?x@fw.example", "https://admin:4815#x@fw.example",
		"https://Hunter2/x@fw.example", "https://fw.example/ui", "https://fw.example?key=hunter22", "http://fw.example", "fw.example", "https://admin:hunter%zz@fw.example", "",
	} {
		c, err := fortigate.New(fortigate.Unusable(fortigate.DeviceConfig{Name: "d", URL: wrong}, why))
		if err != nil {
			t.Fatal(err)
		}
		if d := c.Devices(); len(d) != 1 || d[0].Name != "d" || d[0].URL != "" || d[0].Address != "" {
			t.Errorf("%q is not a right address, and the list shows %+v", wrong, d)
		}
	}
	if _, err := fortigate.NewClient(fortigate.DeviceConfig{Name: "e", URL: "https://admin:hunter%zz@fw.example"}); err == nil || err.Error() != "FortiGate e: the url can't be read; it must be just https://host[:port], for example https://192.0.2.1:8443" {
		t.Errorf("a url that can't be read: %v", err)
	}
	if version, err := got[3].Check(t.Context()); version != "" || !errors.Is(err, why) {
		t.Errorf("d: %q %v", version, err)
	}
}

// With several devices, a tool asks the one that is named, and none when the name is missing or
// unknown. A guess could show the settings of the wrong firewall.
func TestNoToolGuessesTheDevice(t *testing.T) {
	t.Parallel()
	var clients []*fortigate.Client
	mocks := map[string]*fortios.Server{}
	for _, name := range []string{"office", "branch"} {
		m, ts, pin := newLab(t)
		c, err := fortigate.NewClient(fortigate.DeviceConfig{Name: name, URL: ts.URL, VDOM: "root", Token: token, PinSHA256: pin})
		if err != nil {
			t.Fatal(err)
		}
		clients, mocks[name] = append(clients, c), m
	}
	conn, err := fortigate.New(clients...)
	if err != nil {
		t.Fatal(err)
	}
	asked := func(name string) int { return mocks[name].Requests["GET"] }
	with := func(tool, device string) json.RawMessage {
		return argsOf(tool, slices.DeleteFunc([]string{device}, func(s string) bool { return s == "" })...)
	}
	tools := slices.DeleteFunc(conn.Tools(), func(tool *sdk.Tool) bool { return strings.HasSuffix(tool.Name, "list_devices") }) // it asks none
	if len(tools) == 0 {
		t.Fatal("no tools")
	}
	for _, tool := range tools {
		for args, want := range map[string]string{``: "pass device, one of: branch, office", `"device":""`: "pass device, one of: branch, office", `"device":"elsewhere"`: `unknown device "elsewhere"; configured: branch, office`} {
			if _, err := tool.Call(t.Context(), with(tool.Name, args)); err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("%s %s: %v, want %s", tool.Name, args, err, want)
			}
		}
		if asked("office")+asked("branch") > 0 {
			t.Fatalf("%s asked a device that nobody named", tool.Name)
		}
	}
	// Each one is named once, so that always taking the first or the last is noticed.
	for name, other := range map[string]string{"office": "branch", "branch": "office"} {
		for _, tool := range tools {
			before, others := asked(name), asked(other)
			own := tool.Name == "list_settings" // it has the list itself, and asks no device
			if _, err := tool.Call(t.Context(), with(tool.Name, `"device":"`+name+`"`)); err != nil || (asked(name) == before) != own || asked(other) != others {
				t.Errorf("%s for %s: %v, asked %s %d times, %s %d times", tool.Name, name, err, name, asked(name)-before, other, asked(other)-others)
			}
		}
	}
}

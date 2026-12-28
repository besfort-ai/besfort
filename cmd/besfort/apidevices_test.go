// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/besfort-ai/relay/mock/apidevice"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// addAPIDevice adds a simulated device with an API of its own to a config: hall-1. It returns its address, too.
func addAPIDevice(t *testing.T, cfg string) (*apidevice.Server, string) {
	t.Helper()
	device := apidevice.New("key-that-reads")
	// At the address of the other simulated devices, the config refuses it as one of them. A Mac has no second one of its own,
	// so there it is the name.
	ts, name := httptest.NewUnstartedServer(device), "localhost"
	if l, err := net.Listen("tcp", "127.0.0.2:0"); err == nil {
		_ = ts.Listener.Close()
		ts.Listener, name = l, "127.0.0.2"
	}
	ts.StartTLS()
	t.Cleanup(ts.Close)
	_, port, err := net.SplitHostPort(ts.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	pin := sha256.Sum256(ts.Certificate().Raw)
	b, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	b = fmt.Appendf(b[:len(b)-1], `,"api_devices":[{"name":"hall-1","url":%q,"credential":"env:HALL_KEY","pin_sha256":%q}]}`, "https://"+net.JoinHostPort(name, port), hex.EncodeToString(pin[:]))
	if err := os.WriteFile(cfg, b, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HALL_KEY", "key-that-reads")
	return device, ts.Listener.Addr().String()
}

// A device that the relay has no reader for stands beside the others. Each place says that it isn't tested.
func TestAnyAPIDevice(t *testing.T) {
	cfg := labConfig(t)
	device, _ := addAPIDevice(t, cfg)
	out, errOut, code := runCLI(t, "--config", cfg, "check")
	if code != 0 || !strings.Contains(out, "hall-1: ok, device with an API.") || !strings.Contains(out, "Not tested. Values can be missing or wrong, and an answer can hold a password") {
		t.Errorf("check: %d %s %s", code, out, errOut)
	}
	cs := overStdio(t, cfg)
	for _, c := range []struct {
		tool, device, path string
		want               string
	}{
		{"list_api_paths", "hall-1", "", `"paths":[]`},
		{"read_api_path", "hall-1", "/api/v1/status", "Example 24"},
		{"read_api_path", "hall-1", "/api/v1/status", "Not tested. Values can be missing or wrong, and an answer can hold a password"},
		{"list_api_paths", "hall-1", "", `"path":"/api/v1/status"`},
		{"read_api_path", "hall-1", "/api/v1/system/reboot", "reboot"},
		{"read_api_path", "hall-1", "https://192.0.2.9/api", "path"},
		{"read_api_path", "lab", "/api/v2/monitor/system/status", "does not work for lab"},
		{"get_device_status", "hall-1", "", "does not work for hall-1 (API device (not tested))"},
	} {
		args := map[string]any{"device": c.device}
		if c.path != "" {
			args["path"] = c.path
		}
		res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: c.tool, Arguments: args})
		if err != nil {
			t.Fatal(err)
		}
		if got := res.Content[0].(*mcp.TextContent).Text; !strings.Contains(got, c.want) || strings.Contains(got, "key-that-reads") {
			t.Errorf("%s of %s %q: %s", c.tool, c.device, c.path, got)
		}
	}
	if n := device.Changes.Load(); n != 0 {
		t.Errorf("%d requests would have changed something", n)
	}
	edit(t, cfg, `"api_devices":[{"name":"hall-1"`, `"api_devices":[{"name":"hall-2","url":"https://198.51.100.7","credential":"env:HALL_KEY"},{"name":"hall-1"`)
	if out, errOut, code := runCLI(t, "--config", cfg, "check"); code == 0 || !strings.Contains(out+errOut, "hall-2") || !strings.Contains(out+errOut, "on the internet") || strings.Contains(out+errOut, "key-that-reads") {
		t.Errorf("a public address: %d %s %s", code, out, errOut)
	}
}

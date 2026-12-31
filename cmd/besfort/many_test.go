// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"crypto/sha256"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/besfort-ai/besfort/internal/devicetls"
	"github.com/besfort-ai/besfort/mock/fortios"
)

// manyDevices is a config with 50 FortiGates. fw10 to fw14 answer only while all five of them are asked at
// the same time. fw20 and fw21 take the connection and say nothing, fw30 has another certificate than the
// config says, and nobody is at the address of fw40.
func manyDevices(t *testing.T) string {
	t.Helper()
	t.Setenv("BESFORT_LAB_TOKEN", "lab-token")
	m, err := fortios.New("lab-token")
	if err != nil {
		t.Fatal(err)
	}
	serve := func(h http.Handler) *httptest.Server {
		ts := httptest.NewUnstartedServer(h)
		ts.Config.ErrorLog = log.New(io.Discard, "", 0)
		ts.StartTLS()
		t.Cleanup(ts.Close)
		return ts
	}
	var mu sync.Mutex
	waiting, together := 0, make(chan struct{})
	good := serve(m)
	five := serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		all := together
		if waiting++; waiting == 5 {
			waiting, together = 0, make(chan struct{})
			close(all)
		}
		mu.Unlock()
		select {
		case <-all:
			m.ServeHTTP(w, r)
		case <-r.Context().Done():
		}
	}))
	listen := func() net.Listener {
		l, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = l.Close() })
		return l
	}
	silent, nobody := listen(), listen()
	_ = nobody.Close()
	sum := sha256.Sum256(good.Certificate().Raw)
	var devices []string
	for i := 1; i <= 50; i++ {
		address, pin, seconds := good.URL, devicetls.FormatPin(sum[:]), 20
		switch i {
		case 10, 11, 12, 13, 14:
			address = five.URL
		case 20, 21:
			address, seconds = "https://"+silent.Addr().String(), 3
		case 30:
			pin = strings.Repeat("AB:", 31) + "AB"
		case 40:
			address = "https://" + nobody.Addr().String()
		}
		devices = append(devices, fmt.Sprintf(`{"name":"fw%d","url":%q,"vdom":"root","credential":"env:BESFORT_LAB_TOKEN","pin_sha256":%q,"timeout_seconds":%d}`, i, address, pin, seconds))
	}
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(`{"fortigate":[`+strings.Join(devices, ",")+`]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// The check asks the devices at the same time and shows them in the order of the config.
func TestCheckOfManyDevices(t *testing.T) {
	cfg := manyDevices(t)
	addSwitches(t, cfg)
	edit(t, cfg, "env:SW_COMMUNITY", "env:NOT_THERE")
	edit(t, cfg, "}]}", `}],"active_directory":[{"name":"office","url":"ldaps://dc1.example.lan","user":"besfort@example.lan","credential":"env:NOT_THERE"}],"opnsense":[{"name":"edge","url":"https://fw.example.lan","user":"abc","credential":"env:NOT_THERE"}],"veeam":[{"name":"backup","url":"https://backup.example.lan:9419","user":"abc","credential":"env:NOT_THERE"}],"unifi":[{"name":"wifi","url":"https://unifi.example.lan","credential":"env:NOT_THERE"}],"entra":[{"name":"cloud","directory_id":"a","application_id":"b","credential":"env:NOT_THERE","certificate_file":"none.cer"}],"azure":[{"name":"rented","directory_id":"a","application_id":"b","credential":"env:NOT_THERE","certificate_file":"none.cer"}]}`)
	out, errOut, code := runCLI(t, "--config", cfg, "check")
	if code != 1 || !strings.Contains(errOut, "11 of 58 devices failed: fw20, fw21, fw30, fw40, sw2, office, edge, backup, wifi, cloud, rented\n") {
		t.Errorf("code %d, %s", code, errOut)
	}
	place := 0
	for i := 1; i <= 50; i++ {
		want := fmt.Sprintf("  fw%d: ok, FGT-LAB", i)
		if i == 20 || i == 21 || i == 30 || i == 40 {
			want = fmt.Sprintf("  fw%d: FAILED", i)
		}
		found := strings.Index(out[place:], want)
		if found < 0 {
			t.Fatalf("no %q at its place in:\n%s", want, out)
		}
		place += found
	}
	if last := out[place:]; !strings.Contains(last, "\n  sw1: ok, switch ") || strings.Index(last, "\n  sw2: FAILED") < strings.Index(last, "\n  sw1: ok") ||
		strings.Index(last, "\n  office: FAILED") < strings.Index(last, "\n  sw2: FAILED") || strings.Index(last, "\n  edge: FAILED") < strings.Index(last, "\n  office: FAILED") ||
		strings.Index(last, "\n  backup: FAILED") < strings.Index(last, "\n  edge: FAILED") || strings.Index(last, "\n  wifi: FAILED") < strings.Index(last, "\n  backup: FAILED") || strings.Index(last, "\n  cloud: FAILED") < strings.Index(last, "\n  wifi: FAILED") || strings.Index(last, "\n  rented: FAILED") < strings.Index(last, "\n  cloud: FAILED") {
		t.Errorf("the switches, the domain, the OPNsense, the Veeam, the UniFi console the Entra directory and Azure aren't at the end:\n%s", last)
	}
}

// Devices that hang take nothing from the others.
func TestCallsToManyDevices(t *testing.T) {
	cmd := exec.Command(os.Args[0], "--config", manyDevices(t), "mcp")
	cmd.Env = append(os.Environ(), "BESFORT_RELAY_RUN_MAIN=1")
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "many-test", Version: "1"}, nil).Connect(t.Context(), &mcp.CommandTransport{Command: cmd}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()
	call := func(i int) (failed bool) {
		device := fmt.Sprintf("fw%d", i)
		res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "get_device_status", Arguments: map[string]any{"device": device}})
		if err != nil {
			t.Errorf("%s: %v", device, err)
			return true
		}
		if text := res.Content[0].(*mcp.TextContent).Text; !strings.Contains(text, device) {
			t.Errorf("the answer of %s doesn't name it: %s", device, text)
		}
		return res.IsError
	}
	var hanging sync.WaitGroup
	for _, i := range []int{10, 11, 12, 13} { // they wait for fw14
		hanging.Go(func() {
			if call(i) {
				t.Errorf("fw%d failed", i)
			}
		})
	}
	for _, i := range []int{20, 21, 30, 40} {
		hanging.Go(func() {
			if !call(i) {
				t.Errorf("fw%d can't have answered", i)
			}
		})
	}
	for i := 41; i <= 50; i++ {
		if call(i) {
			t.Errorf("fw%d failed", i)
		}
	}
	if call(14) {
		t.Error("fw14 failed")
	}
	hanging.Wait()
}

// The number in the config counts, and without one the limit grows with the devices. Both for an AI client on
// this computer and through a server.
func TestLimitOfCallsInTheConfig(t *testing.T) {
	for _, c := range []struct {
		setting        string
		calls, allowed int
	}{{`"calls_per_minute":1,`, 2, 1}, {"", 12, 12}} { // with 1 a minute, the second would wait too long
		s := newBesfortServer(t)
		b, err := os.ReadFile(s.cfg)
		if err != nil {
			t.Fatal(err)
		}
		one := strings.TrimSuffix(strings.TrimPrefix(string(b), `{"fortigate":[`), "]}")
		all := make([]string, 12)
		for i := range all {
			all[i] = strings.Replace(one, `"name":"lab"`, fmt.Sprintf(`"name":"lab%d"`, i), 1)
		}
		if err := os.WriteFile(s.cfg, []byte("{"+c.setting+`"fortigate":[`+strings.Join(all, ",")+"]}"), 0o600); err != nil {
			t.Fatal(err)
		}
		s.cli(0, "is now known", "connect", "--ca-file", s.ca, s.url, "good-code")
		s.start()
		server := s.next()

		cmd := exec.Command(os.Args[0], "--config", s.cfg, "mcp")
		cmd.Env = append(os.Environ(), "BESFORT_RELAY_RUN_MAIN=1")
		local, err := mcp.NewClient(&mcp.Implementation{Name: "limit-test", Version: "1"}, nil).Connect(t.Context(), &mcp.CommandTransport{Command: cmd}, nil)
		if err != nil {
			t.Fatal(err)
		}
		for i := 1; i <= c.calls; i++ {
			far, err := ask(server, t.Context(), "list_devices", `{}`)
			if err != nil {
				t.Fatal(err)
			}
			near, err := local.CallTool(t.Context(), &mcp.CallToolParams{Name: "list_devices"})
			if err != nil {
				t.Fatal(err)
			}
			if refused := i > c.allowed; far.Failed != refused || near.IsError != refused {
				t.Errorf("with %q, call %d: refused through the server %v, on this computer %v", c.setting, i, far.Failed, near.IsError)
			}
		}
		if err := local.Close(); err != nil {
			t.Error(err)
		}
	}
}

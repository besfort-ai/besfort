// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"context"
	"io"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/internal/search"
)

// searchHere lets a search ask this computer, with the ports of simulated devices.
func searchHere(t *testing.T, s search.Search) {
	t.Helper()
	before, rangeBefore := searcher, searchRange
	t.Cleanup(func() { searcher, searchRange = before, rangeBefore })
	s.Wait, s.Pause = time.Second, 10*time.Millisecond
	searcher, searchRange = s, netip.ParsePrefix
}

func searchCLI(t *testing.T, cfg, typed string, args ...string) (out, errOut string, code int) {
	t.Helper()
	var o, e bytes.Buffer
	code = run(append([]string{"--config", cfg, "search"}, args...), strings.NewReader(typed), &o, &e)
	return o.String(), e.String(), code
}

func TestSearch(t *testing.T) {
	cfg := labConfig(t)
	addSwitches(t, cfg)
	c, conn, err := loadDevices(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	_, web, _ := strings.Cut(conn.fortigate.Devices()[0].Address, ":")
	_, port, _ := strings.Cut(c.Switches[1].Address, ":")
	searchHere(t, search.Search{HTTPS: []string{web}, SNMP: []string{port}})

	out, errOut, code := searchCLI(t, cfg, "yes\n", "127.0.0.1/32")
	for _, want := range []string{"sw2 knows ", "    port ", "This asks 1 addresses in 127.0.0.1/32", "can set off security alarms", "127.0.0.1: Not recognized: ", "Already in the config: ", "This list is stored nowhere."} {
		if !strings.Contains(out, want) {
			t.Errorf("%q is missing", want)
		}
	}
	if code != 0 || errOut != "" {
		t.Error(code, errOut)
	}
	if t.Failed() {
		t.Log(out)
	}

	// Without "yes", nothing is asked.
	for _, typed := range []string{"", "y\n", "no\n", "yes please\n"} {
		if out, errOut, code := searchCLI(t, cfg, typed, "127.0.0.1/32"); code != 1 || !strings.Contains(errOut, "nothing was searched") || strings.Contains(out, "127.0.0.1: ") {
			t.Errorf("%q: %d %s %s", typed, code, out, errOut)
		}
	}
	if out, _, code := searchCLI(t, cfg, "yes\n"); code != 0 || strings.Contains(out, "This asks") || !strings.Contains(out, "sw2 knows ") {
		t.Errorf("only the neighbors: %d %s", code, out)
	}
}

func TestSearchWithoutConfig(t *testing.T) {
	searchHere(t, search.Search{HTTPS: []string{"1"}})
	out, errOut, code := searchCLI(t, filepath.Join(t.TempDir(), "none.json"), "yes\n", "127.0.0.1/32")
	if code != 0 || !strings.Contains(out, "There is no config yet") || !strings.Contains(out, "Nothing answered on these ports.") {
		t.Errorf("%d %s %s", code, out, errOut)
	}
}

// Ctrl+C at the question ends it at once, and searches nothing.
func TestStopBeforeTheSearch(t *testing.T) {
	searchHere(t, search.Search{HTTPS: []string{"1"}})
	never, writer := io.Pipe()
	defer writer.Close()
	ctx, stop := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer stop()
	var out bytes.Buffer
	ended := make(chan error, 1)
	go func() {
		ended <- cmdSearch(ctx, filepath.Join(t.TempDir(), "none.json"), []string{"127.0.0.1/32"}, never, &out)
	}()
	select {
	case err := <-ended:
		if err == nil || !strings.Contains(err.Error(), "nothing was searched") || !strings.HasSuffix(out.String(), "to start: ") {
			t.Errorf("%v %s", err, &out)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("it still waits for an answer")
	}
}

// The real command takes only private addresses.
func TestSearchOnlyPrivate(t *testing.T) {
	out, errOut, code := searchCLI(t, filepath.Join(t.TempDir(), "none.json"), "yes\n", "127.0.0.1/32")
	if code != 1 || !strings.Contains(errOut, "only private IPv4 addresses") || out != "" {
		t.Errorf("%d %s %s", code, out, errOut)
	}
}

func TestShowFound(t *testing.T) {
	a := netip.MustParseAddr("192.0.2.7")
	for _, x := range []struct {
		f    search.Found
		name string
		want string
	}{
		{search.Found{Address: a, State: search.Recognized, What: "OPNsense firewall", Guide: "opnsense-setup.md"}, "", "192.0.2.7: Full support: OPNsense firewall\n    Next: " + docs + "opnsense-setup.md\n"},
		{search.Found{Address: a, State: search.General, What: "Brother", Guide: "snmp-device-setup.md"}, "", "192.0.2.7: General support: Brother\n    It answers over SNMP. Is it a switch? " + docs + "switch-setup.md\n    Another device: " + docs + "snmp-device-setup.md\n"},
		{search.Found{Address: a, State: search.General, What: "Fortinet", Guide: "snmp-device-setup.md"}, "", "192.0.2.7: General support: Fortinet\n    Is it a FortiGate? " + docs + "fortigate-setup.md\n    It answers over SNMP. Is it a switch? " + docs + "switch-setup.md\n    Another device: " + docs + "snmp-device-setup.md\n"},
		{search.Found{Address: a, State: search.General, What: "Ubiquiti", Guide: "snmp-device-setup.md"}, "", "192.0.2.7: General support: Ubiquiti\n    Is it a UniFi console? " + docs + "unifi-setup.md\n    It answers over SNMP. Is it a switch? " + docs + "switch-setup.md\n    Another device: " + docs + "snmp-device-setup.md\n"},
		{search.Found{Address: a, State: search.NotRecognized}, "", "192.0.2.7: Not recognized: unknown maker\n    Look which device this is. If it can speak SNMP, switch that on: " + docs + "snmp-device-setup.md\n    No SNMP, but an API of its own over HTTPS with a key? " + docs + "api-device-setup.md\n    With neither of the two, the relay can't read this device.\n"},
		{search.Found{Address: a, State: search.Recognized, What: "MikroTik", Guide: "switch-setup.md"}, "sw1", "192.0.2.7: Full support: MikroTik\n    Already in the config: sw1\n"},
	} {
		var b strings.Builder
		if showFound(&b, x.f, x.name); b.String() != x.want {
			t.Errorf("%s\nwant\n%s", b.String(), x.want)
		}
	}
	var b strings.Builder
	showFound(&b, search.Found{Address: a, State: search.NotRecognized, Says: "one\ntwo: Recognized\x1b[31m"}, "")
	if strings.Contains(b.String(), "\ntwo") || strings.Contains(b.String(), "\x1b") {
		t.Errorf("a certificate writes its own line: %q", b.String())
	}
}

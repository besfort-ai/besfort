// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"errors"
	"slices"
	"testing"

	"github.com/besfort-ai/besfort/connectors/fortigate"
	"github.com/besfort-ai/besfort/connectors/unifi"
	"github.com/besfort-ai/besfort/connectors/veeam"
	"github.com/besfort-ai/besfort/internal/config"
)

// The setting gets from the config to the device, also when its key can't be read.
func TestHideFromTheConfig(t *testing.T) {
	for _, on := range []bool{true, false} {
		device := firewall(config.FortiGate{Name: "fw1", URL: "https://192.0.2.1", HideUsersAndPublicAddresses: on}, "x")
		cl, err := fortigate.NewClient(device)
		if err != nil {
			t.Fatal(err)
		}
		device.Name = "fw2"
		conn, err := fortigate.New(cl, fortigate.Unusable(device, errors.New("no key")))
		if err != nil {
			t.Fatal(err)
		}
		v := config.Veeam{HideUsersAndPublicAddresses: on}
		v.Name, v.URL, v.User = "backup", "https://192.0.2.2:9419", "abc"
		server := backupServer(v, "x")
		one, err := veeam.NewClient(server)
		if err != nil {
			t.Fatal(err)
		}
		server.Name = "backup2"
		backups, err := veeam.New(one, veeam.Unusable(server, errors.New("no secret")))
		if err != nil {
			t.Fatal(err)
		}
		home := console(config.UniFi{Name: "home", URL: "https://192.0.2.3", HideUsersAndPublicAddresses: on}, "x")
		ready, err := unifi.NewClient(home)
		if err != nil {
			t.Fatal(err)
		}
		home.Name = "home2"
		consoles, err := unifi.New(ready, unifi.Unusable(home, errors.New("no key")))
		if err != nil {
			t.Fatal(err)
		}
		devices := slices.Concat(conn.Devices(), backups.Devices(), consoles.Devices())
		if len(devices) != 6 {
			t.Fatalf("%+v", devices)
		}
		for _, d := range devices {
			if (d.Hide != nil) != on {
				t.Errorf("%v: %+v", on, d.Hide)
			}
		}
	}
}

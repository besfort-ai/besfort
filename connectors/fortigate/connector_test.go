// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate_test

import (
	"testing"

	"github.com/besfort-ai/besfort/connectors/fortigate"
	"github.com/besfort-ai/besfort/internal/connectortest"
	"github.com/besfort-ai/besfort/mock/fortios"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

func TestConnector(t *testing.T) {
	t.Parallel()
	connectortest.Run(t, connectortest.Harness{
		Simulate: func(credential string) (connectortest.Simulation, error) {
			m, err := fortios.New(credential)
			if err != nil {
				return connectortest.Simulation{}, err
			}
			return connectortest.Simulation{Handler: m}, nil
		},
		Connect: func(d connectortest.Device) (sdk.Connector, error) {
			c, err := fortigate.NewClient(fortigate.DeviceConfig{
				Name: d.Name, URL: d.URL, VDOM: "root", Token: d.Credential, PinSHA256: d.PinSHA256, Timeout: d.Timeout,
			})
			if err != nil {
				return nil, err
			}
			return fortigate.New(c)
		},
		ReadPaths: append([]string{"/api/v2/cmdb/system/ntp", "/api/v2/cmdb/router/static"}, fortigate.AllPaths...),
		Query:     []string{"vdom", "format", "action", fortigate.PathRoute + "?destination"}, // TestTunnelQuestionsNameTheirFields looks at the fields in format
		// TestTooMany and TestIncompleteAnswer look at the counting. All addresses are read in the same way.
		NoReason: []string{"/api/v2/cmdb/firewall/address6", "/api/v2/cmdb/firewall/addrgrp6"},
		Local:    []string{"list_settings"},
		Args:     map[string][]string{"list_firewall_rules": {`{}`, `{"rule_id":7}`, `{"from_interface":"port2","to_interface":"port1","source_ip":"192.168.10.41","destination_ip":"192.0.2.10","search":"web"}`, `{"destination_ip":"2001:db8::1"}`}, "find_deciding_rule": {`{"source_ip":"192.168.10.41","destination_ip":"192.0.2.10","port":443,"from_interface":"port2","to_interface":"port1"}`, `{"source_ip":"192.168.10.41","destination_ip":"198.51.100.200","port":443,"from_interface":"port2"}`}, "find_object_uses": {`{"name":"all"}`}, "explain_vpn_tunnel": {`{"tunnel":"to_branch"}`, `{"tunnel":"to_partner"}`}, "read_settings": {`{"kind":"system/ntp"}`, `{"kind":"router/static","describe":true}`}, "find_hardware_address": {`{"ip_address":"192.168.10.47"}`, `{"computer_name":"pc-books-07"}`}, "list_address_objects": {`{}`, `{"search":"192.168.10.41"}`}},
	})
}

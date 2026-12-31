// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package activedirectory_test

import (
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/connectors/activedirectory"
	"github.com/besfort-ai/besfort/internal/connectortest"
	"github.com/besfort-ai/besfort/mock/directory"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

func TestConnector(t *testing.T) {
	t.Parallel()
	connectortest.Run(t, connectortest.Harness{
		Simulate: func(credential string) (connectortest.Simulation, error) {
			return connectortest.Simulation{Handler: directory.New(credential, directory.Now, 16), Serve: directory.Serve}, nil
		},
		Connect: func(d connectortest.Device) (sdk.Connector, error) {
			c, err := activedirectory.NewClient(activedirectory.DeviceConfig{
				Name: d.Name, URL: strings.Replace(d.URL, "https://", "ldaps://", 1), User: directory.User,
				Password: d.Credential, PinSHA256: d.PinSHA256, Timeout: d.Timeout,
			})
			if err != nil {
				return nil, err
			}
			conn, err := activedirectory.New(c)
			if err == nil {
				activedirectory.SetNowForTest(conn, directory.Now)
			}
			return conn, err
		},
		ReadPaths: []string{"/bind", "/search"},
		Query:     []string{"base", "scope", "filter", "attribute", "size", "cookie", "seconds"},
		Args: map[string][]string{
			"list_directory_users":        {`{}`, `{"search":"anna","inactive_days":30}`},
			"get_directory_group_members": {`{"group":"Files Read"}`},
		},
	})
}

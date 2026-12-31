// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package activedirectory

import (
	"context"

	"github.com/besfort-ai/besfort/pkg/sdk"
)

// Devices implements [sdk.DeviceLister]. The check reads the domain's own entry.
func (c *Connector) Devices() []sdk.Device {
	var out []sdk.Device
	for _, cl := range c.clients {
		url := ""
		if cl.host != "" {
			url = "ldaps://" + cl.host
		}
		out = append(out, sdk.Device{Name: cl.Name(), Type: "Active Directory", Kind: "directory", Address: cl.host, URL: url, Check: func(ctx context.Context) (string, error) {
			d, err := c.Overview(ctx, cl.Name())
			if err != nil {
				return "", err
			}
			return "functional level " + d.Level, nil // not the version of Windows
		}, Ends: func(ctx context.Context) (sdk.End, error) {
			d, err := c.Overview(ctx, cl.Name())
			if err != nil {
				return sdk.End{}, err
			}
			return d.End(), nil
		}})
	}
	return out
}

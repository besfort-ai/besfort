// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"github.com/besfort-ai/besfort/pkg/sdk"
)

// Devices implements [sdk.DeviceLister]. The check reads the system status.
func (c *Connector) Devices() []sdk.Device {
	var out []sdk.Device
	for _, name := range c.order {
		d := c.devices[name]
		out = append(out, sdk.Device{Name: name, Type: deviceType, Kind: "firewall", Address: d.base.Host, URL: d.base.String(), VDOM: d.vdom, Note: VersionNote, Check: d.check, Hide: d.hide, Ends: d.end, Inside: d.inside})
	}
	return out
}

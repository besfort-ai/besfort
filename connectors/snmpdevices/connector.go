// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package snmpdevices is the read-only connector for devices of any kind and maker that answer over SNMP, such as printers,
// storage systems and UPS. It reads them as the relay reads switches, with fewer tools. Every answer says "General support".
package snmpdevices

import (
	"context"
	"errors"

	"github.com/besfort-ai/besfort/connectors/switches"
	"github.com/besfort-ai/besfort/internal/tried"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

// Connector holds the configured devices and offers their tools.
type Connector struct{ all *switches.Connector }

// New builds a connector for the given devices.
func New(clients ...*switches.Client) (*Connector, error) {
	for _, c := range clients {
		c.SetGeneral()
	}
	all, err := switches.New(clients...)
	return &Connector{all}, err
}

// Name implements sdk.Connector.
func (c *Connector) Name() string { return "snmpdevices" }

// Devices implements [sdk.DeviceLister].
func (c *Connector) Devices() []sdk.Device {
	list := c.all.Devices()
	for i := range list {
		list[i].Type, list[i].Kind = "SNMP device (general support)", "other device"
	}
	return list
}

// Device returns the device with this name, as [switches.Connector.Device] does.
func (c *Connector) Device(name string) (*switches.Client, error) { return c.all.Device(name) }

// Tried is for docs/devices.md.
var Tried = tried.Kind{
	General: true,
	Name:    "Any other device with SNMP",
	Guide:   "snmp-device-setup.md",
	MadeFor: "printers, storage systems, UPS, servers and the like, of any brand, with SNMPv3 or with SNMPv2c and the standard tables",
	Others:  "the relay doesn't look at brand or version. Each answer says \"" + switches.GeneralSupport + "\"",
}

type deviceArg struct {
	Device string `json:"device,omitempty" jsonschema:"Name of the device, as list_devices gives it. Leave out when there is only one."`
}

type portArgs struct {
	Device string `json:"device,omitempty" jsonschema:"Name of the device, as list_devices gives it. Leave out when there is only one."`
	Port   string `json:"port,omitempty" jsonschema:"Only this port, by its name as list_interfaces shows it, such as 1/1/12."`
	Offset int    `json:"offset,omitempty" jsonschema:"Skip this many items. Default 0."`
	Limit  int    `json:"limit,omitempty" jsonschema:"Return at most this many items. Default 100, at most 500."`
}

// ask is Device for a call, whose record then names the device.
func (c *Connector) ask(ctx context.Context, name string) (*switches.Client, error) {
	d, err := c.all.Device(name)
	if d != nil {
		sdk.Asks(ctx, d.Name())
	}
	return d, err
}

func (c *Connector) page(ctx context.Context, in portArgs) (*switches.Client, error) {
	if in.Offset < 0 || in.Limit < 0 {
		return nil, &sdk.ArgError{Err: errors.New("offset and limit must not be negative")}
	}
	return c.ask(ctx, in.Device)
}

const (
	notes = "support means that the relay reads this kind of device in a general way: tell the user that a value can be missing or wrong. not_offered names what the device has no data for: it doesn't offer it, or the relay's user may not read it. Tell the user so. It is not 0 and not empty, and the same is true for a field that is missing. A field that is there and empty is empty on the device."
	works = "Works for other devices that answer over SNMP, such as printers, storage systems and UPS. "
)

// Tools implements sdk.Connector. Every tool here is read-only.
func (c *Connector) Tools() []*sdk.Tool {
	return []*sdk.Tool{
		sdk.MustTool("get_device_status", "Device status",
			works+"Name, description, location, uptime, and model, software and serial number when the device tells them. Some tell their model only in description. If connection_note is there, tell the user. uptime_seconds starts again after 497 days, and when the device or only its SNMP service starts again. "+notes,
			sdk.Read, func(ctx context.Context, in deviceArg) (any, error) {
				d, err := c.ask(ctx, in.Device)
				if err != nil {
					return nil, err
				}
				return d.Status(ctx)
			}),
		sdk.MustTool("list_interfaces", "List interfaces",
			works+"Network interfaces with state, speed, traffic and errors. The counters count since the device started or somebody reset them. "+notes,
			sdk.Read, func(ctx context.Context, in portArgs) (any, error) {
				d, err := c.page(ctx, in)
				if err != nil {
					return nil, err
				}
				return d.Interfaces(ctx, in.Port, in.Offset, in.Limit)
			}),
		sdk.MustTool("list_neighbors", "List neighbors",
			works+"Devices that say over LLDP that they are connected to it. Many devices don't speak LLDP. What a neighbor says about itself is not checked by anybody. "+notes,
			sdk.Read, func(ctx context.Context, in portArgs) (any, error) {
				d, err := c.page(ctx, in)
				if err != nil {
					return nil, err
				}
				return d.Neighbors(ctx, in.Port, in.Offset, in.Limit)
			}),
		sdk.MustTool("get_device_health", "Storage, printer and UPS",
			works+"How full are the disks? Is there paper and toner? How long does the battery last? "+
				"storage has disks, volumes and memory; more_storage is how many more there are. Used memory often includes what the device only keeps to be faster, so it alone is no reason to worry. "+
				"printers has the state, the problems that the printer names itself, and what is left of each supply. For a waste container, left_percent is the room that is left in it. some_left means that the printer knows no number, only that it is not empty, or for a waste container not full. "+
				"ups has the battery, how many minutes it would last now, and output_source: with battery, the UPS runs on its battery at this moment. "+
				"Most devices have only one of the three. "+notes,
			sdk.Read, func(ctx context.Context, in deviceArg) (any, error) {
				d, err := c.ask(ctx, in.Device)
				if err != nil {
					return nil, err
				}
				return d.Health(ctx)
			}),
	}
}

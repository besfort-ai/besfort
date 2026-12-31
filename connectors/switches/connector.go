// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package switches

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/besfort-ai/besfort/internal/checks"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

// Connector holds the configured switches and offers their tools.
type Connector struct {
	devices map[string]*Client
	order   []string
}

// New builds a connector for the given switches.
func New(clients ...*Client) (*Connector, error) {
	c := &Connector{devices: map[string]*Client{}}
	for _, cl := range clients {
		if c.devices[cl.name] != nil {
			return nil, fmt.Errorf("switch name %q used twice", cl.name)
		}
		c.devices[cl.name] = cl
		c.order = append(c.order, cl.name)
	}
	sort.Strings(c.order)
	return c, nil
}

// Name implements sdk.Connector.
func (c *Connector) Name() string { return "switches" }

// Devices implements [sdk.DeviceLister]. The check reads the version of the software.
func (c *Connector) Devices() []sdk.Device {
	var out []sdk.Device
	for _, name := range c.order {
		d := c.devices[name]
		note := ""
		if d.readable {
			note = unencryptedNote
		}
		out = append(out, sdk.Device{Name: name, Type: "Switch", Kind: "switch", Address: d.address, AccessNote: note, Check: func(ctx context.Context) (string, error) {
			if d.unusable != nil {
				return "", d.unusable
			}
			return d.software(ctx)
		}})
	}
	return out
}

// ask is Device for a call, whose record then names the device.
func (c *Connector) ask(ctx context.Context, name string) (*Client, error) {
	d, err := c.Device(name)
	if d != nil {
		sdk.Asks(ctx, d.Name())
	}
	return d, err
}

// Device returns the switch with this name. The name may be empty when there is only one. For an
// [Unusable] one the error says why.
func (c *Connector) Device(name string) (*Client, error) {
	if name == "" && len(c.order) == 1 {
		name = c.order[0]
	}
	switch {
	case len(c.order) == 0:
		return nil, errors.New("no switch is configured")
	case name == "":
		return nil, fmt.Errorf("several switches are configured; pass device, one of: %s", strings.Join(c.order, ", "))
	case c.devices[name] == nil:
		return nil, fmt.Errorf("unknown device %q; configured: %s", name, strings.Join(c.order, ", "))
	}
	return c.devices[name], c.devices[name].unusable
}

type deviceArg struct {
	Device string `json:"device,omitempty" jsonschema:"Name of the device, as list_devices gives it. Leave out when there is only one."`
}

type pageArgs struct {
	Device string `json:"device,omitempty" jsonschema:"Name of the device, as list_devices gives it. Leave out when there is only one."`
	Offset int    `json:"offset,omitempty" jsonschema:"Skip this many items. Default 0."`
	Limit  int    `json:"limit,omitempty" jsonschema:"Return at most this many items. Default 100, at most 500."`
}

type portArgs struct {
	Device string `json:"device,omitempty" jsonschema:"Name of the device, as list_devices gives it. Leave out when there is only one."`
	Port   string `json:"port,omitempty" jsonschema:"Only this port, by its name as list_interfaces shows it, such as 1/1/12."`
	Offset int    `json:"offset,omitempty" jsonschema:"Skip this many items. Default 0."`
	Limit  int    `json:"limit,omitempty" jsonschema:"Return at most this many items. Default 100, at most 500."`
}

type addressArgs struct {
	Device string `json:"device,omitempty" jsonschema:"Name of the device, as list_devices gives it. Leave out when there is only one."`
	Port   string `json:"port,omitempty" jsonschema:"Only this port, by its name as list_interfaces shows it, such as 1/1/12."`
	MAC    string `json:"mac,omitempty" jsonschema:"Only this hardware address, such as 00:1b:21:aa:bb:cc."`
	Offset int    `json:"offset,omitempty" jsonschema:"Skip this many items. Default 0."`
	Limit  int    `json:"limit,omitempty" jsonschema:"Return at most this many items. Default 100, at most 500."`
}

type findArgs struct {
	MAC string `json:"mac" jsonschema:"The hardware address of the device, such as 00:1b:21:aa:bb:cc."`
}

// Page is a part of a list. not_offered stands on every one, because each is read alone.
type Page[T any] struct {
	Device     string         `json:"device"`
	Support    string         `json:"support,omitempty"`
	Total      int            `json:"total"`
	Offset     int            `json:"offset"`
	Items      []T            `json:"items"`
	More       bool           `json:"more"`
	NotOffered []string       `json:"not_offered,omitempty"`
	Supplies   []*PowerSupply `json:"power_supplies,omitempty"`
}

// take puts the rows from offset on into the page.
func (p *Page[T]) take(all []T, offset, limit int) {
	if limit == 0 {
		limit = 100
	}
	start := min(offset, len(all))
	end := min(start+min(limit, 500), len(all))
	p.Total, p.Offset, p.Items, p.More = len(all), offset, append([]T{}, all[start:end]...), end < len(all)
}

var errNegative = &sdk.ArgError{Err: errors.New("offset and limit must not be negative")}

// checked finds the device and looks at the page, before the switch is asked.
func (c *Connector) checked(ctx context.Context, device string, offset, limit int) (*Client, error) {
	if offset < 0 || limit < 0 {
		return nil, errNegative
	}
	return c.ask(ctx, device)
}

// notes stands in the text of the tools, because an answer is read by an AI.
const notes = "not_offered names what the switch has no data for: it doesn't offer it, or the relay's user may not read it. Tell the user so. It is not 0 and not empty, and the same is true for a field that is missing. A field that is there and empty is empty on the switch."

// clock stands where a time does.
const clock = "The clock of a switch starts again after 497 days, and when the switch or only its SNMP service starts again. So uptime_seconds and state_for_seconds are the least it can be: say \"at least\". "

// Tools implements sdk.Connector. Every tool here is read-only.
func (c *Connector) Tools() []*sdk.Tool {
	return []*sdk.Tool{
		sdk.MustTool("get_device_status", "Device status",
			"Works for network switches. Name, description, location, uptime, and model, software and serial number of each unit. If connection_note is there, tell the user. "+clock+notes,
			sdk.Read, func(ctx context.Context, a deviceArg) (any, error) {
				d, err := c.ask(ctx, a.Device)
				if err != nil {
					return nil, err
				}
				return d.Status(ctx)
			}),
		sdk.MustTool("list_interfaces", "List interfaces",
			"Works for network switches. Ports and other interfaces with state, speed, traffic, errors and VLANs. Answers \"which ports are down?\" and \"which VLANs are on this port?\" state_for_seconds says for how long the state is the same. A port that is down for that long may have been used before. The counters count since the switch started or somebody reset them. port_vlan is the VLAN for what arrives without a tag. When there is vlans in place of untagged_vlans and tagged_vlans, the switch doesn't say which ones are tagged. "+clock+notes,
			sdk.Read, func(ctx context.Context, a portArgs) (any, error) {
				d, err := c.checked(ctx, a.Device, a.Offset, a.Limit)
				if err != nil {
					return nil, err
				}
				return d.Interfaces(ctx, a.Port, a.Offset, a.Limit)
			}),
		sdk.MustTool("list_ports_without_link", "List ports without a link",
			"Works for network switches. Answers \"which ports are free?\" as far as a switch can tell it: the ports without a link, the least used first, and how many ports have one. "+
				"Never say that a port is free. Say that it has no link: a computer that is off or a laptop that is away looks the same, and so does a spare cable to another switch. Somebody has to look at the socket or ask before it gets a new use. "+
				"had_traffic false means that nothing went through since the counters began. That is when the switch started, uptime_seconds ago or longer, or when somebody reset them, which nobody can see here. With true, something was connected before. "+
				"enabled false means that somebody switched the port off, and then a cable can be in it with a device on it. The description can say what a port is meant for. "+
				"ports_in_another_state are neither up nor down, for example \"not present\" for a slot without a module: they are not in the list. "+clock+"The same is true for no_link_for_seconds. "+notes,
			sdk.Read, func(ctx context.Context, a pageArgs) (any, error) {
				d, err := c.checked(ctx, a.Device, a.Offset, a.Limit)
				if err != nil {
					return nil, err
				}
				return d.NoLinks(ctx, a.Offset, a.Limit)
			}),
		c.badPortsTool(),
		sdk.MustTool("list_vlans", "List VLANs",
			"Works for network switches. VLANs with their names and the ports that carry them, tagged and untagged. When there is ports in place of the two, the switch doesn't say which ones are tagged. A note at a VLAN says the same for this one. "+notes,
			sdk.Read, func(ctx context.Context, a pageArgs) (any, error) {
				d, err := c.checked(ctx, a.Device, a.Offset, a.Limit)
				if err != nil {
					return nil, err
				}
				return d.VLANs(ctx, a.Offset, a.Limit)
			}),
		sdk.MustTool("list_neighbors", "List neighbors",
			"Works for network switches. Devices that say over LLDP that they are connected to a port, such as other switches, access points and phones. Many devices, such as most PCs, don't speak LLDP: list_mac_addresses finds those. What a neighbor says about itself is not checked by anybody. "+notes,
			sdk.Read, func(ctx context.Context, a portArgs) (any, error) {
				d, err := c.checked(ctx, a.Device, a.Offset, a.Limit)
				if err != nil {
					return nil, err
				}
				return d.Neighbors(ctx, a.Port, a.Offset, a.Limit)
			}),
		sdk.MustTool("list_mac_addresses", "List hardware addresses",
			"Works for network switches. The address table: which hardware address the switch saw behind which port, and in which VLAN. Answers \"what is on port 12?\" and \"on which port is this device?\" A port with many addresses usually leads to another switch. A device that was quiet for some minutes is not in the table. For a port in a port group, look at the group, too. address_table is there in place of vlans when the switch doesn't say which VLANs the address is for. When not_offered names addresses of other VLANs, devices can be missing: say so. "+notes,
			sdk.Read, func(ctx context.Context, a addressArgs) (any, error) {
				d, err := c.checked(ctx, a.Device, a.Offset, a.Limit)
				if err != nil {
					return nil, err
				}
				return d.Addresses(ctx, a.Port, a.MAC, a.Offset, a.Limit)
			}),
		sdk.MustTool("find_device_port", "Find the port of a device",
			"Works for network switches, and asks all of them at once. Where is the device with this hardware address plugged in? Gives the switch, the port and the VLAN. "+
				"answer is \"one port\", \"several ports\", \"port not known\" (the switch has the address, but not the port) or \"not seen\". With several ports, name them all and say that the switches don't show which one it is: never pick one. on_the_way has the ports that only lead to the switch where the device is. When there is a second way between switches, the device can also be at one of these, even when answer is \"one port\": say so. neighbors has at most ten names for each port, and more_neighbors is how many more there are. "+
				"other_addresses above 0, or leads_to, or a neighbor that is a switch or an access point, mean that the device may not be plugged in at this port itself, but at something behind it: say so. another_port_has_this_name means that the name doesn't say which socket it is. The kind \"the switch itself\" means that the address belongs to the switch. "+
				"It needs the hardware address. When you have only a name, look at description in list_interfaces: people often write there what is plugged in. That is only a label, so say so. "+
				"A device that was quiet for some minutes is in no table, so not seen does not mean that it is gone. When there is switches_not_read, or not_offered for a switch, the device can be there: say so. "+notes,
			sdk.Read, func(ctx context.Context, a findArgs) (any, error) {
				return c.Find(ctx, a.MAC)
			}),
		sdk.MustTool("review_switch", "Review a switch",
			"Works for network switches. Looks for ports with many broken packets, ports with half duplex, ports slower than both ends can, and whether the relay reads the switch without encryption. notes names ports that went down lately and ports with many devices. "+
				"Findings come worst first; why each matters and how to fix it stands once for each check. not_checked names what could not be looked at: tell the user. "+
				"It reads the counters of packets only once. So a high count can be months old, and a port with a low count can be losing packets now: ask list_ports_with_errors before you tell somebody to change a cable.",
			sdk.Read, func(ctx context.Context, a pageArgs) (any, error) {
				if a.Offset < 0 || a.Limit < 0 {
					return nil, errNegative
				}
				r, err := c.Review(ctx, a.Device)
				if err != nil {
					return nil, err
				}
				var p Page[checks.Finding]
				p.take(r.Findings, a.Offset, a.Limit)
				r.Findings, r.Offset, r.More = p.Items, p.Offset, p.More
				if fingerprint := sdk.Fingerprint(ctx); fingerprint != nil {
					r.Findings = checks.WithObjects(ctx, r.Device, r.Findings, fingerprint)
				}
				return r, nil
			}),
		sdk.MustTool("list_power_ports", "List ports with power over Ethernet",
			"Works for network switches. Ports with power over Ethernet: whether they are on, whether they give power to a device now, and its power class. power_supplies says how much each unit has and how much is used. The standard numbers these ports by unit and port, and doesn't say which interface each one is. The numbers are usually those on the front of the switch. "+notes,
			sdk.Read, func(ctx context.Context, a pageArgs) (any, error) {
				d, err := c.checked(ctx, a.Device, a.Offset, a.Limit)
				if err != nil {
					return nil, err
				}
				return d.Power(ctx, a.Offset, a.Limit)
			}),
	}
}

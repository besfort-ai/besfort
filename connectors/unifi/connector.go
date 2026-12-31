// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package unifi

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/besfort-ai/besfort/internal/devicetls"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

// Connector holds the configured consoles and offers their tools.
type Connector struct{ clients []*Client }

// New builds a connector for the given consoles.
func New(clients ...*Client) (*Connector, error) {
	seen := map[string]bool{}
	for _, c := range clients {
		if seen[c.name] {
			return nil, fmt.Errorf("UniFi: device name %q used twice", c.name)
		}
		seen[c.name] = true
	}
	return &Connector{clients}, nil
}

// Name implements sdk.Connector.
func (c *Connector) Name() string { return "unifi" }

// ask begins a call to a console. The record of the call then names it.
func (c *Connector) ask(ctx context.Context, name string) (*session, error) {
	var names []string
	for _, cl := range c.clients {
		if cl.name == name || name == "" && len(c.clients) == 1 {
			sdk.Asks(ctx, cl.name)
			return &session{Client: cl}, cl.unusable
		}
		names = append(names, cl.name)
	}
	return nil, fmt.Errorf("pass device, one of the configured UniFi consoles: %s", strings.Join(names, ", "))
}

// Status reads the version, and how the devices of one site or of all are.
func (c *Connector) Status(ctx context.Context, device, site string) (*Status, error) {
	cl, err := c.ask(ctx, device)
	if err != nil {
		return nil, err
	}
	return cl.status(ctx, site)
}

// Try reads the version, the sites and the devices of the first one, and says how many sites there are. The note is about
// the certificate, when it ends soon.
func (c *Connector) Try(ctx context.Context, device string) (version string, sites int, note string, err error) {
	cl, err := c.ask(ctx, device)
	if err != nil {
		return "", 0, "", err
	}
	looking, shown := devicetls.Look(ctx)
	if version, err = cl.version(looking); err != nil {
		return "", 0, "", err
	}
	all, err := list[site](ctx, cl, "sites")
	if err == nil && len(all) > 0 {
		_, err = list[deviceRow](ctx, cl, "sites/"+all[0].ID+"/devices")
	}
	return version, len(all), strings.TrimSpace(noteOf(version) + " " + shown.Certificate(time.Now(), cl.pinned).CertificateNote), err
}

// Version reads the version and nothing else.
func (c *Connector) Version(ctx context.Context, device string) (string, error) {
	cl, err := c.ask(ctx, device)
	if err != nil {
		return "", err
	}
	return cl.version(ctx)
}

// Devices implements [sdk.DeviceLister].
func (c *Connector) Devices() []sdk.Device {
	var out []sdk.Device
	for _, cl := range c.clients {
		out = append(out, sdk.Device{Name: cl.name, Type: "UniFi", Kind: "WiFi and network controller", Address: cl.host, Hide: cl.hide, Check: func(ctx context.Context) (string, error) {
			if cl.unusable != nil {
				return "", cl.unusable
			}
			return (&session{Client: cl}).version(ctx)
		}, Ends: func(ctx context.Context) (sdk.End, error) {
			if cl.unusable != nil {
				return sdk.End{}, cl.unusable
			}
			looking, shown := devicetls.Look(ctx)
			_, err := (&session{Client: cl}).version(looking)
			if err != nil {
				return sdk.End{}, err
			}
			return shown.Certificate(time.Now(), cl.pinned).End(), nil
		}})
	}
	return out
}

// SiteArgs are the arguments every tool has.
type SiteArgs struct {
	Device string `json:"device,omitempty" jsonschema:"Name of the device, as list_devices gives it. Leave out when there is only one."`
	Site   string `json:"site,omitempty" jsonschema:"Only this site of the console, by its name. Leave out for all of them."`
}

// PageArgs are the arguments every list has.
type PageArgs struct {
	SiteArgs
	Offset int `json:"offset,omitempty" jsonschema:"Skip this many items. Default 0."`
	Limit  int `json:"limit,omitempty" jsonschema:"Return at most this many items. Default 100, at most 500."`
}

// Page is a part of a longer list.
type Page[T any] struct {
	Device string   `json:"device"`
	Total  int      `json:"total"`
	Offset int      `json:"offset"`
	Items  []T      `json:"items"`
	More   bool     `json:"more"`
	Notes  []string `json:"notes,omitempty"`
	// VersionNote says that the relay doesn't know the version.
	VersionNote string `json:"version_note,omitempty"`
}

var errNegative = &sdk.ArgError{Err: errors.New("offset and limit must not be negative")}

// part says which entries of a list with n of them go out.
func part(n, offset, limit int) (from, to int) {
	from = min(offset, n)
	return from, min(from+min(cmp.Or(limit, 100), 500), n)
}

// page returns the part of a list that was asked for.
func page[T any](ctx context.Context, c *Connector, a PageArgs, read func(*session) ([]T, error)) (*Page[T], error) {
	if a.Offset < 0 || a.Limit < 0 {
		return nil, errNegative
	}
	cl, err := c.ask(ctx, a.Device)
	if err != nil {
		return nil, err
	}
	version, err := cl.version(ctx) // an older one lacks some lists
	if err != nil {
		return nil, err
	}
	all, err := read(cl)
	if err != nil {
		return nil, err
	}
	from, to := part(len(all), a.Offset, a.Limit)
	return &Page[T]{Device: cl.name, Total: len(all), Offset: a.Offset, Items: all[from:to], More: to < len(all), VersionNote: noteOf(version)}, nil
}

const (
	forUniFi = "Works for UniFi. "
	siteHint = " site is there when the console has more than one."
)

// Tools implements sdk.Connector. Every tool here is read-only.
func (c *Connector) Tools() []*sdk.Tool {
	return []*sdk.Tool{
		sdk.MustTool("get_device_status", "Device status",
			forUniFi+"Version of the UniFi Network application, how many access points, switches and gateways each site has, how many of them are online, and for how many there is newer firmware. not_online has the others with their state. "+devicetls.ForTools,
			sdk.Read, func(ctx context.Context, a SiteArgs) (any, error) { return c.Status(ctx, a.Device, a.Site) }),
		sdk.MustTool("list_network_devices", "List network devices",
			forUniFi+"Access points, switches and gateways that UniFi manages, with model, state, address and firmware. newer_firmware_available means that UniFi offers a newer one. not_supported means that UniFi says it doesn't support the device, and then newer_firmware_available may say nothing."+siteHint,
			sdk.Read, func(ctx context.Context, a PageArgs) (any, error) {
				return page(ctx, c, a, func(cl *session) ([]Device, error) { return cl.devices(ctx, a.Site) })
			}),
		c.clientsTool(),
		sdk.MustTool("list_vlans", "List VLANs",
			forUniFi+"The networks with their VLAN numbers. managed_by says who gives out addresses and routes there: the gateway, a switch, or nobody in UniFi, which means that another device does it or nobody. \"a gateway, none from UniFi is in the list\" means that UniFi names a gateway but has none: then it is probably another maker's. UniFi doesn't say here which ports carry a VLAN."+siteHint,
			sdk.Read, func(ctx context.Context, a PageArgs) (any, error) {
				return page(ctx, c, a, func(cl *session) ([]VLAN, error) { return cl.vlans(ctx, a.Site) })
			}),
		c.wifiTool(),
		c.reviewTool(),
	}
}

// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package activedirectory

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/besfort-ai/besfort/internal/devicetls"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

// Connector holds the configured domains and offers their tools.
type Connector struct {
	clients []*Client
	now     func() time.Time
}

// New builds a connector for the given domains.
func New(clients ...*Client) (*Connector, error) {
	seen := map[string]bool{}
	for _, c := range clients {
		if seen[c.Name()] {
			return nil, fmt.Errorf("%s: name %q used twice", product, c.Name())
		}
		seen[c.Name()] = true
	}
	return &Connector{clients: clients, now: func() time.Time { return time.Now().UTC() }}, nil
}

// Name implements sdk.Connector.
func (c *Connector) Name() string { return "activedirectory" }

func (c *Connector) client(name string) (*Client, error) {
	var names []string
	for _, cl := range c.clients {
		if cl.Name() == name || name == "" && len(c.clients) == 1 {
			return cl, nil
		}
		names = append(names, cl.Name())
	}
	if name != "" {
		return nil, fmt.Errorf("unknown device %q; configured: %s", name, strings.Join(names, ", "))
	}
	return nil, fmt.Errorf("pass device, one of the configured domains: %s", strings.Join(names, ", "))
}

// DeviceArg is the argument of a tool that needs no other.
type DeviceArg struct {
	Device string `json:"device,omitempty" jsonschema:"Name of the domain, as list_devices gives it. Leave out when there is only one."`
}

// with runs f in a signed-in session.
func with[T any](ctx context.Context, c *Connector, device string, f func(*session) (T, error)) (T, error) {
	var none T
	cl, err := c.client(device)
	if err != nil {
		return none, err
	}
	sdk.Asks(ctx, cl.Name())
	if cl.unusable != nil {
		return none, cl.unusable
	}
	s, end, err := cl.open(ctx)
	if err != nil {
		return none, err
	}
	defer end()
	s.now = c.now()
	return f(s)
}

// forDirectories starts the description of every tool here.
const forDirectories = "Works for Active Directory. "

// Overview reads the domain with its password rules.
func (c *Connector) Overview(ctx context.Context, device string) (*Domain, error) {
	return with(ctx, c, device, (*session).domain)
}

// Tools implements sdk.Connector. Every tool here is read-only.
func (c *Connector) Tools() []*sdk.Tool {
	return append([]*sdk.Tool{
		sdk.MustTool("get_directory_domain", "Active Directory domain and password rules",
			forDirectories+"Shows a domain: its name, functional level and the password and lockout rules for everybody. "+devicetls.ForTools,
			sdk.Read, func(ctx context.Context, a DeviceArg) (any, error) { return c.Overview(ctx, a.Device) }),
	}, c.lists()...)
}

// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package entra

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/besfort-ai/relay/internal/microsoft"
	"github.com/besfort-ai/relay/pkg/sdk"
)

// Connector holds the configured directories and offers their tools.
type Connector struct{ clients []*Client }

// New builds a connector for the given directories.
func New(clients ...*Client) (*Connector, error) {
	seen := map[string]bool{}
	for _, c := range clients {
		if seen[c.name] {
			return nil, fmt.Errorf("entra: device name %q used twice", c.name)
		}
		seen[c.name] = true
	}
	return &Connector{clients}, nil
}

// Name implements sdk.Connector.
func (c *Connector) Name() string { return "entra" }

// client is the directory a call is for. The record of the call then names it.
func (c *Connector) client(ctx context.Context, name string) (*Client, error) {
	var names []string
	for _, cl := range c.clients {
		if cl.name == name || name == "" && len(c.clients) == 1 {
			sdk.Asks(ctx, cl.name)
			return cl, cl.Why()
		}
		names = append(names, cl.name)
	}
	return nil, fmt.Errorf("pass device, one of the configured directories: %s", strings.Join(names, ", "))
}

// Status signs in and says what the relay knows from that.
func (c *Connector) Status(ctx context.Context, device string) (*Status, error) {
	cl, err := c.client(ctx, device)
	if err != nil {
		return nil, err
	}
	return cl.status(ctx)
}

// Devices implements [sdk.DeviceLister]. The address is the ID of the directory, because the hosts are the same for all.
func (c *Connector) Devices() []sdk.Device {
	var out []sdk.Device
	for _, cl := range c.clients {
		out = append(out, sdk.Device{Name: cl.name, Type: "Microsoft Entra ID", Address: cl.Directory(), Hide: cl.hide, Check: func(ctx context.Context) (string, error) {
			if cl.Why() != nil {
				return "", cl.Why()
			}
			_, err := cl.SignedIn(ctx, nil)
			return "", err
		}, Note: func(string) string { return cl.Seen().note() }, Ends: func(context.Context) (sdk.End, error) {
			if cl.Why() != nil {
				return sdk.End{}, cl.Why()
			}
			return cl.end(), nil // the relay has this certificate itself, so it asks nobody
		}})
	}
	return out
}

// DeviceArg is the argument every tool has.
type DeviceArg struct {
	Device string `json:"device,omitempty" jsonschema:"Name of the device, as list_devices gives it. Leave out when there is only one."`
}

// About is in every answer about a directory.
type About struct {
	Device string `json:"device"`
	// RightsNote is there when the relay couldn't see what its app may do.
	RightsNote string `json:"rights_note,omitempty"`
}

func (c *Client) about(s *microsoft.Session[*rights]) About { return About{c.name, s.Rights.note()} }

// Status is what the relay knows from the sign-in.
type Status struct {
	About
	SignedInAt string `json:"signed_in_at"`
	// Permissions has the ones that the relay has a use for, each with yes, missing or not known.
	Permissions map[string]string `json:"permissions"`
	// AdminRoles says in words what the token tells about them.
	AdminRoles      string   `json:"admin_roles"`
	CertificateEnds string   `json:"certificate_ends"`
	Notes           []string `json:"notes,omitempty"`
}

// warnBefore is how long before its end the relay warns about the certificate.
const warnBefore = 30 * 24 * time.Hour

// end is when the certificate of the relay ends, with a note from 30 days before.
func (c *Client) end() sdk.End {
	out := sdk.End{Day: c.CertificateEnds().UTC().Format(time.DateOnly)}
	switch left := c.CertificateEnds().Sub(c.Now()); {
	case left < 0:
		out.Note = fmt.Sprintf("The certificate of the relay ended on %s. The relay can't sign in any more, so it needs a new one.", out.Day)
	case left <= warnBefore:
		out.Note = fmt.Sprintf("The certificate of the relay ends on %s, in %d days. After that the relay can't sign in, so it needs a new one before.", out.Day, int(left/(24*time.Hour)))
	}
	return out
}

func (c *Client) status(ctx context.Context) (*Status, error) {
	s, err := c.SignedIn(ctx, nil)
	if err != nil {
		return nil, err
	}
	out := &Status{About: c.about(s), SignedInAt: s.At.UTC().Format(time.RFC3339), Permissions: map[string]string{}, AdminRoles: s.Rights.admins, CertificateEnds: c.end().Day}
	for _, name := range needed {
		switch {
		case slices.Contains(s.Rights.has, name):
			out.Permissions[name] = "yes"
		case s.Rights.unread && !s.Rights.none:
			out.Permissions[name] = "not known"
		default:
			out.Permissions[name] = "missing"
		}
	}
	if s.Rights.none {
		out.Notes = append(out.Notes, "Microsoft's token names no permission for the app of the relay. If nobody has given it one yet, that is all right: to sign in, the relay needs none. For users it needs User.Read.All, for groups GroupMember.Read.All, for the members of a group both, and for the admin roles RoleManagement.Read.Directory. An administrator can add one in Microsoft's portal, as an application permission, and has to give consent to it.")
	}
	if note := c.end().Note; note != "" {
		out.Notes = append(out.Notes, note)
	}
	if wrong := s.WrongClock(); wrong != "" {
		out.Notes = append(out.Notes, wrong+". With a larger difference, Microsoft can refuse the sign-in.")
	}
	return out, nil
}

// Tools implements sdk.Connector. Every tool here is read-only.
func (c *Connector) Tools() []*sdk.Tool {
	return append([]*sdk.Tool{
		sdk.MustTool("get_device_status", "Device status",
			forEntra+"Whether the relay can sign in to the directory, which of the permissions that it has a use for its app has there, and when its certificate ends. "+
				"signed_in_at is the time of the last sign-in. The relay signs in about once an hour, so it can take so long until a change in Microsoft's portal shows here. "+
				"With rights_note, the relay couldn't see what its app may do. admin_roles is about this app only, and no proof that it has none. It says nothing about users and groups: the tools list_entra_users, list_entra_groups and get_entra_group_members do. Who has an admin role is a question for list_entra_admins, and that needs the permission RoleManagement.Read.Directory. Nothing here says whether Microsoft 365 works.",
			sdk.Read, func(ctx context.Context, a DeviceArg) (any, error) { return c.Status(ctx, a.Device) }),
	}, append(c.people(), c.roles()...)...)
}

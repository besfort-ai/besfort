// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package azure

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/besfort-ai/besfort/internal/microsoft"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

const (
	// mostSubscriptions is for how many the relay looks at the roles in one call. Each of them takes two questions or more, and
	// from 250 in a short time on, Microsoft can refuse them.
	mostSubscriptions = 100
	mostRoles         = 5000 // in one subscription
	notKnown          = "not known"
)

// Connector holds the configured apps and offers their tools.
type Connector struct{ clients []*Client }

// New builds a connector for the given apps.
func New(clients ...*Client) (*Connector, error) {
	seen := map[string]bool{}
	for _, c := range clients {
		if seen[c.name] {
			return nil, fmt.Errorf("azure: device name %q used twice", c.name)
		}
		seen[c.name] = true
	}
	return &Connector{clients}, nil
}

// Name implements sdk.Connector.
func (c *Connector) Name() string { return "azure" }

// client is the one a call is for. The record of the call then names it.
func (c *Connector) client(ctx context.Context, name string) (*Client, error) {
	var names []string
	for _, cl := range c.clients {
		if cl.name == name || name == "" && len(c.clients) == 1 {
			sdk.Asks(ctx, cl.name)
			cl.Begin(ctx)
			return cl, cl.Why()
		}
		names = append(names, cl.name)
	}
	return nil, fmt.Errorf("pass device, one of the configured Azure devices: %s", strings.Join(names, ", "))
}

// Devices implements [sdk.DeviceLister]. The address is the ID of the directory, because the hosts are the same for all.
func (c *Connector) Devices() []sdk.Device {
	var out []sdk.Device
	for _, cl := range c.clients {
		out = append(out, sdk.Device{Name: cl.name, Type: "Microsoft Azure", Kind: "cloud firewall", Address: cl.Directory(), Hide: cl.hide, Check: func(ctx context.Context) (string, error) {
			if cl.Why() != nil {
				return "", cl.Why()
			}
			_, err := cl.SignedIn(ctx, nil)
			return "", err
		}, Note: func(string) string { return cl.Seen().note() }, Ends: func(context.Context) (sdk.End, error) {
			if cl.Why() != nil {
				return sdk.End{}, cl.Why()
			}
			return cl.End(), nil // the relay has this certificate itself, so it asks nobody
		}})
	}
	return out
}

// DeviceArg is the argument every tool has.
type DeviceArg struct {
	Device string `json:"device,omitempty" jsonschema:"Name of the device, as list_devices gives it. Leave out when there is only one."`
}

// Status is what the relay knows from the sign-in, the list of subscriptions and the roles of its app.
type Status struct {
	Device string `json:"device"`
	// RightsNote says what the relay can't see of the rights of its app.
	RightsNote      string         `json:"rights_note"`
	SignedInAt      string         `json:"signed_in_at"`
	CertificateEnds string         `json:"certificate_ends"`
	Subscriptions   []Subscription `json:"subscriptions"`
	Notes           []string       `json:"notes"`
}

// Subscription is one that the app of the relay can see.
type Subscription struct {
	ID    string `json:"id"`
	Name  string `json:"name,omitempty"`
	State string `json:"state"`
	// Used is whether the relay may use the subscription, and Reason why not.
	Used   bool   `json:"relay_may_use"`
	Reason string `json:"reason,omitempty"`
	Note   string `json:"note,omitempty"`
}

// subscription is one as Microsoft sends it.
type subscription struct {
	ID     string `json:"subscriptionId"`
	Name   string `json:"displayName"`
	State  string `json:"state"`
	Tenant string `json:"tenantId"`
}

// id is empty for something that isn't an ID, because it gets into an address.
func (s subscription) id() string { return idRE.FindString(s.ID) }

var states = []string{"Enabled", "Warned", "PastDue", "Disabled", "Deleted"}

// Status signs in, and looks at the subscriptions and at what the app of the relay may do in each of them.
func (c *Connector) Status(ctx context.Context, device string) (*Status, error) {
	cl, err := c.client(ctx, device)
	if err != nil {
		return nil, err
	}
	all, token, err := (&question{c: cl}).subscriptions(ctx)
	if err != nil {
		return nil, err
	}
	out := &Status{Device: cl.name, RightsNote: token.note(), CertificateEnds: cl.CertificateEnds().UTC().Format("2006-01-02"), Subscriptions: all}
	if len(all) == 0 {
		out.Notes = append(out.Notes, noSubscription)
	}
	session, err := cl.SignedIn(ctx, nil)
	if err != nil {
		return nil, err
	}
	out.SignedInAt = session.At.UTC().Format(time.RFC3339)
	if ends := cl.End(); ends.Note != "" {
		out.Notes = append(out.Notes, ends.Note)
	}
	if wrong := session.WrongClock(); wrong != "" {
		out.Notes = append(out.Notes, wrong+". With a larger difference, Microsoft can refuse the sign-in.")
	}
	out.Notes = append(out.Notes, onlyWithRole)
	return out, nil
}

// onlyWithRole stands in every answer and in the check, because the relay can't know whether there are others.
const onlyWithRole = "Only subscriptions in which the app has a role are in here. So one can be missing."

const noSubscription = "Microsoft lists no subscription for the app of the relay. That doesn't prove that there is none. The app needs the role Reader in each subscription that the relay should see."

// subscriptions are all that the app can see, by their IDs, and whether the relay may use each of them.
func (q *question) subscriptions(ctx context.Context) ([]Subscription, *rights, error) {
	all, token, err := list[subscription](ctx, q, subscriptionsPath, url.Values{versionField: {subscriptionsVersion}}, mostSubscriptions)
	if err != nil {
		return nil, nil, err
	}
	out := []Subscription{}
	for _, one := range all {
		s := Subscription{ID: strings.ToLower(one.ID), Name: one.Name, State: notKnown}
		if slices.Contains(states, one.State) {
			s.State = one.State
		}
		if s.Reason, s.Note, err = q.mayUse(ctx, token.app, one); err != nil {
			return nil, nil, err
		}
		s.Used = s.Reason == ""
		out = append(out, s)
	}
	slices.SortFunc(out, func(a, b Subscription) int { return strings.Compare(a.ID, b.ID) })
	return out, token, nil
}

// mayUse says why the relay doesn't use a subscription, or nothing when it does. An error is one that says nothing about
// this subscription, for example when Microsoft is busy. Another try can help then.
func (q *question) mayUse(ctx context.Context, app string, s subscription) (reason, note string, err error) {
	switch {
	case app == "":
		return "The relay doesn't know which object ID its app has, so it can't ask for the roles of the app. See rights_note.", "", nil
	case !strings.EqualFold(s.Tenant, q.c.Directory()):
		// Azure Lighthouse shows subscriptions of others, and Microsoft's list leaves out the roles for them.
		return "Microsoft doesn't say that the subscription belongs to the directory of this device. In another directory, the relay can't see all roles of its app.", "", nil
	}
	all, err := q.roles(ctx, app, strings.ToLower(s.ID))
	switch {
	case err == nil:
		reason, note = judge(all)
		return reason, note, nil
	case !q.stays(ctx, err):
		return "", "", err
	}
	return "The relay couldn't read the whole list of the roles that its app has there, so it doesn't know whether the app may do more than read. " + err.Error(), "", nil
}

// stays reports whether an error is about one subscription, and another try doesn't help.
func (q *question) stays(ctx context.Context, err error) bool {
	return ctx.Err() == nil && q.read <= maxList && (refused(err) || errors.Is(err, microsoft.ErrIncomplete))
}

// refused reports whether Microsoft refuses a list, and another try doesn't help.
func refused(err error) bool {
	var no microsoft.SaysNo
	return errors.As(err, &no) && no.Status >= 400 && no.Status < 500 && no.Status != http.StatusUnauthorized && no.Status != http.StatusRequestTimeout && no.Status != http.StatusTooManyRequests
}

// Tools implements sdk.Connector. Every tool here is read-only.
func (c *Connector) Tools() []*sdk.Tool {
	return []*sdk.Tool{
		sdk.MustTool("get_device_status", "Device status",
			"Works for Microsoft Azure. Which subscriptions the app of the relay can see, whether the relay may use each of them, and when the certificate of the relay ends. "+
				"The relay uses a subscription only when all roles that it finds for its app there can only read. When relay_may_use is false, reason says why. rights_note says what the relay can't see of the rights of its app. "+
				"state is Microsoft's word for the subscription, such as Enabled or Disabled. Subscriptions in which the app has no role can be missing. signed_in_at is the time of the last sign-in. Nothing here says whether Azure or something in a subscription works.",
			sdk.Read, func(ctx context.Context, a DeviceArg) (any, error) { return c.Status(ctx, a.Device) }),
		sdk.MustTool("list_firewall_rules", "List firewall rules",
			"Works for Microsoft Azure. The rules of the network security groups in each subscription that the relay may use, in the order in which Azure looks at them: by group, inbound before outbound, the lowest priority number first. In a group, the first rule that fits decides. "+
				"A group counts where it hangs: on subnets, on network cards, or on both. For traffic that comes in, Azure looks at the group of the subnet first, then at the one of the network card. For traffic that goes out, it is the other way round. When both have a group, both have to allow the traffic. "+
				"default_rule marks the rules that Azure made itself. "+
				"In sources and destinations, * is every address, and a word such as Internet, VirtualNetwork or Storage is a service tag, a list of addresses that Microsoft keeps. A text that begins with /subscriptions/ is the ID of an application security group, a group of network cards. "+
				"notes, at a rule or a group, say what is odd or not known there: pass them on. The text that somebody wrote about a rule in Azure, its description, is left out. subscriptions says of which ones the rules are missing here, and why. groups are those of the rules in this part of the list. "+
				"This tool doesn't say what really passed, or which subnets and network cards have no group. It has no names of virtual machines: list_public_addresses names those with a public address, and their groups. It doesn't read the rules of Azure Virtual Network Manager, which come before these, or the rules of an Azure Firewall.",
			sdk.Read, func(ctx context.Context, a RuleArgs) (any, error) { return c.Rules(ctx, a) }),
		sdk.MustTool("list_public_addresses", "List public addresses",
			"Works for Microsoft Azure. The public IP addresses in each subscription that the relay may use, what uses each of them, and which network security groups stand in front of it. "+
				"For a network card, machine is the virtual machine that has the card, and security_groups are the groups of its subnet and of the card itself. inbound says in a sentence what that means for traffic from the internet. Ask list_firewall_rules for the rules of a group. "+
				"For everything else, such as a load balancer, the relay doesn't know what gets in, and inbound says so. "+
				"notes say what is odd or not known: pass them on. subscriptions says of which ones the addresses are missing here, and why. "+
				"This tool doesn't try to reach an address. So this list is not everything that can be reached from the internet: machines behind a load balancer are not named, and the addresses of single machines in a scale set may be missing. It doesn't read the rules of Azure Virtual Network Manager, which come before those of the groups.",
			sdk.Read, func(ctx context.Context, a AddressArgs) (any, error) { return c.Addresses(ctx, a) }),
		sdk.MustTool("find_deciding_rule", "Which rule decides?",
			"Works for Microsoft Azure. Says whether the network security groups let certain traffic through: from one IP address to another, to one port. Use it for questions such as whether somebody on the internet can reach a machine with remote desktop, and why not. "+
				"One of the two addresses must be that of a machine in Azure, private or public: list_public_addresses has the public ones. For somebody on the internet, pass a public address. "+
				"result is Allow, Deny or not known. security_groups are the groups on the way, each with the rule that decides there. All of them have to allow it. may_come_first are rules that decide before it if they fit: unsure names what nobody can tell from here. "+
				"nearly are rules that fit in all but one thing, or that would fit if they came first. Pass on what decision_note says.",
			sdk.Read, func(ctx context.Context, a TrafficArgs) (any, error) { return c.Decide(ctx, a) }),
		sdk.MustTool("review_firewall", "Review a firewall",
			"Works for Microsoft Azure. Reviews the rules of the network security groups in each subscription that the relay may use: inbound rules that let everything in or open a risky service to the internet, and rules that never apply. "+
				"It looks at each group by itself. So when a subnet and a network card both have one, a rule can be a finding although the other group keeps the traffic out. "+
				"Findings come worst first; why each matters and how to fix it stands once for each check. When there are many, ask for one check at a time with check: total, findings, checks and not_checked are only about that one then, and the counts still about all. not_checked names what could not be judged: tell the user. "+
				"This tool doesn't say which subnets and network cards have no group. It doesn't read the rules of Azure Virtual Network Manager, which come before these, or the rules of an Azure Firewall.",
			sdk.Read, func(ctx context.Context, a ReviewArgs) (any, error) { return c.reviewed(ctx, a) }),
	}
}

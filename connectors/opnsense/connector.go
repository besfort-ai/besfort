// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/besfort-ai/besfort/internal/anysetting"
	"github.com/besfort-ai/besfort/internal/checks"
	"github.com/besfort-ai/besfort/internal/devicetls"
	"github.com/besfort-ai/besfort/internal/guard"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

// Connector holds the configured firewalls and offers their tools.
type Connector struct{ clients []*Client }

// New builds a connector for the given firewalls.
func New(clients ...*Client) (*Connector, error) {
	seen := map[string]bool{}
	for _, c := range clients {
		if seen[c.name] {
			return nil, fmt.Errorf("OPNsense: device name %q used twice", c.name)
		}
		seen[c.name] = true
	}
	return &Connector{clients}, nil
}

// Name implements sdk.Connector.
func (c *Connector) Name() string { return "opnsense" }

// client is the firewall a call is for. The record of the call then names it.
func (c *Connector) client(ctx context.Context, name string) (*Client, error) {
	var names []string
	for _, cl := range c.clients {
		if cl.name == name || name == "" && len(c.clients) == 1 {
			sdk.Asks(ctx, cl.name)
			return cl, cl.unusable
		}
		names = append(names, cl.name)
	}
	if name != "" {
		return nil, fmt.Errorf("unknown device %q; configured: %s", name, strings.Join(names, ", "))
	}
	return nil, fmt.Errorf("pass device, one of the configured OPNsense firewalls: %s", strings.Join(names, ", "))
}

// Status reads the version and the gateways.
func (c *Connector) Status(ctx context.Context, device string) (*Status, error) {
	cl, err := c.client(ctx, device)
	if err != nil {
		return nil, err
	}
	return cl.status(ctx)
}

// Devices implements [sdk.DeviceLister].
func (c *Connector) Devices() []sdk.Device {
	var out []sdk.Device
	for _, cl := range c.clients {
		out = append(out, sdk.Device{Name: cl.name, Type: "OPNsense", Kind: "firewall", Address: cl.host, Check: func(ctx context.Context) (string, error) {
			if cl.unusable != nil {
				return "", cl.unusable
			}
			st, err := cl.version(ctx)
			if err != nil || st.unread {
				return "", err
			}
			return st.Version, nil
		}, Ends: func(ctx context.Context) (sdk.End, error) {
			if cl.unusable != nil {
				return sdk.End{}, cl.unusable
			}
			st, err := cl.version(ctx)
			if err != nil {
				return sdk.End{}, err
			}
			return st.End(), nil
		}})
	}
	return out
}

// DeviceArg is the argument every tool has.
type DeviceArg struct {
	Device string `json:"device,omitempty" jsonschema:"Name of the device, as list_devices gives it. Leave out when there is only one."`
}

// PageArgs are the arguments every list has.
type PageArgs struct {
	DeviceArg
	Offset int `json:"offset,omitempty" jsonschema:"Skip this many items. Default 0."`
	Limit  int `json:"limit,omitempty" jsonschema:"Return at most this many items. Default 100, at most 500."`
}

// ReviewArgs says which findings of the review are in the answer.
type ReviewArgs struct {
	DeviceArg
	Offset int    `json:"offset,omitempty" jsonschema:"Skip this many findings. Default 0."`
	Limit  int    `json:"limit,omitempty" jsonschema:"Return at most this many findings. Default 100, at most 200."`
	Check  string `json:"check,omitempty" jsonschema:"Only the findings of this check, by its id, such as FGT-006 on a FortiGate or OPN-004 on an OPNsense, both for rules that never apply. The error for an unknown id names all of them."`
}

// RuleArgs filter the rules. All filters apply together.
type RuleArgs struct {
	DeviceArg
	Offset    int    `json:"offset,omitempty" jsonschema:"Skip this many rules. Default 0."`
	Limit     int    `json:"limit,omitempty" jsonschema:"Return at most this many rules. Default 100, at most 500."`
	Interface string `json:"interface,omitempty" jsonschema:"Only rules that can be for this interface, by its name, such as LAN, or IPsec, OpenVPN or WireGuard for a VPN without one. Rules for all interfaces and for groups that somebody made are always included."`
	Automatic bool   `json:"with_automatic,omitempty" jsonschema:"Also the rules that OPNsense makes itself. Default false."`
}

// AliasArgs filter the aliases.
type AliasArgs struct {
	PageArgs
	Name string `json:"name,omitempty" jsonschema:"Only aliases with this text in the name, upper or lower case. A name that the relay hides can't be found."`
}

// Page is a part of a longer list.
type Page[T any] struct {
	Device      string   `json:"device"`
	Total       int      `json:"total"`
	Offset      int      `json:"offset"`
	Items       []T      `json:"items"`
	More        bool     `json:"more"`
	VersionNote string   `json:"version_note,omitempty"` // the relay is made for another version
	Notes       []string `json:"notes,omitempty"`        // what is not in the list
}

var errNegative = &sdk.ArgError{Err: errors.New("offset and limit must not be negative")}

// page returns the part of a list that was asked for.
func page[T any](ctx context.Context, c *Connector, a PageArgs, read func(*Client) ([]T, []string, error)) (any, error) {
	if a.Offset < 0 || a.Limit < 0 {
		return nil, errNegative
	}
	cl, err := c.client(ctx, a.Device)
	if err != nil {
		return nil, err
	}
	st, err := cl.version(ctx) // an older one could leave something out, or mean something else
	if err != nil {
		return nil, err
	}
	all, notes, err := read(cl)
	if err != nil {
		return nil, err
	}
	from, to := part(a.Offset, a.Limit, 500, len(all))
	return &Page[T]{Device: cl.name, Total: len(all), Offset: a.Offset, Items: all[from:to], More: to < len(all), VersionNote: st.VersionNote, Notes: notes}, nil
}

// part says which items of a list are in the answer.
func part(offset, limit, most, total int) (from, to int) {
	if limit == 0 {
		limit = 100
	}
	from = min(offset, total)
	return from, min(from+min(limit, most), total)
}

// OldRules is what OPNsense doesn't tell about rules in the old form.
const OldRules = "Rules in the old form that are switched off are missing here, because OPNsense does not send them. One whose schedule was not active when the rules were last loaded can be missing, too. " +
	"OPNsense does not say when a rule in the old form is only for one VLAN priority."

// Forwards is a way in that no rule shows.
const Forwards = "A port forward that is set to Pass lets traffic in without a rule, so it is missing here. list_nat_rules has the port forwards."

// OnlyForwards is what the list of port forwards leaves out.
const OnlyForwards = "Only port forwards are in this list (in OPNsense: Firewall, NAT, Destination NAT). One-to-one NAT, the translation of traffic that goes out, and ports that programs open over UPnP are not read. With NAT reflection, a port forward also works from inside, which this list does not show."

const forOPNsense = "Works for OPNsense. "

// Tools implements sdk.Connector. Every tool here is read-only.
func (c *Connector) Tools() []*sdk.Tool {
	return append([]*sdk.Tool{
		sdk.MustTool("get_device_status", "Device status",
			forOPNsense+"Name and version, and the gateways with loss and delay. Status not watched means that OPNsense does not test this gateway. Gateways that are switched off are missing. When the gateways could not be read, the note says why. If version_note is there, tell the user what it says. "+devicetls.ForTools,
			sdk.Read, func(ctx context.Context, a DeviceArg) (any, error) { return c.Status(ctx, a.Device) }),
		sdk.MustTool("list_interfaces", "List interfaces",
			forOPNsense+"Interfaces with addresses, VLAN and state. default_route marks the one that leads to the internet. more_addresses has further ones, such as virtual addresses that two firewalls share. An interface whose device is gone, such as a network card that was taken out, is missing.",
			sdk.Read, func(ctx context.Context, a PageArgs) (any, error) {
				return page(ctx, c, a, func(cl *Client) ([]Network, []string, error) {
					all, err := cl.networks(ctx)
					return all, nil, err
				})
			}),
		sdk.MustTool("list_firewall_rules", "List firewall rules",
			forOPNsense+"Rules in the order in which the firewall looks at them: for all or several interfaces first, then for groups, then for one interface. "+
				"A rule with quick decides at once. Without quick, the last rule that fits decides, and only when no rule with quick fits. Traffic that no rule allows is blocked, except through a port forward that is set to Pass: see list_nat_rules. "+
				"In sources and destinations, a name such as lan or opt1 is the network of the interface with this id, and lanip its address: list_interfaces has the ids. "+
				"packets can be 5 minutes old. It counts since the rules were last loaded, or longer when OPNsense is set to keep the counters; when it is missing, it is not known. "+
				"Rules in the new form are the saved ones, also with changes that nobody has applied yet. Those in the old form and OPNsense's own can be as they were when the rules were last loaded.",
			sdk.Read, func(ctx context.Context, a RuleArgs) (any, error) {
				return page(ctx, c, PageArgs{a.DeviceArg, a.Offset, a.Limit}, func(cl *Client) ([]Rule, []string, error) {
					all, err := cl.rules(ctx)
					if err != nil {
						return nil, nil, err
					}
					all, note, err := cl.onlyOn(ctx, all, a.Interface, a.Automatic)
					if err != nil {
						return nil, nil, err
					}
					kept, notes := []Rule{}, []string{OldRules, Forwards}
					if note != "" {
						notes = append(notes, note)
					}
					for _, r := range all {
						if a.Automatic || !r.Automatic {
							kept = append(kept, r)
						}
					}
					groups := 0
					for _, r := range kept {
						if r.forGroup {
							groups++
						}
					}
					if a.Interface == "" && groups > 0 {
						notes = append(notes, fmt.Sprintf("Rules in this list for a group of interfaces: at least %d. OPNsense does not say here which interfaces are in a group.", groups))
					}
					if n := len(all) - len(kept); n > 0 {
						notes = append(notes, fmt.Sprintf("%d rules that OPNsense makes itself are left out, also those for port forwards. Pass with_automatic to see them.", n))
					}
					return kept, notes, nil
				})
			}),
		sdk.MustTool("find_deciding_rule", "Which rule decides?",
			forOPNsense+"Says which firewall rule decides about certain traffic: from one IP address to another, to one port, or ping with protocol icmp and no port. Use it for questions such as whether somebody can reach a server or a printer, and why not. "+
				"result is what the rules do with the traffic: pass, block, reject (blocked, and the sender is told) or not known. rule is the one that decides. may_come_first are rules that decide before it if they fit: unsure names what nobody can tell from here. "+
				"port_forward is there when one gives the traffic another destination before the rules look at it. "+
				"nearly are rules that fit in all but one thing, or that would fit if they came first. That is often what somebody looks for. Pass on what decision_note says. For the name of a computer, ask for its IP address. "+
				"For traffic out of a VPN, from_interface is IPsec, OpenVPN or WireGuard, and never the interface to the internet. "+
				"If version_note is there, tell the user what it says.",
			sdk.Read, func(ctx context.Context, a TrafficArgs) (any, error) {
				cl, err := c.client(ctx, a.Device)
				if err != nil {
					return nil, err
				}
				return cl.Decide(ctx, a)
			}),
		sdk.MustTool("list_nat_rules", "List address translation",
			forOPNsense+"Port forwards: which traffic from outside goes to which computer inside, in the order in which the firewall looks at them. The first that fits decides. "+
				"lets_in says what else is needed. by itself: the traffic gets in, and no firewall rule shows it. with its own rule: OPNsense made a firewall rule for it, which list_firewall_rules shows with with_automatic. "+
				"only with a rule: a firewall rule has to allow it, for the address and the port inside. not known: OPNsense does not say it for those it makes itself. "+
				"sources says who can use it, any means everybody. With all_sources_but_these, everybody but those in sources can. outside is the address that it is for, and all_outside_but_these turns it round in the same way. "+
				"Without outside_ports, every port is forwarded. Without inside_ports, the port stays the same; when outside_ports is a range, inside_ports is the first one, and of an alias only the first port counts, except when outside_ports is the same alias. Without ip_version, the address inside decides. "+
				"kind exception: this traffic is not forwarded, also when a later entry fits. not_applied: OPNsense leaves the entry out, because its interface doesn't exist any more or it has no address inside. "+
				"An exception or an entry without an address inside can still have its own rule. That one opens outside_ports on the outside address, and before OPNsense 26.7.6 it can open them for every address. "+
				"tagged: only traffic that a rule marked with this word. "+
				"sources, outside, inside and ports can be names of aliases, see list_address_objects. A name such as wan is the network of the interface with this id, and wanip its address: list_interfaces has the ids. "+
				"Those that somebody made are the saved ones, also with changes that nobody has applied yet. Those that OPNsense makes itself are as they were when the rules were last loaded. Whether anything answers inside, this list doesn't say.",
			sdk.Read, func(ctx context.Context, a PageArgs) (any, error) {
				return page(ctx, c, a, func(cl *Client) ([]NATRule, []string, error) {
					all, err := cl.forwards(ctx)
					return all, natNotes(all), err
				})
			}),
		sdk.MustTool("list_address_objects", "List address objects",
			forOPNsense+"Aliases: the named lists of addresses, networks or ports that rules use, with their content. "+
				"The type internal is a list that OPNsense fills itself, and external one that a script or another program fills: content is empty then, and addresses_now says how many are in it. "+
				"One whose type begins with url gets its content from a web page. Only the name of that web server is shown, because the rest of the address can hold a password.",
			sdk.Read, func(ctx context.Context, a AliasArgs) (any, error) {
				return page(ctx, c, a.PageArgs, func(cl *Client) ([]Alias, []string, error) {
					all, err := cl.aliases(ctx)
					return slices.DeleteFunc(all, func(al Alias) bool {
						// A hidden name can't be found, because a hit would tell what is in it.
						shown, hidden := guard.Text(ctx, al.Name)
						return a.Name != "" && (hidden != "" || !strings.Contains(strings.ToLower(shown), strings.ToLower(a.Name)))
					}), nil, err
				})
			}),
		sdk.MustTool("find_object_uses", "Where is an object used?",
			forOPNsense+"Finds the firewall rules, port forwards and other aliases that use an alias, also through other aliases. Use it before somebody changes or deletes one. It needs the whole name, as list_address_objects shows it. "+
				"left_out means that the rule or an alias on the way is for everything but this one. through names the aliases on the way. "+
				"This tool only reads and deletes nothing. It does not see every place that can use an alias. So never say that one is unused or can be deleted because this list is empty, and pass on what uses_note says.",
			sdk.Read, func(ctx context.Context, a UsesArgs) (any, error) {
				cl, err := c.client(ctx, a.Device)
				if err != nil {
					return nil, err
				}
				return cl.Uses(ctx, a)
			}),
		sdk.MustTool("review_firewall", "Review a firewall",
			forOPNsense+"Reviews the rules and port forwards: what is open to the internet, rules that allow everything, rules that never apply, and rules nobody needs. "+
				"Findings come worst first; why each matters and how to fix it stands once for each check. When there are many, ask for one check at a time with check: total, findings, checks and not_checked are only about that one then, and the counts still about all. not_checked names what could not be judged: tell the user.",
			sdk.Read, func(ctx context.Context, a ReviewArgs) (any, error) {
				if a.Offset < 0 || a.Limit < 0 {
					return nil, errNegative
				}
				one, err := Checks.Find(a.Check)
				if a.Check != "" && err != nil {
					return nil, err // before the device is asked
				}
				r, err := c.Review(ctx, a.Device)
				if err != nil {
					return nil, err
				}
				if one != nil {
					r.Findings, r.NotChecked, r.Notes = checks.Only(one, r.Findings, r.NotChecked, r.Notes, func(f checks.Finding) string { return f.ID }, func(g checks.Gap) string { return g.ID })
					r.Checks, r.Total = []*checks.Check{one}, len(r.Findings)
				}
				if one != nil || a.Offset > 0 { // once is enough, and it is about all rules
					r.OpenList = checks.OpenList{}
				}
				from, to := part(a.Offset, a.Limit, 200, r.Total)
				r.Findings, r.Offset, r.More = r.Findings[from:to], a.Offset, to < r.Total
				if r.mark != nil {
					r.Findings = checks.WithObjects(ctx, r.Device, r.Findings, r.mark)
				}
				return r, nil
			}),
		sdk.MustTool("list_vpn_tunnels", "List VPN tunnels",
			forOPNsense+"IPsec, OpenVPN and WireGuard connections and whether they work. For IPsec, up means that at least one tunnel for traffic is there, and others of the same connection can still be missing. Status quiet means that WireGuard had no contact for a while, "+
				"which is normal without traffic. Times are those of the clock of the firewall. notes names a kind of VPN that could not be read.",
			sdk.Read, func(ctx context.Context, a PageArgs) (any, error) {
				return page(ctx, c, a, func(cl *Client) ([]Tunnel, []string, error) { return cl.tunnels(ctx) })
			}),
		sdk.MustTool("explain_vpn_tunnel", "Explain a VPN tunnel",
			forOPNsense+"Why is this IPsec connection down, or why does nothing come through? It looks at one connection step by step: its settings, the address it goes out from, the rules for what comes out of it, and the connection. result of each step is fine, problem or not known. "+
				"It sees only this side, no log and no routes, and never the key. OPNsense doesn't tell it the networks and the encryption. So it often can't name one reason for sure: say so, and do what next says. settings_to_compare is what somebody has to compare with the other side.",
			sdk.Read, func(ctx context.Context, a TunnelArgs) (any, error) {
				cl, err := c.client(ctx, a.Device)
				if err != nil {
					return nil, err
				}
				return cl.ExplainTunnel(ctx, a)
			}),
	}, anysetting.Tools(forOPNsense, settingsNote, func(ctx context.Context, device string) (anysetting.Source, error) {
		cl, err := c.client(ctx, device)
		if err != nil {
			return nil, err
		}
		return settingsOf{cl}, nil
	})...)
}

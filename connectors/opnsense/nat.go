// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// NATRule is one port forward, in the order in which the firewall looks at them.
type NATRule struct {
	Place       int    `json:"place"`
	ID          string `json:"id,omitempty"`
	Description string `json:"description,omitempty"`
	Kind        string `json:"kind"` // forward or exception
	Enabled     bool   `json:"enabled"`
	// NotApplied means that OPNsense leaves it out: its interface doesn't exist any more, or it has no target.
	NotApplied bool     `json:"not_applied,omitempty"`
	Automatic  bool     `json:"automatic,omitempty"`
	Interfaces []string `json:"interfaces,omitempty"` // none means all of them
	IPVersion  string   `json:"ip_version,omitempty"`
	Protocol   string   `json:"protocol"`
	Sources    []string `json:"sources"`
	NotSources bool     `json:"all_sources_but_these,omitempty"`
	SourcePort string   `json:"source_port,omitempty"`
	Outside    []string `json:"outside"`
	NotOutside bool     `json:"all_outside_but_these,omitempty"`
	// OutsidePorts missing means every port.
	OutsidePorts string `json:"outside_ports,omitempty"`
	Inside       string `json:"inside,omitempty"`
	InsidePorts  string `json:"inside_ports,omitempty"`
	LetsIn       string `json:"lets_in,omitempty"` // see letsIn
	Tagged       string `json:"tagged,omitempty"`

	tag      string   // that it sets
	ids      []string // of its interfaces
	reflects string   // on other interfaces too: purenat, disable, or empty for the setting of the whole firewall
}

// How a port forward gets through the firewall.
const (
	byItself = "by itself"         // no rule shows it
	ownRule  = "with its own rule" // OPNsense makes one
	manual   = "only with a rule"  // somebody has to make one
	notKnown = "not known"
)

// Before that version, the list has OPNsense's own entries in another form and counts them wrong.
const sinceVersion = "The relay reads port forwards from OPNsense 26.7.4 on, so an older one needs an update"

// natRow is a port forward as OPNsense sends it. Its own ones lack some fields.
type natRow struct {
	UUID            text  `json:"uuid"`
	Disabled        *flag `json:"disabled"`
	Except          flag  `json:"nordr"`
	Reflection      text  `json:"natreflection"`
	Automatic       flag  `json:"is_automatic"`
	Order           text  `json:"sort_order"`
	Interface       text  `json:"interface"`
	InterfaceNames  text  `json:"%interface"`
	IPProtocol      text  `json:"ipprotocol"`
	Protocol        text  `json:"protocol"`
	SourceNet       *text `json:"source.network"`
	SourceNot       flag  `json:"source.not"`
	SourcePort      text  `json:"source.port"`
	DestinationNet  *text `json:"destination.network"`
	DestinationNot  flag  `json:"destination.not"`
	DestinationPort text  `json:"destination.port"`
	Target          *text `json:"target"`
	LocalPort       text  `json:"local-port"`
	Pass            *text `json:"pass"`
	Description     text  `json:"descr"`
	Tagged          text  `json:"tagged"`
	Tag             text  `json:"tag"`
}

// lacks looks for what limits a port forward. OPNsense sends all of this from 26.7.4 on, and leaves out the last
// two in its own ones.
func (r *natRow) lacks(has sent) string {
	always := []string{"nordr", "interface", "ipprotocol", "protocol", "source.not", "source.port", "destination.not", "destination.port", "local-port", "natreflection", "descr"}
	if !bool(r.Automatic) {
		always = append(always, "tag", "tagged")
	}
	return has.empty(always...)
}

// forwards reads all port forwards, also those that OPNsense makes itself.
func (c *Client) forwards(ctx context.Context) ([]NATRule, error) {
	rows, err := list[natRow](ctx, c, forwardsPath)
	if errors.Is(err, ErrIncomplete) {
		return nil, fmt.Errorf("%w. %s", err, sinceVersion)
	}
	if err != nil {
		return nil, err
	}
	all := make([]NATRule, len(rows))
	for i, r := range rows {
		missing := ""
		switch {
		case r.Disabled == nil:
			missing = "whether it is on"
		case r.SourceNet == nil:
			missing = "for whom it is"
		case r.DestinationNet == nil:
			missing = "for which address it is"
		case r.Target == nil:
			missing = "where it leads"
		case r.Pass == nil && !bool(r.Automatic):
			missing = "whether it lets traffic in"
		case r.Order == "":
			missing = "its place in the order"
		case ipVersion(r.IPProtocol) == "":
			missing = "for which version of IP it is"
		}
		if missing != "" {
			return nil, c.failed(forwardsPath, fmt.Errorf("%w: port forward %d does not say %s. %s", ErrIncomplete, i+1, missing, sinceVersion))
		}
		all[i] = r.rule(i + 1)
	}
	return all, nil
}

func (r *natRow) rule(place int) NATRule {
	out := NATRule{
		Place: place, ID: string(r.UUID), Description: string(r.Description), Kind: "forward", Enabled: !bool(*r.Disabled),
		NotApplied: strings.HasPrefix(string(r.Order), gone+".") || *r.Target == "" && !bool(r.Except), Automatic: bool(r.Automatic),
		Interfaces: split(r.InterfaceNames), Protocol: orAny(r.Protocol),
		Sources: orAnywhere(*r.SourceNet), Outside: orAnywhere(*r.DestinationNet),
		Inside: string(*r.Target), LetsIn: r.letsIn(), Tagged: string(r.Tagged), tag: string(r.Tag), reflects: string(r.Reflection),
	}
	if out.Interfaces == nil {
		out.Interfaces = split(r.Interface)
	} else {
		out.ids = split(r.Interface)
	}
	out.NotSources, out.NotOutside = but(r.SourceNot, out.Sources), but(r.DestinationNot, out.Outside)
	if r.IPProtocol != "" {
		out.IPVersion = ipVersion(r.IPProtocol)
	}
	if slices.Contains([]string{"tcp", "udp", "tcp/udp"}, strings.ToLower(string(r.Protocol))) {
		// For other protocols the firewall pays no attention to them.
		out.SourcePort, out.OutsidePorts, out.InsidePorts = string(r.SourcePort), string(r.DestinationPort), string(r.LocalPort)
	}
	if r.Except {
		out.Kind, out.Inside, out.InsidePorts = "exception", "", ""
	}
	return out
}

// letsIn says what a forward needs before traffic gets in. An exception forwards nothing, but it can have a rule, too.
func (r *natRow) letsIn() string {
	switch {
	case bool(r.Except):
		if r.Pass != nil && *r.Pass == "rule" {
			return ownRule
		}
		return ""
	case r.Pass == nil:
		return notKnown
	case *r.Pass == "":
		return manual
	case *r.Pass == "rule":
		return ownRule
	}
	return byItself // OPNsense takes every other word for this
}

// natNotes says what is not in the list, and which ones need no rule.
func natNotes(all []NATRule) []string {
	open := 0
	for _, r := range all {
		if r.Enabled && !r.NotApplied && r.LetsIn == byItself {
			open++
		}
	}
	notes := []string{OnlyForwards}
	switch {
	case open == 1:
		notes = append(notes, "1 port forward that is on lets traffic in by itself. No firewall rule shows it.")
	case open > 1:
		notes = append(notes, fmt.Sprintf("%d port forwards that are on let traffic in by themselves. No firewall rule shows them.", open))
	}
	return notes
}

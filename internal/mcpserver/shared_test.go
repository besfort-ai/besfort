// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: Apache-2.0

package mcpserver_test

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/internal/mcpserver"
	"github.com/besfort-ai/besfort/pkg/link"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

// kind is a connector for one kind of device. Its tools say which device they asked.
type kind struct {
	name, deviceType string
	devices          []string
	tools            func(k kind) []*sdk.Tool
}

func (k kind) Name() string       { return k.name }
func (k kind) Tools() []*sdk.Tool { return k.tools(k) }
func (k kind) Devices() (all []sdk.Device) {
	for _, d := range k.devices {
		all = append(all, sdk.Device{Name: d, Type: k.deviceType})
	}
	return all
}

func (k kind) answer(ctx context.Context, device string) (any, error) {
	if device == "" && len(k.devices) == 1 {
		device = k.devices[0]
	}
	sdk.Asks(ctx, device)
	return k.name + " asked " + device, nil
}

type (
	deviceOnly struct {
		Device string `json:"device,omitempty" jsonschema:"Name of the device."`
	}
	withVLAN struct {
		Device string `json:"device,omitempty" jsonschema:"Name of the device."`
		VLAN   int    `json:"vlan,omitempty" jsonschema:"Only this VLAN."`
	}
	deviceNumber struct {
		Device int `json:"device,omitempty" jsonschema:"Name of the device."`
	}
	deviceSerial struct {
		Device string `json:"device,omitempty" jsonschema:"Serial number of the device."`
	}
	byNumber struct {
		Device string `json:"device,omitempty" jsonschema:"Name of the device."`
		Page   int    `json:"page,omitempty" jsonschema:"The page."`
	}
	byName struct {
		Device string `json:"device,omitempty" jsonschema:"Name of the device."`
		Page   string `json:"page,omitempty" jsonschema:"The page."`
	}
	oneSite struct {
		Device string `json:"device,omitempty" jsonschema:"Name of the device."`
		Site   string `json:"site" jsonschema:"The site"`
	}
	sitePort struct {
		Device string `json:"device,omitempty" jsonschema:"Name of the device."`
		Port   string `json:"port" jsonschema:"The port"`
		Site   string `json:"site" jsonschema:"The site"`
	}
)

func offering[In any](name string, device func(In) string) func(kind) *sdk.Tool {
	return func(k kind) *sdk.Tool {
		return sdk.MustTool(name, "Title", "Works for "+k.name+".", sdk.Read, func(ctx context.Context, in In) (any, error) { return k.answer(ctx, device(in)) })
	}
}

func all(tools ...func(kind) *sdk.Tool) func(kind) []*sdk.Tool {
	return func(k kind) (out []*sdk.Tool) {
		for _, t := range tools {
			out = append(out, t(k))
		}
		return out
	}
}

var (
	interfaces  = offering("list_interfaces", func(a deviceOnly) string { return a.Device })
	ports       = offering("list_interfaces", func(a withVLAN) string { return a.Device })
	rules       = offering("list_rules", func(a deviceOnly) string { return a.Device })
	numbered    = offering("list_interfaces", func(a deviceNumber) string { return fmt.Sprint(a.Device) })
	paged       = offering("list_interfaces", func(a byNumber) string { return a.Device })
	pagedByName = offering("list_interfaces", func(a byName) string { return a.Device })
	serial      = offering("list_interfaces", func(a deviceSerial) string { return a.Device })
	neighbors   = offering("list_neighbors", func(a oneSite) string { return a.Device })
	cables      = offering("list_neighbors", func(a sitePort) string { return a.Device })
)

func writes(k kind) *sdk.Tool {
	t := *interfaces(k)
	t.Access = sdk.Write
	return &t
}

// Several kinds of devices share a tool, and each call reaches the right device or none.
func TestOneToolForSeveralKinds(t *testing.T) {
	firewalls := kind{"firewalls", "Firewall", []string{"office", "branch"}, all(interfaces, rules)}
	oneFirewall := kind{"firewalls", "Firewall", []string{"office"}, all(interfaces, rules)}
	switches := kind{"switches", "Switch", []string{"floor1"}, all(ports)}
	noSwitch := kind{"switches", "Switch", nil, all(ports)}
	for _, x := range []struct {
		connectors []sdk.Connector
		tool, args string
		device     string // the one that is asked
		want       string
	}{
		{[]sdk.Connector{firewalls, switches}, "list_interfaces", `{"device":"branch"}`, "branch", `"firewalls asked branch"`},
		{[]sdk.Connector{firewalls, switches}, "list_interfaces", `{"device":"floor1","vlan":7}`, "floor1", `"switches asked floor1"`},
		{[]sdk.Connector{firewalls, switches}, "list_interfaces", `{"device":"branch","vlan":7}`, "", "invalid arguments"},
		{[]sdk.Connector{firewalls, switches}, "list_interfaces", ``, "", "pass device, one of: office (Firewall), branch (Firewall), floor1 (Switch)"},
		{[]sdk.Connector{oneFirewall, switches}, "list_interfaces", `{}`, "", "pass device, one of: office (Firewall), floor1 (Switch)"},
		{[]sdk.Connector{firewalls, switches}, "list_interfaces", `{"device":"nowhere"}`, "", `unknown device "nowhere"`},
		{[]sdk.Connector{firewalls, switches}, "list_interfaces", `{"device":7}`, "", "invalid arguments"},
		{[]sdk.Connector{oneFirewall, switches}, "list_rules", ``, "office", `"firewalls asked office"`}, // the only one with rules
		{[]sdk.Connector{switches, firewalls}, "list_rules", `{"device":"floor1"}`, "", "list_rules does not work for floor1 (Switch). It works for: office (Firewall), branch (Firewall)"},
		{[]sdk.Connector{noSwitch, oneFirewall}, "list_interfaces", ``, "office", `"firewalls asked office"`},
	} {
		log := &memAudit{}
		tools, err := mcpserver.NewTools(mcpserver.Options{Audit: log}, x.connectors...)
		if err != nil {
			t.Fatal(err)
		}
		res := tools.RunLink(t.Context(), link.Call{Tool: x.tool, Args: json.RawMessage(x.args)})
		if res.Failed == (x.device != "") || res.Device != x.device || !strings.Contains(strings.Join(res.Texts, ""), x.want) {
			t.Errorf("%s %s: %+v, want %s", x.tool, x.args, res, x.want)
		}
		if e := log.last(t, 1); e.Device != x.device {
			t.Errorf("%s %s: the audit line says %q", x.tool, x.args, e.Device)
		}
	}

	// An AI client sees the tool once, with what holds for each kind.
	tools, err := connect(t, mcpserver.Options{Audit: &memAudit{}}, firewalls, switches).ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, tool := range tools.Tools {
		if tool.Name != "list_interfaces" {
			continue
		}
		seen++
		schema, _ := json.Marshal(tool.InputSchema)
		if !strings.Contains(tool.Description, "Works for firewalls.") || !strings.Contains(tool.Description, "Works for switches.") ||
			!strings.Contains(string(schema), "Only this VLAN. Only for: Switch.") || strings.Contains(string(schema), "Name of the device. Only") {
			t.Errorf("%s\n%s", tool.Description, schema)
		}
	}
	if seen != 1 {
		t.Errorf("list_interfaces is offered %d times", seen)
	}
}

// The one tool asks for an argument only when every kind needs it, and says who an argument is
// for. Tools that no device can answer are not there at all.
func TestWhatTheSharedToolSays(t *testing.T) {
	firewalls := kind{"firewalls", "Firewall", []string{"office"}, all(neighbors)}
	switches := kind{"switches", "Switch", []string{"floor1"}, all(cables)}
	unused := kind{"printers", "Printer", nil, all(neighbors, rules)}
	list, err := connect(t, mcpserver.Options{Audit: &memAudit{}}, firewalls, switches, unused).ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	seen := false
	for _, tool := range list.Tools {
		if strings.Contains(tool.Description, "Works for printers.") {
			t.Errorf("%s is offered for a kind without a device: %s", tool.Name, tool.Description)
		}
		if tool.Name != "list_neighbors" {
			continue
		}
		var schema struct {
			Required   []string
			Properties map[string]struct{ Description string }
		}
		text, _ := json.Marshal(tool.InputSchema)
		if err := json.Unmarshal(text, &schema); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(schema.Required, []string{"site"}) || schema.Properties["site"].Description != "The site" || schema.Properties["port"].Description != "The port. Only for: Switch." {
			t.Errorf("%s", text)
		}
		seen = true
	}
	if !seen {
		t.Error("list_neighbors is not offered")
	}
}

// What could send a call to the wrong device stops the relay at the start.
func TestToolsThatCanNotBeShared(t *testing.T) {
	firewalls := kind{"firewalls", "Firewall", []string{"office"}, all(interfaces)}
	switches := func(tool func(kind) *sdk.Tool) kind { return kind{"switches", "Switch", []string{"floor1"}, all(tool)} }
	for _, x := range []struct {
		first, second sdk.Connector
		want          string
	}{
		{firewalls, switches(numbered), `"device" is not a text`},
		{kind{"firewalls", "Firewall", []string{"office"}, all(numbered)}, switches(numbered), `"device" is not a text`},
		{firewalls, switches(serial), `argument "device" is not the same`},
		{kind{"firewalls", "Firewall", []string{"office"}, all(paged)}, switches(pagedByName), `argument "page" is not the same`},
		{firewalls, switches(writes), mcpserver.ErrWriteBlocked.Error()},
		{firewalls, kind{"switches", "Switch", []string{"office"}, all(ports)}, `device name "office" is used twice`},
		{firewalls, kind{"firewalls", "Firewall", []string{"branch"}, all(interfaces)}, "both are of the connector firewalls"},
		{firewalls, struct{ sdk.Connector }{kind{"switches", "Switch", nil, all(ports)}}, "no devices to choose from"},
	} {
		if _, err := mcpserver.NewTools(mcpserver.Options{Audit: &memAudit{}}, x.first, x.second); err == nil || !strings.Contains(err.Error(), x.want) {
			t.Errorf("%v, want %s", err, x.want)
		}
	}
}

// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: Apache-2.0

package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/google/jsonschema-go/jsonschema"

	"github.com/besfort-ai/besfort/internal/nextcall"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

// tool is what the relay offers under one name. When several kinds of devices have it, each
// connector brings its own, and a call goes to the one that has the device.
type tool struct {
	*sdk.Tool      // what an AI client gets to see
	own       bool // of the relay itself: it keeps to the devices of a call by itself
	offers    []offer
	all       []sdk.DeviceLister // every connector with devices, to say what a device is
}

// offer is the tool of one connector. from is nil when the connector has no list of devices.
type offer struct {
	from sdk.DeviceLister
	tool *sdk.Tool
}

func (o offer) worksFor(device string) bool {
	c, some := o.from.(Chooser)
	return !some || c.WorksFor(o.tool.Name, device)
}

// deviceArg is the argument that names the device, in the tools of every connector.
const deviceArg = "device"

// collect puts the tools of the connectors together, in their order.
func collect(own []*sdk.Tool, connectors []sdk.Connector) ([]*tool, error) {
	var list []*tool
	byName := map[string]*tool{}
	add := func(t *sdk.Tool, from sdk.DeviceLister) error {
		if t.Access != sdk.Read {
			return fmt.Errorf("mcpserver: %s: %w", t.Name, ErrWriteBlocked)
		}
		if have := byName[t.Name]; have != nil {
			if err := have.join(offer{from, t}); err != nil {
				return fmt.Errorf("mcpserver: tool %q offered twice: %w", t.Name, err)
			}
			return nil
		}
		byName[t.Name] = &tool{Tool: t, offers: []offer{{from, t}}}
		list = append(list, byName[t.Name])
		return nil
	}
	for _, t := range own {
		if err := add(t, nil); err != nil {
			return nil, err
		}
		byName[t.Name].own = true
	}
	var listers []sdk.DeviceLister
	owner := map[string]int{} // the connector of each device
	for i, c := range connectors {
		from, _ := c.(sdk.DeviceLister)
		if from != nil {
			listers = append(listers, from)
			for _, d := range from.Devices() {
				if other, taken := owner[d.Name]; taken && other != i {
					return nil, fmt.Errorf("mcpserver: the device name %q is used twice, by %s and %s", d.Name, connectors[other].Name(), c.Name())
				}
				owner[d.Name] = i
			}
		}
		for _, t := range c.Tools() {
			if err := add(t, from); err != nil {
				return nil, err
			}
		}
	}
	for _, t := range list {
		t.all = listers
		if len(t.offers) > 1 {
			t.Tool = t.shown()
		}
	}
	return list, nil
}

// join adds the tool of another connector. Both have to mean the same with the same argument.
func (t *tool) join(o offer) error {
	for _, have := range append(slices.Clone(t.offers), o) {
		if have.from == nil || have.tool.InputSchema.Properties[deviceArg] == nil {
			return errors.New("a call could not say which one it means, because one has no devices to choose from")
		}
		if have.tool.InputSchema.Properties[deviceArg].Type != "string" {
			return fmt.Errorf("a call could not say which one it means, because the argument %q is not a text", deviceArg)
		}
	}
	for _, have := range t.offers {
		if have.from.Name() == o.from.Name() {
			return errors.New("both are of the connector " + o.from.Name())
		}
		for name, arg := range o.tool.InputSchema.Properties {
			if other := have.tool.InputSchema.Properties[name]; other != nil && !same(arg, other) {
				return fmt.Errorf("its argument %q is not the same in the connectors %s and %s", name, have.from.Name(), o.from.Name())
			}
		}
	}
	t.offers = append(t.offers, o)
	return nil
}

func same(a, b *jsonschema.Schema) bool {
	x, err := json.Marshal(a)
	y, err2 := json.Marshal(b)
	return err == nil && err2 == nil && string(x) == string(y)
}

// shown describes the tools of all offers as one. The tool that gets the call checks the
// arguments again, with its own schema.
func (t *tool) shown() *sdk.Tool {
	first := t.offers[0].tool
	schema := first.InputSchema.CloneSchemas()
	schema.Properties, schema.PropertyOrder, schema.Required = map[string]*jsonschema.Schema{}, nil, nil
	var texts []string
	for _, o := range t.offers {
		if !slices.Contains(texts, o.tool.Description) {
			texts = append(texts, o.tool.Description)
		}
		for _, name := range names(o.tool.InputSchema) {
			if schema.Properties[name] != nil {
				continue
			}
			arg, kinds, everywhere, needed := *o.tool.InputSchema.Properties[name], []string(nil), true, true
			for _, other := range t.offers {
				if other.tool.InputSchema.Properties[name] == nil {
					everywhere, needed = false, false
					continue
				}
				needed = needed && slices.Contains(other.tool.InputSchema.Required, name)
				for _, d := range other.from.Devices() {
					if !slices.Contains(kinds, d.Type) {
						kinds = append(kinds, d.Type)
					}
				}
			}
			if !everywhere && len(kinds) > 0 {
				if arg.Description != "" {
					arg.Description = strings.TrimSuffix(arg.Description, ".") + ". "
				}
				arg.Description += "Only for: " + strings.Join(kinds, ", ") + "."
			}
			if needed {
				schema.Required = append(schema.Required, name)
			}
			schema.Properties[name] = &arg
			schema.PropertyOrder = append(schema.PropertyOrder, name)
		}
	}
	return &sdk.Tool{Name: first.Name, Title: first.Title, Access: first.Access, InputSchema: schema, Description: strings.Join(texts, "\n\n")}
}

// names returns the arguments in the order of the schema.
func names(s *jsonschema.Schema) []string {
	all := slices.Clone(s.PropertyOrder)
	var rest []string
	for name := range s.Properties {
		if !slices.Contains(all, name) {
			rest = append(rest, name)
		}
	}
	slices.Sort(rest)
	return append(all, rest...)
}

// Call runs the tool of the connector that has the device.
func (t *tool) Call(ctx context.Context, args json.RawMessage) (any, error) {
	to, err := t.pick(args)
	if err != nil {
		return nil, err
	}
	return to.Call(ctx, args)
}

// pick never guesses: without a name there has to be only one device the tool works for.
func (t *tool) pick(args json.RawMessage) (*sdk.Tool, error) {
	first := t.offers[0]
	if first.from == nil || first.tool.InputSchema.Properties[deviceArg] == nil {
		return first.tool, nil
	}
	var given map[string]json.RawMessage
	var name string
	if len(args) > 0 && json.Unmarshal(args, &given) != nil {
		return first.tool, nil // it refuses them, with the reason
	}
	if raw, ok := given[deviceArg]; ok && json.Unmarshal(raw, &name) != nil {
		return first.tool, nil
	}
	var fits, names []string // the devices it works for, with their kind and without
	var only *sdk.Tool
	for _, o := range t.offers {
		for _, d := range o.from.Devices() {
			if d.Name == name {
				return o.tool, nil
			}
			if o.worksFor(d.Name) {
				fits, names, only = append(fits, d.Name+" ("+d.Type+")"), append(names, d.Name), o.tool
			}
		}
	}
	worksFor := nextcall.Few(fits)
	helps := func(name, format string, args ...any) error {
		return &nextcall.Error{Why: fmt.Sprintf(format, args...), Call: t.example(name)}
	}
	switch {
	case len(fits) == 0:
		return nil, fmt.Errorf("no device is configured that %s works for", t.Name)
	case name == "" && len(fits) == 1 && !slices.Contains(only.InputSchema.Required, deviceArg):
		return only, nil
	case name == "" && len(fits) == 1:
		return nil, helps(names[0], "device is needed; %s works for: %s", t.Name, worksFor)
	case name == "":
		return nil, helps(names[0], "several devices are configured; pass device, one of: %s", worksFor)
	}
	for _, c := range t.all {
		for _, d := range c.Devices() {
			if d.Name == name {
				return nil, helps("", "%s does not work for %s (%s). It works for: %s", t.Name, d.Name, d.Type, worksFor)
			}
		}
	}
	return nil, helps("", "unknown device %s; %s works for: %s", nextcall.Quote(name), t.Name, worksFor)
}

// example is a call that works for somebody who named no device, or a wrong one. Only a tool that lists or reviews something can
// take any device, here the one with this name. For everything else, and without a name, it is the list of the devices.
func (t *tool) example(device string) string {
	name, _, _ := strings.Cut(t.Name, "_")
	needsMore := slices.ContainsFunc(t.InputSchema.Required, func(arg string) bool { return arg != deviceArg })
	if device == "" || needsMore || !slices.Contains([]string{"get", "list", "review"}, name) {
		return nextcall.Call("list_devices", nil)
	}
	return nextcall.Call(t.Name, map[string]any{deviceArg: device})
}

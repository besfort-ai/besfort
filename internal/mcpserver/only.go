// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: Apache-2.0

package mcpserver

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/besfort-ai/besfort/internal/guard"
	"github.com/besfort-ai/besfort/internal/nextcall"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

// only are the names of the devices a call may be about, as the server knows them. Nil means
// every device. For a call with such a list, the relay behaves as if it had no others: it never
// says that another one exists.
type only []string

type onlyKey struct{}

func (o only) has(device string) bool {
	return o == nil || slices.Contains(o, guard.Cut(device, maxDeviceName))
}

// narrow makes sure that a call names a device it may be about, and returns its arguments with
// that name in them. A tool that has no argument for the device is refused, because nobody
// could tell before the call what it reads.
func (o only) narrow(t *tool, args json.RawMessage) (json.RawMessage, error) {
	if o == nil || t.own {
		return args, nil
	}
	var fits, works, others []string // the devices whose calls reach the tool, those it works for, and all
	for _, offer := range t.offers {
		arg := offer.tool.InputSchema.Properties[deviceArg]
		if offer.from == nil || arg == nil || arg.Type != "string" {
			return nil, fmt.Errorf("%s does not say which device it reads, so an AI client that may read only some of the devices can't use it", t.Name)
		}
		for _, device := range o.of(offer.from) {
			if fits = append(fits, device); offer.worksFor(device) {
				works = append(works, device)
			}
		}
	}
	for _, c := range t.all {
		others = append(others, o.of(c)...)
	}
	given, name := map[string]json.RawMessage{}, ""
	if len(args) > 0 && json.Unmarshal(args, &given) != nil {
		return nil, errors.New("the arguments are not an object")
	}
	if raw, ok := given[deviceArg]; ok && json.Unmarshal(raw, &name) != nil {
		return nil, fmt.Errorf("the argument %q is not a text", deviceArg)
	}
	worksFor := nextcall.Few(works)
	helps := func(name, format string, args ...any) error {
		return &nextcall.Error{Why: fmt.Sprintf(format, args...), Call: t.example(name)}
	}
	switch {
	case name != "" && slices.Contains(fits, name):
		return args, nil
	case name == "" && len(fits) == 1:
		if given == nil { // the arguments were null
			given = map[string]json.RawMessage{}
		}
		given[deviceArg], _ = json.Marshal(fits[0])
		return json.Marshal(given)
	case len(works) == 0:
		return nil, fmt.Errorf("this AI client may read no device that %s works for", t.Name)
	case name == "" && len(works) == 1:
		return nil, helps(works[0], "device is needed; %s works for: %s", t.Name, worksFor)
	case name == "":
		return nil, helps(works[0], "several devices are possible; pass device, one of: %s", worksFor)
	case slices.Contains(others, name):
		return nil, helps("", "%s does not work for %s. It works for: %s", t.Name, name, worksFor)
	}
	return nil, helps("", "this AI client may read no device %s; %s works for: %s", nextcall.Quote(name), t.Name, worksFor)
}

// of returns the names of the connector's devices that are in the list.
func (o only) of(c sdk.DeviceLister) (names []string) {
	for _, d := range c.Devices() {
		if o.has(d.Name) {
			names = append(names, d.Name)
		}
	}
	return names
}

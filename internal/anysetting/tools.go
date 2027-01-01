// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package anysetting

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/besfort-ai/besfort/pkg/sdk"
)

// How many entries come at once.
const (
	usual = 20
	most  = 100
)

type kindsArgs struct {
	Device string `json:"device,omitempty" jsonschema:"Name of the device, as list_devices gives it. Leave out when there is only one."`
	Search string `json:"search,omitempty" jsonschema:"Only kinds with these words in their name, such as dhcp or vpn."`
}

type readArgs struct {
	Device   string `json:"device,omitempty" jsonschema:"Name of the device, as list_devices gives it. Leave out when there is only one."`
	Kind     string `json:"kind" jsonschema:"The kind of setting, as list_settings gives it."`
	Entry    string `json:"entry,omitempty" jsonschema:"Only this entry, by its name or number. Leave out for all."`
	All      bool   `json:"with_defaults,omitempty" jsonschema:"Also the fields that have the device's default value."`
	Describe bool   `json:"describe,omitempty" jsonschema:"Which fields there are, in place of the entries."`
	Offset   int    `json:"offset,omitempty" jsonschema:"How many entries to skip."`
	Limit    int    `json:"limit,omitempty" jsonschema:"How many entries to give, 20 when left out, at most 100."`
}

// Kinds is what list_settings gives.
type Kinds struct {
	VersionNote string         `json:"version_note,omitempty"`
	Device      string         `json:"device"`
	Areas       map[string]int `json:"areas,omitempty"` // how many kinds each area has, when there are too many to name
	Kinds       []string       `json:"kinds"`
	Note        string         `json:"note"`
}

// Settings is what read_settings gives.
type Settings struct {
	Note        string  `json:"note,omitempty"`
	VersionNote string  `json:"version_note,omitempty"`
	Device      string  `json:"device"`
	Kind        string  `json:"kind"`
	Key         string  `json:"named_by,omitempty"`
	Fields      []About `json:"fields,omitempty"`
	Total       int     `json:"total"`
	Offset      int     `json:"offset,omitempty"`
	More        bool    `json:"more,omitempty"`
	Entries     []Entry `json:"entries,omitempty"`
}

// versionText stands in the text of the tools, because an answer is read by an AI.
const versionText = "If version_note is there, tell the user what it says."

// Tools are the two tools for the devices that ask gives. first is the sentence with the kinds of devices they work for, and
// note says what the list of kinds leaves out.
func Tools(first, note string, ask func(ctx context.Context, device string) (Source, error)) []*sdk.Tool {
	return []*sdk.Tool{
		sdk.MustTool("list_settings", "Kinds of settings",
			first+"Which kinds of settings the relay can read, with the device's own names. Without search, a device with many kinds gives only its areas, and how many kinds each one has. Use it with search to find the kind for read_settings. For rules, addresses, services, address translation and VPN tunnels, take the tools that are made for them: they explain more. "+versionText,
			sdk.Read, func(ctx context.Context, a kindsArgs) (any, error) {
				d, err := ask(ctx, a.Device)
				if err != nil {
					return nil, err
				}
				return kindsOf(ctx, d, a.Search, note)
			}),
		sdk.MustTool("read_settings", "Read settings",
			first+"Reads one kind of setting with the device's own fields and values. Fields at the device's default are left out and only counted in fields_at_default. "+
				"\""+Secret+"\" stands in place of a password or key, and also of a value that only may be one. not_described names fields that the relay leaves out because it knows nothing about them: tell the user when that matters. "+
				"With describe you get which fields there are, from a FortiGate also what they mean and which values they take. This tool only reads. If note is there, tell the user what it says. "+versionText,
			sdk.Read, func(ctx context.Context, a readArgs) (any, error) {
				if a.Offset < 0 || a.Limit < 0 || a.Limit > most {
					return nil, fmt.Errorf("offset must be 0 or more, and limit at most %d", most)
				}
				d, err := ask(ctx, a.Device)
				if err != nil {
					return nil, err
				}
				return read(ctx, d, a)
			}),
	}
}

// atOnce is how many kinds the answer to a question without a search names.
const atOnce = 100

func kindsOf(ctx context.Context, d Source, search, note string) (*Kinds, error) {
	version, err := d.VersionNote(ctx)
	if err != nil {
		return nil, err
	}
	out := &Kinds{VersionNote: version, Device: d.Name(), Kinds: Matching(d.Kinds(), search), Note: note}
	if search == "" && len(out.Kinds) > atOnce {
		out.Areas = map[string]int{}
		for _, k := range out.Kinds {
			area, _, _ := strings.Cut(k, "/")
			area, _, _ = strings.Cut(area, ".")
			out.Areas[area]++
		}
		out.Kinds = []string{}
	}
	return out, nil
}

func read(ctx context.Context, d Source, a readArgs) (*Settings, error) {
	k, err := d.Describe(ctx, a.Kind)
	if err != nil {
		return nil, err
	}
	out := &Settings{Device: d.Name(), Kind: k.Name, Key: k.Key}
	if out.VersionNote, err = d.VersionNote(ctx); err != nil {
		return nil, err
	}
	if a.Describe {
		out.Fields = k.About()
		return out, nil
	}
	all, err := d.Read(ctx, k)
	var partial Partial
	if errors.As(err, &partial) {
		out.Note = fmt.Sprintf("%d of %d, this key may not see the rest", len(all), partial.Of)
		err = nil
	}
	if err != nil {
		return nil, err
	}
	if a.Entry != "" && !k.Single {
		one, err := k.Find(all, a.Entry)
		if err != nil {
			return nil, err
		}
		all = []map[string]any{one}
	}
	if a.Limit == 0 {
		a.Limit = usual
	}
	out.Total, out.Offset = len(all), min(a.Offset, len(all))
	end := min(out.Offset+a.Limit, len(all))
	out.More = end < len(all)
	for _, one := range all[out.Offset:end] {
		out.Entries = append(out.Entries, k.Show(one, a.All))
	}
	return out, nil
}

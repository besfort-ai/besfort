// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/besfort-ai/besfort/internal/anysetting"
)

// kindsText holds what OPNsense 26.7 has, and the five fields named scrub that the rules of 27.1 have as well. First its rights with their names, then for each kind a line with its name, list or page, the address, the right it
// needs and the name around the answer of a page, and below it the fields with their types. It comes from OPNsense's
// public source. A field that isn't in it is not shown.
//
//go:embed kinds.txt
var kindsText string

// aKind is one kind of setting of OPNsense.
type aKind struct {
	anysetting.Kind
	path, right, around string
	lists               []string // of a page: the lists in it, which are kinds of their own
}

var kinds = readKinds(kindsText)

func readKinds(text string) map[string]*aKind {
	all, rights := map[string]*aKind{}, map[string]string{}
	var k *aKind
	for line := range strings.Lines(text) {
		f := strings.Fields(line)
		switch {
		case f[0] == "=":
			rights[f[1]] = `"` + strings.Join(f[2:], " ") + `"`
		case len(f) == 5 && line[0] != ' ':
			k = &aKind{path: f[2], right: rights[f[3]], around: f[4]}
			k.Name, k.Single = f[0], f[1] == "page"
			if !k.Single {
				k.Key = "uuid"
				k.Fields = []anysetting.Field{{Name: "uuid", Type: "id", ReadOnly: true, Harmless: true}}
			}
			all[k.Name] = k
		case len(f) == 2 && f[1] == "list":
			k.lists = append(k.lists, f[0])
		case len(f) >= 2:
			k.Fields = append(k.Fields, anysetting.Field{Name: f[0], Type: f[1], Secret: slices.Contains(f, "secret"), Harmless: slices.Contains(f, "harmless")})
		}
	}
	return all
}

func init() { // the gate lets these addresses through, too
	for _, k := range kinds {
		if _, there := readPaths[k.path]; !there {
			readPaths[k.path] = struct{ query, right string }{"", k.right}
		}
	}
}

// Settings are the other settings, as read_settings has them.
func (c *Client) Settings() anysetting.Source { return settingsOf{c} }

const settingsNote = "What OPNsense 26.7 has. Settings of plugins and of old pages without an API are missing."

type settingsOf struct{ *Client }

// Name implements [anysetting.Source].
func (s settingsOf) Name() string { return s.name }

// VersionNote implements [anysetting.Source].
func (s settingsOf) VersionNote(ctx context.Context) (string, error) {
	st, err := s.version(ctx)
	if err != nil {
		return "", err
	}
	return st.VersionNote, nil
}

// Kinds implements [anysetting.Source].
func (s settingsOf) Kinds() []string { return slices.Collect(maps.Keys(kinds)) }

// Describe implements [anysetting.Source]. OPNsense has no description of its own, so nothing is asked.
func (s settingsOf) Describe(_ context.Context, kind string) (*anysetting.Kind, error) {
	k := kinds[kind]
	if k == nil {
		return nil, fmt.Errorf("the relay doesn't know this kind of setting. list_settings has those that it can read")
	}
	return &k.Kind, nil
}

// Read implements [anysetting.Source].
func (s settingsOf) Read(ctx context.Context, kind *anysetting.Kind) ([]map[string]any, error) {
	k := kinds[kind.Name]
	if k.Single {
		var answer map[string]json.RawMessage
		if err := s.get(ctx, k.path, &answer); err != nil {
			return nil, err
		}
		var page map[string]any
		if err := json.Unmarshal(answer[k.around], &page); err != nil || page == nil {
			return nil, s.failed(k.path, fmt.Errorf("%w: it has no settings", ErrIncomplete))
		}
		for _, name := range k.lists {
			delete(page, name)
		}
		return []map[string]any{flat(page)}, nil
	}
	rows, err := list[map[string]any](context.WithValue(ctx, partialKey{}, true), s.Client, k.path)
	var partial anysetting.Partial
	isPartial := errors.As(err, &partial)
	if err != nil && !isPartial {
		return nil, err
	}
	for i, row := range rows {
		for name := range row {
			if strings.HasPrefix(name, "%") { // the same value in words for its page, also of a secret
				delete(row, name)
			}
		}
		rows[i] = flat(row)
	}
	if isPartial {
		return rows, partial
	}
	return rows, nil
}

// flat writes what stands inside of something as outside.inside, and a choice as what is chosen.
func flat(values map[string]any) map[string]any {
	out := map[string]any{}
	for name, v := range values {
		inside, ok := v.(map[string]any)
		if !ok {
			out[name] = v
			continue
		}
		if chosen, ok := choice(inside); ok {
			out[name] = chosen
			continue
		}
		for below, v := range flat(inside) {
			out[name+"."+below] = v
		}
	}
	return out
}

// choice reads the form in which OPNsense sends a field with several possible values: each with a mark whether it is taken.
func choice(all map[string]any) ([]string, bool) {
	chosen := []string{}
	for name, v := range all {
		one, _ := v.(map[string]any)
		mark, there := one["selected"]
		if !there {
			return nil, false
		}
		if m := fmt.Sprint(mark); (m == "1" || m == "true") && name != "" {
			chosen = append(chosen, name)
		}
	}
	slices.Sort(chosen)
	return chosen, len(all) > 0
}

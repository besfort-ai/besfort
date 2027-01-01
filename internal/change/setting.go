// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package change

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// Describer is a device that can also change its other settings. It says itself which fields a table has.
type Describer interface {
	// Setting is what the relay can change in this table. An error says why it changes nothing there.
	Setting(ctx context.Context, table string) (Object, error)
}

// Own is a field in the words of the device. Fits says which values it takes.
const Own = "own"

// IsSetting says whether an object is a table by the name that the device uses, such as system/ntp. The relay's own words have no slash.
func IsSetting(object string) bool { return strings.Contains(object, "/") }

// objectOf is what the relay can change of this kind.
func objectOf(ctx context.Context, d Device, name string) (Object, error) {
	if o, ok := d.Table()[name]; ok {
		return o, nil
	}
	if one, ok := d.(Describer); ok && IsSetting(name) {
		return one.Setting(ctx, name)
	}
	return Object{}, errors.New("the relay knows no such change")
}

// setting refuses a change of a setting where that isn't switched on, and one that does more than that.
func (r *Relay) setting(device string, steps []Step) error {
	switch {
	case !slices.ContainsFunc(steps, func(s Step) bool { return IsSetting(s.Object) }):
		return nil
	case len(steps) != 1:
		return errors.New("a setting is a change of its own. Prepare one change for each entry, and one for the rest")
	case r.Settings == nil:
		return errors.New("only rules, addresses and services can be changed on this device. An administrator of the relay's computer can allow more with any_setting in changes.json")
	case r.hides(device):
		return errors.New("hide_users_and_public_addresses is on for this device, and the preview of such a change would show them. Change it on the device")
	}
	return r.Settings(device)
}

// eachOf is a hash for each field, so that the relay can name the ones that are different later.
func eachOf(fields map[string]any) (map[string]string, error) {
	all := map[string]string{}
	for name, v := range fields {
		b, err := json.Marshal(v)
		if err != nil {
			return nil, err
		}
		all[name] = hash(b)
	}
	return all, nil
}

// Listed is a list of names for a text, cut after ten.
func Listed(all []string) string {
	if n := len(all); n > 10 {
		all = append(all[:10:10], fmt.Sprintf("and %d more", n-10))
	}
	return strings.Join(all, ", ")
}

// others says which fields of a setting are different from what was approved.
func (s Step) others(ctx context.Context, t Thing) string {
	now, err := eachOf(t.Fields)
	if err != nil || s.Each == nil {
		return ""
	}
	var wrong, more []string
	for _, v := range s.Values {
		if !t.has([]Value{v}) {
			wrong = append(wrong, v.Field)
		}
	}
	both := maps.Clone(s.Each)
	maps.Copy(both, now)
	for _, name := range slices.Sorted(maps.Keys(both)) {
		if s.Each[name] == now[name] || slices.ContainsFunc(s.Values, func(v Value) bool { return v.Field == name }) {
			continue
		}
		if shown(ctx, name) != nil {
			name = "a field whose name isn't shown"
		}
		more = append(more, name)
	}
	says := ""
	if len(wrong) != 0 {
		says = "Not as approved: " + Listed(wrong) + ". "
	}
	if len(more) != 0 {
		says += "Also different from before: " + Listed(more) + "."
	}
	return strings.TrimSpace(says)
}

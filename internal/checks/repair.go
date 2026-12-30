// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package checks

import "context"

// Change is the one change that repairs a finding, with the exact values for the tool prepare_change. It is only a
// proposal: nothing happens before somebody asks for it and a person approves it.
type Change struct {
	Device string       `json:"device"`
	Steps  []ChangeStep `json:"steps"`
	// Finding is the ID of the check, where the relay can look afterwards whether the finding is gone.
	Finding string `json:"finding,omitempty"`
}

// ChangeStep is one step of a [Change].
type ChangeStep struct {
	Action string              `json:"action"`
	Object string              `json:"object"`
	ID     string              `json:"id"`
	Fields map[string][]string `json:"fields,omitempty"`
}

// EditRule sets these fields of a rule.
func EditRule(device, id string, fields map[string][]string) *Change {
	return &Change{Device: device, Steps: []ChangeStep{{Action: "edit", Object: "rule", ID: id, Fields: fields}}}
}

// DeleteRule deletes a rule.
func DeleteRule(device, id string) *Change {
	return &Change{Device: device, Steps: []ChangeStep{{Action: "delete", Object: "rule", ID: id}}}
}

// Possible says whether somebody can ask for this change on its device now. A review without one proposes nothing.
type Possible func(ctx context.Context, c *Change) bool

// Repair puts the change into the finding. Without one it puts in the question of the check, when like is possible: a change
// of the kind that could follow from the answer.
func (p Possible) Repair(ctx context.Context, f *Finding, c *Check, change, like *Change) {
	switch {
	case p == nil:
	case change != nil:
		if p(ctx, change) {
			f.Change = change
		}
	case c.Ask != "" && p(ctx, like):
		f.Question = c.Ask
	}
}

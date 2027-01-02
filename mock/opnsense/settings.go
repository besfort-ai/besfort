// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense

import (
	"maps"
	"net/http"
	"slices"
	"strings"
)

// Part is a kind of setting that the key for changes can save, as OPNsense does it. Each part has its own names for that.
type Part struct {
	List, Set, Apply string // addresses below /api/
	Page             bool   // List reads one page
	Around           string // the name around the values
	// Makes is called with each entry before it is saved: what OPNsense itself makes of it.
	Makes func(row map[string]any)
	// Used is what was in the list at the last apply.
	Used []any
}

// Rows are the entries of a part as they are saved.
func (c *Changeable) Rows(p *Part) []any {
	c.mu.Lock()
	defer c.mu.Unlock()
	return copied(c.Answers[p.List].(list))
}

func copied(rows list) list {
	out := list{}
	for _, r := range rows {
		out = append(out, maps.Clone(r.(object)))
	}
	return out
}

// part answers a request about one of the parts. ok is false when it is about none of them.
func (c *Changeable) part(path string, r *http.Request) (answer object, ok bool) {
	for _, p := range c.Parts {
		if path == p.Apply {
			for _, one := range c.Parts { // all that is saved there, whoever saved it
				if one.Apply == p.Apply && !one.Page {
					one.Used = copied(c.Answers[one.List].(list))
				}
			}
			return object{"status": "ok"}, true
		}
		if p.Page {
			if path == p.Set {
				return c.savePage(p, r), true
			}
			continue
		}
		rows, _ := c.Answers[p.List].(list)
		id, set := strings.CutPrefix(path, p.Set+"/")
		if !set {
			continue
		}
		var body map[string]map[string]any
		if c.read(r, &body) != nil || body[p.Around] == nil {
			return object{"result": "failed"}, true
		}
		if c.Invalid != "" {
			return object{"result": "failed", "validations": object{p.Around + "." + c.Invalid: "not valid"}}, true
		}
		at := slices.IndexFunc(rows, func(r any) bool { return r.(object)["uuid"] == id })
		row := object{}
		if at >= 0 {
			row = maps.Clone(rows[at].(object))
		}
		row["uuid"] = id // also for an ID that it doesn't know: then it is a new one
		for name, v := range body[p.Around] {
			if _, known := row[name]; known || at < 0 {
				row[name] = v
			}
		}
		if p.Makes != nil {
			p.Makes(row)
		}
		rows = slices.Clone(rows)
		if at >= 0 {
			rows[at] = row
		} else {
			rows = append(rows, row)
		}
		c.Answers[p.List] = rows
		return object{"result": "saved", "uuid": id}, true
	}
	return nil, false
}

// savePage writes the values of a page over the ones that are there, also inside of something.
func (c *Changeable) savePage(p *Part, r *http.Request) object {
	var body object
	if c.read(r, &body) != nil {
		return object{"result": "failed"}
	}
	var over func(was, with object)
	over = func(was, with object) {
		for name, v := range with {
			if inside, ok := v.(object); ok {
				over(was[name].(object), inside)
				continue
			}
			was[name] = v
		}
	}
	over(c.Answers[p.List].(object), body)
	return object{"result": "saved"}
}

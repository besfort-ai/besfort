// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// Changeable is a firewall with a second key that may change its rules. Like OPNsense since 26.7, it saves first and
// loads the rules only with apply.
type Changeable struct {
	*Server
	Key, Secret string // for changes
	// Before is called ahead of each request, also of those that read. When it returns false, the line breaks there.
	Before func(r *http.Request) bool
	// After is called when a change is done and not yet answered. When it returns false, nobody gets the answer.
	After func(path string) bool
	// Summaries is what stands in an alias, by its name. A saved rule that uses the alias has it too.
	Summaries map[string]string
	// Refuse is the status that a change gets in place of being done.
	Refuse int

	// Says replaces the answer to a request whose address ends like this.
	Says map[string]Reply

	// Keeps means that the counters stay as they were until Fresh, as in the 5 minutes in which OPNsense keeps them.
	Keeps bool

	// Groups are the interfaces that stand for a group, each with its place among the rules, such as "300000".
	Groups map[string]string
	// Tables is what the firewall has loaded for each alias. The apply of the rules leaves it as it is.
	Tables map[string]string
	// Translates are the names of aliases that address translation uses.
	Translates []string
	// NewRule and NewAlias are what this version gives a new rule or alias besides, or in place of, the fields of 26.7.11. With nil
	// it doesn't have the field.
	NewRule, NewAlias map[string]any
	// Bodies are the rules and aliases that arrived, word for word.
	Bodies []string
	// Invalid is a field that OPNsense doesn't take.
	Invalid string
	// Parts are other settings that can be changed.
	Parts []*Part

	mu   sync.Mutex
	sent []string
}

// Reply is an answer that a test makes up. Does says that the firewall still does what was asked.
type Reply struct {
	Status int // 200 when it is 0
	Body   string
	Does   bool
}

const (
	rulesAt   = "firewall/filter/search_rule"
	aliasesAt = "firewall/alias/search_item"
)

func (c *Changeable) aliasWith(field, is string) object {
	for _, r := range c.Answers[aliasesAt].(list) {
		if r := r.(object); r[field] == is {
			return r
		}
	}
	return nil
}

// Alias is a copy of an alias as it is saved, and nil when nobody has this name.
func (c *Changeable) Alias(name string) map[string]any {
	c.mu.Lock()
	defer c.mu.Unlock()
	return maps.Clone(c.aliasWith("name", name))
}

// EditAlias changes an alias as another admin would who does not apply it.
func (c *Changeable) EditAlias(name string, fields map[string]any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	maps.Copy(c.aliasWith("name", name), fields)
}

func (c *Changeable) uses(alias string) bool {
	in := slices.ContainsFunc(c.Answers[rulesAt].(list), func(r any) bool {
		return slices.ContainsFunc([]string{"source_net", "source_port", "destination_net", "destination_port"}, func(k string) bool {
			return slices.Contains(strings.Split(fmt.Sprint(r.(object)[k]), ","), alias)
		})
	})
	return in || c.sourceUses(alias) || slices.Contains(c.Translates, alias) || slices.ContainsFunc(c.Answers[aliasesAt].(list), func(r any) bool {
		return slices.Contains(strings.Split(fmt.Sprint(r.(object)["content"]), "\n"), alias)
	})
}

// setAlias saves the fields that somebody sent and keeps the others. An ID that nobody has makes a new alias.
// https://github.com/opnsense/core/blob/26.7.11/src/opnsense/mvc/app/controllers/OPNsense/Firewall/Api/AliasController.php
func (c *Changeable) setAlias(id string, r *http.Request) object {
	var body struct {
		Alias map[string]string `json:"alias"`
	}
	if c.read(r, &body) != nil || body.Alias == nil {
		return object{"result": "failed"}
	}
	one := maps.Clone(c.aliasWith("uuid", id))
	fresh := one == nil
	if fresh {
		one = object{"uuid": id, "enabled": "1", "name": "", "type": "", "%type": "", "path_expression": "", "proto": "", "interface": "", "counters": "0", "updatefreq": "", "content": "",
			"password": "", "username": "", "authtype": "", "expire": "", "categories": "", "current_items": "", "last_updated": "", "description": "", "categories_uuid": list{}}
		with(one, c.NewAlias)
	}
	for k, v := range body.Alias {
		if _, ok := one[k]; !ok {
			continue // OPNsense passes over what it doesn't know
		}
		if one[k] = v; k == "type" {
			one["%type"] = v
		}
	}
	bad := object{}
	if one["name"] == "" || c.Invalid == "name" {
		bad["alias.name"] = "not valid"
	}
	if one["type"] == "" {
		bad["alias.type"] = "not valid"
	}
	if other := c.aliasWith("name", one["name"].(string)); other != nil && other["uuid"] != id {
		bad["alias.name"] = "An alias with this name already exists."
	}
	for line := range strings.SplitSeq(one["content"].(string), "\n") {
		if strings.ContainsAny(line, " ,") || one["type"] == "port" && strings.Contains(line, "-") || c.Invalid == "content" {
			bad["alias.content"] = "not valid"
		}
	}
	if len(bad) != 0 {
		return object{"result": "failed", "validations": bad}
	}
	if fresh {
		c.Answers[aliasesAt] = append(slices.Clone(c.Answers[aliasesAt].(list)), one)
	} else {
		maps.Copy(c.aliasWith("uuid", id), one)
	}
	return object{"result": "saved"}
}

// read keeps the body and reads it.
func (c *Changeable) read(r *http.Request, into any) error {
	b, err := io.ReadAll(r.Body)
	c.Bodies = append(c.Bodies, string(b))
	return cmp.Or(err, json.Unmarshal(b, into))
}

// with writes fields into an object. nil takes one out.
func with(o object, fields map[string]any) {
	maps.Copy(o, fields)
	maps.DeleteFunc(o, func(_ string, v any) bool { return v == nil })
}

// Becomes makes the firewall another version: each rule and alias that somebody made gets these fields. nil takes one out.
func (c *Changeable) Becomes(version string, rule, alias map[string]any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.Answers["diagnostics/system/system_information"].(object)["versions"] = list{"OPNsense " + version + "-amd64"}
	c.NewRule, c.NewAlias = rule, alias
	for _, r := range c.Answers[rulesAt].(list) {
		if r := r.(object); r["legacy"] != true {
			with(r, rule)
		}
	}
	for _, a := range c.Answers[aliasesAt].(list) {
		with(a.(object), alias)
	}
}

func (c *Changeable) row(id string) object {
	for _, r := range c.Answers[rulesAt].(list) {
		if r := r.(object); r["uuid"] == id {
			return r
		}
	}
	return nil
}

// Edit changes a rule as another admin would who does not apply it. nil takes a field out.
func (c *Changeable) Edit(id string, fields map[string]any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	row := c.row(id)
	maps.Copy(row, fields)
	maps.DeleteFunc(row, func(_ string, v any) bool { return v == nil })
}

// Rule is a copy of a rule as it is saved.
func (c *Changeable) Rule(id string) map[string]any {
	c.mu.Lock()
	defer c.mu.Unlock()
	return maps.Clone(c.row(id))
}

// Sent are the addresses of the changes that arrived.
func (c *Changeable) Sent() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.sent)
}

// Apply loads the saved rules.
func (c *Changeable) Apply() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sort()
	c.apply()
}

// Fresh is Apply after the time in which the counters stay.
func (c *Changeable) Fresh() { c.Apply() }

func (c *Changeable) apply() {
	for _, r := range c.Answers[rulesAt].(list) {
		r := r.(object)
		if r["legacy"] == true {
			continue
		}
		if r["enabled"] == "1" && r["prio_group"] != "600000" {
			if r["pf_rules"] == nil {
				maps.Copy(r, object{"evaluations": 0, "packets": 0, "bytes": 0, "states": 0, "pf_rules": 1})
			}
			continue
		}
		for _, k := range []string{"evaluations", "packets", "bytes", "states", "pf_rules"} {
			delete(r, k)
		}
	}
}

// ServeHTTP implements http.Handler.
func (c *Changeable) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if c.Before != nil && !c.Before(r) {
		panic(http.ErrAbortHandler)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for end, a := range c.Says {
		if !strings.HasSuffix(r.URL.Path, end) {
			continue
		}
		if a.Does {
			c.answer(httptest.NewRecorder(), r)
		} else if r.Method == http.MethodPost {
			c.sent = append(c.sent, strings.TrimPrefix(r.URL.Path, "/api/"))
		}
		w.Header().Set("Content-Type", "application/json; charset=UTF-8")
		w.WriteHeader(max(a.Status, http.StatusOK))
		_, _ = w.Write([]byte(a.Body))
		return
	}
	c.answer(w, r)
}

func (c *Changeable) answer(w http.ResponseWriter, r *http.Request) {
	key, secret, _ := r.BasicAuth()
	if r.Method != http.MethodPost || key != c.Key || secret != c.Secret {
		c.Server.ServeHTTP(w, r)
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/api/")
	c.sent = append(c.sent, path)
	w.Header().Set("Content-Type", "application/json; charset=UTF-8")
	if c.Refuse != 0 {
		w.WriteHeader(c.Refuse)
		_ = json.NewEncoder(w).Encode(object{"status": c.Refuse, "message": "User relay denied for write access (user-config-readonly set)"})
		return
	}
	answer := object{"status": "OK\n\n"}
	if toggle, ok := strings.CutPrefix(path, "firewall/filter/toggle_rule/"); ok {
		id, to, _ := strings.Cut(toggle, "/")
		rule := c.row(id)
		if rule == nil {
			answer = object{"result": "failed"}
		} else {
			answer = object{"result": map[string]string{"0": "Disabled", "1": "Enabled"}[to], "changed": rule["enabled"] != to}
			rule["enabled"] = to
		}
	} else if toggle, ok := strings.CutPrefix(path, "firewall/filter/toggle_rule_log/"); ok {
		id, to, _ := strings.Cut(toggle, "/")
		answer = object{"status": "ok"}
		c.row(id)["log"] = to
	} else if id, ok := strings.CutPrefix(path, "firewall/filter/set_rule/"); ok {
		answer = c.set(id, r)
	} else if id, ok := strings.CutPrefix(path, "firewall/filter/del_rule/"); ok {
		answer = object{"result": "not found"}
		if c.row(id) != nil {
			answer = object{"result": "deleted"}
			c.Answers[rulesAt] = slices.DeleteFunc(slices.Clone(c.Answers[rulesAt].(list)), func(r any) bool { return r.(object)["uuid"] == id })
		}
	} else if two, ok := strings.CutPrefix(path, "firewall/filter/move_rule_before/"); ok {
		id, target, _ := strings.Cut(two, "/")
		if !c.move(id, target) {
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(object{"errorMessage": "Cannot move rules between priority groups."})
			return
		}
		answer = object{"status": "ok"}
	} else if id, ok := strings.CutPrefix(path, "firewall/alias/set_item/"); ok {
		answer = c.setAlias(id, r)
	} else if id, ok := strings.CutPrefix(path, "firewall/alias/del_item/"); ok {
		answer = object{"result": "not found"}
		if one := c.aliasWith("uuid", id); one != nil {
			if c.uses(one["name"].(string)) {
				w.WriteHeader(http.StatusInternalServerError)
				_ = json.NewEncoder(w).Encode(object{"errorMessage": "Cannot delete alias. Currently in use by somebody", "errorTitle": "Alias in use"})
				return
			}
			answer = object{"result": "deleted"}
			c.Answers[aliasesAt] = slices.DeleteFunc(slices.Clone(c.Answers[aliasesAt].(list)), func(r any) bool { return r.(object)["uuid"] == id })
		}
	} else if path == "firewall/filter/apply" || path == "firewall/alias/reconfigure" {
		if !c.Keeps {
			c.apply()
		}
		if path != "firewall/filter/apply" {
			c.Tables = map[string]string{}
			for _, r := range c.Answers[aliasesAt].(list) {
				c.Tables[r.(object)["name"].(string)] = fmt.Sprint(r.(object)["content"])
			}
			answer = object{"status": "ok"}
		}
	} else if said, ok := c.part(path, r); ok {
		answer = said
	} else {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if c.After != nil && !c.After(path) {
		panic(http.ErrAbortHandler)
	}
	_ = json.NewEncoder(w).Encode(answer)
}

// set saves a rule, and makes a new one when nobody has this ID. The fields that nobody sent have the values of a new rule.
func (c *Changeable) set(id string, r *http.Request) object {
	var body struct {
		Rule map[string]string `json:"rule"`
	}
	if c.read(r, &body) != nil || body.Rule == nil {
		return object{"result": "failed"}
	}
	if c.Invalid != "" {
		return object{"result": "failed", "validations": object{"rule." + c.Invalid: "not valid"}}
	}
	// It takes one address, of the same kind as the rule, or several names.
	// https://github.com/opnsense/core/blob/26.7.11/src/opnsense/mvc/app/models/OPNsense/Firewall/Filter.php
	for _, k := range []string{"source_net", "destination_net"} {
		all := strings.Split(body.Rule[k], ",")
		for _, one := range all {
			six := strings.Contains(one, ":")
			if number := six || strings.Trim(one, "0123456789./") == ""; number && (len(all) > 1 || body.Rule["ipprotocol"] != map[bool]string{false: "inet", true: "inet6"}[six]) {
				return object{"result": "failed", "validations": object{"rule." + k: "not valid"}}
			}
		}
	}
	row := c.row(id)
	if row == nil {
		row = Rule(1, "400000", object{"uuid": id, "source_net": "any"})
		for _, k := range []string{"evaluations", "packets", "bytes", "states", "pf_rules"} {
			delete(row, k)
		}
		with(row, c.NewRule)
		c.Answers[rulesAt] = append(slices.Clone(c.Answers[rulesAt].(list)), row)
	}
	for k, v := range body.Rule {
		if _, ok := row[k]; !ok {
			continue // OPNsense passes over what it doesn't know
		}
		if _, ok := row["%"+k]; ok && row[k] != v {
			row["%"+k] = cmp.Or(display[k+" "+v], v)
		}
		row[k] = v
		if text := c.Summaries[v]; text != "" {
			row["alias_meta_"+k] = list{object{"value": v, "summary": text}}
		}
	}
	row["audit"] = "somebody saved it"
	row["prio_group"] = c.group(row)
	c.sort()
	return object{"result": "saved", "uuid": id}
}

// display are the words that OPNsense shows for a value.
var display = map[string]string{"action pass": "Pass", "action block": "Block", "action reject": "Reject", "direction in": "In", "direction out": "Out", "direction any": "Both",
	"ipprotocol inet": "IPv4", "ipprotocol inet6": "IPv6", "ipprotocol inet46": "any", "interface lan": "LAN", "interface wan": "WAN"}

func (c *Changeable) group(row object) string {
	name := fmt.Sprint(row["interface"])
	switch {
	case name == "" || strings.Contains(name, ","):
		return "200000"
	case c.Groups[name] != "":
		return c.Groups[name]
	}
	return "400000"
}

// sort puts the rules in the order in which OPNsense shows them.
func (c *Changeable) sort() {
	all := c.Answers[rulesAt].(list)
	for _, r := range all {
		if r := r.(object); r["legacy"] != true {
			r["sort_order"] = fmt.Sprintf("%s.0%06s", r["prio_group"], r["sequence"])
		}
	}
	slices.SortStableFunc(all, func(a, b any) int {
		return strings.Compare(fmt.Sprint(a.(object)["sort_order"]), fmt.Sprint(b.(object)["sort_order"]))
	})
}

// move gives the rule a number right before the target, and others behind it new ones when there is no room.
// https://github.com/opnsense/core/blob/26.7.11/src/opnsense/mvc/app/controllers/OPNsense/Firewall/Api/FilterBaseController.php
func (c *Changeable) move(id, target string) bool {
	one, before := c.row(id), c.row(target)
	if one == nil || before == nil || id == target || one["prio_group"] != before["prio_group"] {
		return false
	}
	c.sort()
	const step = 50
	previous, start, next := 0, 0, 0
	for _, r := range c.Answers[rulesAt].(list) {
		r := r.(object)
		if r["legacy"] == true || r["prio_group"] != one["prio_group"] || r["uuid"] == id {
			continue
		}
		n, _ := strconv.Atoi(fmt.Sprint(r["sequence"]))
		if start == 0 {
			if r["uuid"] != target {
				previous = n
				continue
			}
			if start = previous + 1; n >= start+1 {
				break
			}
			if start = 1; previous != 0 {
				start = previous + step
			}
			next = start + step
		}
		if n >= next {
			break
		}
		r["sequence"] = strconv.Itoa(next)
		next += step
	}
	one["sequence"] = strconv.Itoa(start)
	c.sort()
	return true
}

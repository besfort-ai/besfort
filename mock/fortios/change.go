// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortios

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
)

const allPolicies = "/api/v2/cmdb/firewall/policy"

// Changeable is a FortiGate with a second key that may change its policies. The key of Server reads them, and it changes nothing.
// The second key reads nothing here, so that a test notices when the relay reads with it.
type Changeable struct {
	*Server
	Key string // the key for changes
	// Reads are the lists that the key for changes may read, by their address. The others answer 403. With nil, the FortiGate refuses this
	// key when it reads.
	Reads []string
	// Before is called ahead of each request for a rule or one of Objects. When it returns false, the line breaks there.
	Before func(r *http.Request) bool
	// After is called when a change is done and not yet answered. When it returns false, nobody gets the answer.
	After func() bool
	// New is what this version gives a new rule or object besides, or in place of, the fields of 7.4.14, by the address of the list.
	// With nil it doesn't have the field.
	New map[string]map[string]any
	// Refuse is the status that a change gets in place of being done.
	Refuse int

	mu    sync.Mutex
	Rules map[int]map[string]any
	Order []int    // the numbers of the rules as they stand in the list. Empty is by number
	Puts  []string // the body of each change that arrived, and for one without a body its method and address
	// Names are the objects that are there. A rule that names another one is refused. Empty takes everything.
	Names []string
	// Objects are addresses, services and groups, by the address of their list and their name. Those of the fixtures are there, too,
	// but nobody can change them.
	Objects map[string]map[string]map[string]any
	// Elsewhere is how often something else than a rule or a group uses an object, such as a VPN, by its name.
	Elsewhere map[string]int
	// Cut says whether the line to the FortiGate is down now. Then no request gets there.
	Cut func() bool
	// Also is what a change of a table besides these sets in the entry, too, as FortiOS does with fields that depend on each other.
	Also map[string]any
	// Says is what the answer to a change of a table has besides, done or refused, such as a value of the entry.
	Says map[string]any
	// Used is what uses an entry of a table besides these, by the table and the entry, such as "router/static 2". Each one is a table, an
	// entry and a field. An entry in use is not deleted.
	Used map[string][][3]string
	// NoCount leaves out how often an entry is used.
	NoCount bool
	// Refuses says for one change of a table besides these whether the FortiGate refuses it.
	Refuses func(r *http.Request) bool
}

// SetEntry changes an entry of any table, or its only page, as another admin would. id is the value of the field that names it.
func (c *Changeable) SetEntry(table, id string, fields map[string]any) bool {
	c.Server.mu.Lock()
	defer c.Server.mu.Unlock()
	path := "/api/v2/cmdb/" + table
	var about struct{ Mkey string }
	_ = json.Unmarshal([]byte(descriptions[path]), &about)
	var page map[string]any
	if about.Mkey == "" && id == "" && json.Unmarshal(c.results[path], &page) == nil {
		maps.Copy(page, fields)
		c.results[path], _ = json.Marshal(page)
		return true
	}
	var list []map[string]any
	_ = json.Unmarshal(c.results[path], &list)
	for _, one := range list {
		if fmt.Sprint(one[about.Mkey]) == id && id != "" {
			maps.Copy(one, fields)
			c.results[path], _ = json.Marshal(list)
			return true
		}
	}
	return false
}

// list runs do with the entries of a table, and keeps what it gives back. key is the field that names an entry.
func (c *Changeable) list(table string, do func(list []map[string]any, key string, all map[string]descriptionOf) []map[string]any) bool {
	c.Server.mu.Lock()
	defer c.Server.mu.Unlock()
	path := "/api/v2/cmdb/" + table
	var about struct {
		Mkey     string
		Children map[string]descriptionOf
	}
	_ = json.Unmarshal([]byte(descriptions[path]), &about)
	var list []map[string]any
	if about.Mkey == "" || json.Unmarshal(c.results[path], &list) != nil {
		return false
	}
	if list = do(list, about.Mkey, about.Children); list == nil {
		return false
	}
	c.results[path], _ = json.Marshal(list)
	return true
}

type descriptionOf struct {
	Category string
	Type     string
	Default  any
}

// AddEntry puts a new entry at the end of a table, with the defaults of the FortiGate and with what Also has, and says what names it.
func (c *Changeable) AddEntry(table string, fields map[string]any) (id string, ok bool) {
	ok = c.list(table, func(list []map[string]any, key string, all map[string]descriptionOf) []map[string]any {
		id = fmt.Sprint(fields[key])
		if fields[key] == nil || slices.ContainsFunc(list, func(one map[string]any) bool { return fmt.Sprint(one[key]) == id }) {
			return nil
		}
		one := map[string]any{"q_origin_key": fields[key]}
		for name, f := range all {
			if one[name] = f.Default; f.Category == "table" {
				one[name] = []any{}
			} else if f.Default == nil {
				one[name] = ""
			} else if f.Type == "integer" {
				one[name] = json.Number(fmt.Sprint(f.Default))
			}
		}
		maps.Copy(one, fields)
		maps.Copy(one, c.Also)
		return append(list, one)
	})
	return id, ok
}

// DeleteEntry takes an entry out of a table.
func (c *Changeable) DeleteEntry(table, id string) bool {
	return c.list(table, func(list []map[string]any, key string, _ map[string]descriptionOf) []map[string]any {
		n := len(list)
		if list = slices.DeleteFunc(list, func(one map[string]any) bool { return fmt.Sprint(one[key]) == id }); len(list) == n {
			return nil
		}
		return list
	})
}

// MoveEntry puts an entry right before or right after another one.
func (c *Changeable) MoveEntry(table, id, before, after string) bool {
	return c.list(table, func(list []map[string]any, key string, _ map[string]descriptionOf) []map[string]any {
		at := func(id string) int {
			return slices.IndexFunc(list, func(one map[string]any) bool { return fmt.Sprint(one[key]) == id })
		}
		from := at(id)
		if from < 0 || at(before+after) < 0 {
			return nil
		}
		one := list[from]
		list = slices.Delete(list, from, from+1)
		to := at(before + after)
		if after != "" {
			to++
		}
		return slices.Insert(list, to, one)
	})
}

// uses answers the questions for what uses an entry of a table that the mock describes: the count in its list, and the places.
func (c *Changeable) uses(r *http.Request, lab func(path string) json.RawMessage) (json.RawMessage, int) {
	q := r.URL.Query()
	if r.URL.Path == PathUsage {
		using := []any{}
		for _, one := range c.Used[q.Get("q_path")+"/"+q.Get("q_name")+" "+q.Get("mkey")] {
			area, name, _ := strings.Cut(one[0], "/")
			using = append(using, map[string]any{"path": area, "name": name, "mkey": one[1], "attribute": one[2]})
		}
		b, _ := json.Marshal(map[string]any{"currently_using": using, "can_use": []any{}})
		return b, http.StatusOK
	}
	var about struct{ Mkey string }
	if q.Get("with_meta") != "1" || json.Unmarshal([]byte(descriptions[r.URL.Path]), &about) != nil || about.Mkey == "" || c.NoCount {
		return nil, 0
	}
	var list []map[string]any
	_ = json.Unmarshal(lab(r.URL.Path), &list)
	for _, one := range list {
		one["q_ref"] = len(c.Used[strings.TrimPrefix(r.URL.Path, "/api/v2/cmdb/")+" "+fmt.Sprint(one[about.Mkey])])
	}
	b, _ := json.Marshal(list)
	return b, http.StatusOK
}

// PathUsage is where a FortiGate says what uses an entry.
const PathUsage = "/api/v2/monitor/system/object/usage"

// Entries are the entries of any table as they are now, as JSON.
func (c *Changeable) Entries(table string) string {
	c.Server.mu.Lock()
	defer c.Server.mu.Unlock()
	return string(c.results["/api/v2/cmdb/"+table])
}

// changeEntry changes one of the tables that the mock describes.
func (c *Changeable) changeEntry(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	b, _ := io.ReadAll(r.Body)
	c.Puts = append(c.Puts, string(b))
	answer := func(code int, all map[string]any) {
		maps.Copy(all, c.Says)
		all["http_status"] = code
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(all)
	}
	if c.Refuse != 0 {
		answer(c.Refuse, map[string]any{"status": "error"})
		return
	}
	if c.Refuses != nil && c.Refuses(r) {
		sayNo(w, r.Method)
		return
	}
	parts := append(strings.SplitN(strings.TrimPrefix(r.URL.Path, "/api/v2/cmdb/"), "/", 3), "", "") // the area, the table, the entry
	id := parts[2]
	var fields map[string]any
	if len(b) != 0 && json.Unmarshal(b, &fields) != nil {
		writeStatus(w, http.StatusBadRequest)
		return
	}
	table, ok := parts[0]+"/"+parts[1], false
	switch q := r.URL.Query(); {
	case r.Method == http.MethodPost && id == "" && fields != nil:
		id, ok = c.AddEntry(table, fields)
	case r.Method == http.MethodDelete && id != "":
		ok = len(c.Used[table+" "+id]) == 0 && c.DeleteEntry(table, id)
	case r.Method == http.MethodPut && q.Get("action") == "move":
		ok = c.MoveEntry(table, id, q.Get("before"), q.Get("after"))
	case r.Method == http.MethodPut && fields != nil:
		maps.Copy(fields, c.Also)
		if !c.SetEntry(table, id, fields) {
			writeStatus(w, http.StatusNotFound)
			return
		}
		ok = true
	}
	if !ok {
		sayNo(w, r.Method)
		return
	}
	if c.After != nil && !c.After() {
		panic(http.ErrAbortHandler)
	}
	answer(http.StatusOK, map[string]any{"http_method": r.Method, "mkey": id, "status": "success", "vdom": r.URL.Query().Get("vdom"), "version": c.Version})
}

// The lists of Objects, each with the fields of its own list and of the rules that can name an entry.
const (
	Addresses     = "/api/v2/cmdb/firewall/address"
	AddressGroups = "/api/v2/cmdb/firewall/addrgrp"
	Services      = "/api/v2/cmdb/firewall.service/custom"
	ServiceGroups = "/api/v2/cmdb/firewall.service/group"
)

// Object is a copy of an address, a service or a group as it is now.
func (c *Changeable) Object(list, name string) map[string]any {
	c.mu.Lock()
	defer c.mu.Unlock()
	return maps.Clone(c.Objects[list][name])
}

// SetObject makes or changes an address, a service or a group as another admin would. Without fields it goes away.
func (c *Changeable) SetObject(list, name string, fields map[string]any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.Objects[list] == nil {
		if c.Objects == nil {
			c.Objects = map[string]map[string]map[string]any{}
		}
		c.Objects[list] = map[string]map[string]any{}
	}
	switch {
	case fields == nil:
		delete(c.Objects[list], name)
	case c.Objects[list][name] == nil:
		c.Objects[list][name] = object(list, name, fields)
	default:
		maps.Copy(c.Objects[list][name], fields)
	}
}

// object is an entry with all the fields that a FortiGate 7.4.14 sends for it.
func object(list, name string, fields map[string]any) map[string]any {
	texts, lists := map[string]string{
		Addresses: `allow-routing associated-interface clearpass-spt comment country dirty fabric-object filter hw-model hw-vendor interface
node-ip-only obj-id obj-type os sdn sdn-addr-type sub-type sw-version tag-detection-level tag-type type uuid`,
		AddressGroups: `allow-routing category comment exclude fabric-object type uuid`,
		Services: `app-service-type category check-reset-range comment fabric-object fqdn helper iprange protocol proxy session-ttl uuid
tcp-portrange udp-portrange sctp-portrange`,
		ServiceGroups: `comment fabric-object proxy uuid`,
	}[list], map[string]string{
		Addresses: `fsso-group list macaddr tagging`, AddressGroups: `exclude-member member tagging`, Services: `app-category application`, ServiceGroups: `member`,
	}[list]
	all := map[string]any{"color": 0}
	for _, f := range strings.Fields(map[string]string{
		Addresses: `cache-ttl route-tag`, Services: `tcp-halfclose-timer tcp-halfopen-timer tcp-rst-timer tcp-timewait-timer udp-idle-timer uuid-idx`, ServiceGroups: `uuid-idx`,
	}[list]) {
		all[f] = 0
	}
	for _, f := range strings.Fields(texts) {
		all[f] = ""
	}
	for _, f := range strings.Fields(lists) {
		all[f] = []any{}
	}
	if _, ok := all["allow-routing"]; ok {
		all["allow-routing"] = "disable" // what a new one has
	}
	maps.Copy(all, fields)
	all["name"], all["q_origin_key"], all["uuid"] = name, name, "made anew"
	return all
}

// fresh gives a new entry what this version has besides. What was sent stays.
func fresh(all, sent, more map[string]any) map[string]any {
	for name, v := range more {
		if _, ok := sent[name]; !ok || v == nil {
			all[name] = v
		}
		if v == nil {
			delete(all, name)
		}
	}
	return all
}

// Policies is the address of the list of rules.
const Policies = allPolicies

// Becomes makes the FortiGate another version: each rule and object gets these fields, by the address of its list. nil takes one out.
func (c *Changeable) Becomes(version string, fields map[string]map[string]any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.Version, c.New = version, fields
	for _, r := range c.Rules {
		fresh(r, nil, fields[allPolicies])
	}
	for list, all := range c.Objects {
		for _, o := range all {
			fresh(o, nil, fields[list])
		}
	}
}

// mark writes into each entry of a list what FortiOS writes there.
func mark(fields map[string]any) {
	for _, v := range fields {
		entries, _ := v.([]any)
		for _, one := range entries {
			if m, ok := one.(map[string]any); ok && m["name"] != nil {
				m["q_origin_key"] = m["name"]
			}
		}
	}
}

// inUse says whether something uses this entry. FortiOS keeps it then.
func (c *Changeable) inUse(list, name string) bool { return c.usesOf(list, name) != 0 }

// usesOf counts the places that name this entry: in rules, in groups, and elsewhere.
func (c *Changeable) usesOf(list, name string) (n int) {
	named := func(o map[string]any, fields ...string) {
		for _, f := range fields {
			b, _ := json.Marshal(o[f])
			var all []struct{ Name string }
			_ = json.Unmarshal(b, &all)
			for _, one := range all {
				if one.Name == name {
					n++
				}
			}
		}
	}
	rule, group := []string{"service"}, ServiceGroups
	if list == Addresses || list == AddressGroups {
		rule, group = []string{"srcaddr", "dstaddr"}, AddressGroups
	}
	for _, r := range c.Rules {
		named(r, rule...)
	}
	for _, g := range c.Objects[group] {
		named(g, "member", "exclude-member")
	}
	return n + c.Elsewhere[name]
}

// at says which list of the rules or of Objects a request is about, and which entry of it. Without one, it is about the whole list.
func at(r *http.Request) (list, id string, one, ok bool) {
	for _, list := range []string{allPolicies, Addresses, AddressGroups, Services, ServiceGroups} {
		if r.URL.Path == list {
			return list, "", false, true
		}
		if id, one := strings.CutPrefix(r.URL.EscapedPath(), list+"/"); one {
			id, _ = url.PathUnescape(id)
			return list, id, true, true
		}
	}
	return "", "", false, false
}

// live are the rules or Objects that a request reads, as they are now.
func (c *Changeable) live(r *http.Request, lab func(path string) json.RawMessage) (json.RawMessage, int) {
	list, id, one, ok := at(r)
	if !ok {
		return c.uses(r, lab)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	found := []any{}
	if list == allPolicies {
		for _, n := range c.order() {
			if !one || strconv.Itoa(n) == id {
				found = append(found, c.Rules[n])
			}
		}
	} else {
		all := maps.Clone(c.Objects[list])
		if all == nil {
			all = map[string]map[string]any{}
		}
		var others []map[string]any
		_ = json.Unmarshal(lab(list), &others)
		for _, o := range others {
			if name, _ := o["name"].(string); all[name] == nil {
				all[name] = fresh(object(list, name, o), nil, c.New[list])
			}
		}
		for _, name := range slices.Sorted(maps.Keys(all)) {
			if one && name != id {
				continue
			}
			entry := maps.Clone(all[name])
			if !one && r.URL.Query().Get("with_meta") == "1" {
				for _, f := range []string{"q_class", "q_global_entry", "q_mkey_type", "q_name", "q_no_edit", "q_no_rename", "q_path", "q_static", "q_type"} {
					entry[f] = "about the entry"
				}
				entry["q_ref"] = c.usesOf(list, name)
			}
			found = append(found, entry)
		}
	}
	if one && len(found) == 0 {
		return nil, http.StatusNotFound
	}
	b, err := json.Marshal(found)
	if err != nil {
		return nil, http.StatusInternalServerError
	}
	return b, http.StatusOK
}

// changeObject changes one of the lists of Objects.
func (c *Changeable) changeObject(w http.ResponseWriter, r *http.Request, list string, name string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	all := c.Objects[list]
	if name != "" && all[name] == nil {
		writeStatus(w, http.StatusNotFound)
		return
	}
	answer := map[string]any{"http_method": r.Method, "mkey": name, "vdom": r.URL.Query().Get("vdom"), "version": c.Version, "status": "success", "http_status": 200}
	b, _ := io.ReadAll(r.Body)
	var fields map[string]any
	if len(b) != 0 && json.Unmarshal(b, &fields) != nil {
		writeStatus(w, http.StatusBadRequest)
		return
	}
	if len(b) == 0 {
		b = []byte(r.Method + " " + name)
	}
	c.Puts = append(c.Puts, string(b))
	if c.Refuse != 0 {
		writeStatus(w, c.Refuse)
		return
	}
	if !c.takes(0, map[string]any{"member": fields["member"]}) {
		sayNo(w, r.Method)
		return
	}
	mark(fields)
	switch {
	case r.Method == http.MethodPut && name != "":
		for field, v := range fields {
			if strings.HasSuffix(field, "-portrange") {
				switch v {
				case nil:
					fields[field] = ""
				case "": // the device says yes to an empty text and keeps the ports
					delete(fields, field)
				}
			}
		}
		maps.Copy(all[name], fields)
	case r.Method == http.MethodDelete && name != "" && !c.inUse(list, name):
		delete(all, name)
	case r.Method == http.MethodPost && name == "":
		name, _ = fields["name"].(string)
		if name == "" || all[name] != nil {
			sayNo(w, r.Method)
			return
		}
		if c.Objects[list] == nil {
			if c.Objects == nil {
				c.Objects = map[string]map[string]map[string]any{}
			}
			c.Objects[list] = map[string]map[string]any{}
		}
		c.Objects[list][name], answer["mkey"] = fresh(object(list, name, fields), fields, c.New[list]), name
	default:
		sayNo(w, r.Method)
		return
	}
	if c.After != nil && !c.After() {
		panic(http.ErrAbortHandler)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(answer)
}

// order is the list as it is now.
func (c *Changeable) order() []int {
	if c.Order == nil {
		c.Order = slices.Sorted(maps.Keys(c.Rules))
	}
	return c.Order
}

// Numbers are the rules in their order.
func (c *Changeable) Numbers() []int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.order())
}

// Move puts a rule right before another one, or for 0 at the end, as another admin would.
func (c *Changeable) Move(number, before int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.move(number, before)
}

func (c *Changeable) move(number, before int) {
	c.Order = slices.DeleteFunc(c.order(), func(n int) bool { return n == number })
	at := slices.Index(c.Order, before)
	if at < 0 {
		at = len(c.Order)
	}
	c.Order = slices.Insert(c.Order, at, number)
}

// Edit changes a policy as another admin would.
func (c *Changeable) Edit(number int, fields map[string]any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	maps.Copy(c.Rules[number], fields)
}

// Remove takes a field out of a policy, as if this version didn't have it.
func (c *Changeable) Remove(number int, field string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.Rules[number], field)
}

// Rule is a copy of a policy as it is now.
func (c *Changeable) Rule(number int) map[string]any {
	c.mu.Lock()
	defer c.mu.Unlock()
	return maps.Clone(c.Rules[number])
}

// Changes are the bodies of the changes that arrived.
func (c *Changeable) Changes() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.Puts)
}

// ServeHTTP implements http.Handler.
func (c *Changeable) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if c.Cut != nil && c.Cut() {
		panic(http.ErrAbortHandler)
	}
	list, id, one, ok := at(r)
	if !ok && r.Method != http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/v2/cmdb/") && r.Header.Get("Authorization") == "Bearer "+c.Key {
		c.changeEntry(w, r)
		return
	}
	if ok && c.Before != nil && !c.Before(r) {
		panic(http.ErrAbortHandler)
	}
	if c.Reads != nil && r.Method == http.MethodGet && r.Header.Get("Authorization") == "Bearer "+c.Key {
		if !slices.Contains(c.Reads, r.URL.Path) {
			writeStatus(w, http.StatusForbidden)
			return
		}
		_, _ = io.WriteString(w, `{"http_status":200,"status":"success","results":[]}`)
		return
	}
	if !ok || r.Method == http.MethodGet || r.Header.Get("Authorization") != "Bearer "+c.Key {
		c.serve(w, r, c.live)
		return
	}
	if list != allPolicies {
		c.changeObject(w, r, list, id)
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	n, _ := strconv.Atoi(id)
	if one && c.Rules[n] == nil {
		writeStatus(w, http.StatusNotFound)
		return
	}
	q := r.URL.Query()
	var fields map[string]any
	b, _ := io.ReadAll(r.Body)
	if len(b) != 0 && json.Unmarshal(b, &fields) != nil {
		writeStatus(w, http.StatusBadRequest)
		return
	}
	if b, _ = json.Marshal(fields); fields == nil {
		q.Del("vdom")
		b = []byte(strings.TrimSpace(r.Method + " " + id + " " + q.Encode()))
	}
	c.Puts = append(c.Puts, string(b))
	if c.Refuse != 0 {
		writeStatus(w, c.Refuse)
		return
	}
	if !c.takes(n, fields) {
		sayNo(w, r.Method)
		return
	}
	mark(fields)
	switch {
	case r.Method == http.MethodPut && one && q.Get("action") == "move":
		before, _ := strconv.Atoi(q.Get("before"))
		if after, err := strconv.Atoi(q.Get("after")); err == nil {
			before = 0
			if at := slices.Index(c.order(), after); at+1 < len(c.order()) {
				before = c.order()[at+1]
			}
		}
		if before != 0 && c.Rules[before] == nil {
			sayNo(w, r.Method)
			return
		}
		c.move(n, before)
	case r.Method == http.MethodPut && one:
		maps.Copy(c.Rules[n], fields)
	case r.Method == http.MethodDelete && one:
		c.Order = slices.DeleteFunc(c.order(), func(k int) bool { return k == n })
		delete(c.Rules, n)
	case r.Method == http.MethodPost && !one:
		c.order()
		if v, ok := fields["policyid"].(float64); ok {
			n = int(v)
		} else {
			n = slices.Max(append(slices.Collect(maps.Keys(c.Rules)), 0)) + 1
		}
		if c.Rules[n] != nil {
			sayNo(w, r.Method)
			return
		}
		fields["policyid"], fields["q_origin_key"], fields["uuid-idx"] = n, n, 1000+n
		c.Rules[n], c.Order = fresh(Policy(fields), fields, c.New[allPolicies]), append(c.Order, n)
	default:
		writeStatus(w, http.StatusMethodNotAllowed)
		return
	}
	if c.After != nil && !c.After() {
		panic(http.ErrAbortHandler)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"http_method": r.Method, "mkey": n, "status": "success", "http_status": 200, "vdom": r.URL.Query().Get("vdom"), "version": c.Version})
}

// takes says whether all names in a rule are there, and its own name is free.
func (c *Changeable) takes(number int, fields map[string]any) bool {
	for n, rule := range c.Rules {
		if name, _ := fields["name"].(string); name != "" && n != number && rule["name"] == name {
			return false
		}
	}
	for _, v := range fields {
		all, _ := v.([]any)
		for _, one := range all {
			m, _ := one.(map[string]any)
			if name, _ := m["name"].(string); len(c.Names) != 0 && !slices.Contains(c.Names, name) {
				return false
			}
		}
	}
	return true
}

// sayNo is the answer of FortiOS to values that it does not take.
func sayNo(w http.ResponseWriter, method string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusInternalServerError)
	_ = json.NewEncoder(w).Encode(map[string]any{"http_method": method, "status": "error", "http_status": 500, "error": -3})
}

// Policy is a rule with all the fields that a FortiGate 7.4.14 sends, empty where fields doesn't say what is in them.
func Policy(fields map[string]any) map[string]any {
	all := map[string]any{}
	for _, name := range strings.Fields(policyTexts) {
		all[name] = ""
	}
	for _, name := range strings.Fields(policyNumbers) {
		all[name] = 0
	}
	for _, name := range strings.Fields(policyLists) {
		all[name] = []any{}
	}
	all["vlan-cos-fwd"], all["vlan-cos-rev"] = 255, 255 // nobody set a class
	maps.Copy(all, fields)
	return all
}

const (
	policyNumbers = `policyid q_origin_key reputation-minimum reputation-minimum6 tcp-mss-receiver tcp-mss-sender uuid-idx vlan-cos-fwd vlan-cos-rev`
	policyLists   = `
custom-log-fields dstaddr dstaddr6 dstintf fsso-groups groups internet-service-custom internet-service-custom-group internet-service-group
internet-service-name internet-service-src-custom internet-service-src-custom-group internet-service-src-group internet-service-src-name
internet-service6-custom internet-service6-custom-group internet-service6-group internet-service6-name internet-service6-src-custom
internet-service6-src-custom-group internet-service6-src-group internet-service6-src-name network-service-dynamic network-service-src-dynamic
ntlm-enabled-browsers pcp-poolname poolname poolname6 rtp-addr service sgt src-vendor-mac srcaddr srcaddr6 srcintf users ztna-ems-tag
ztna-ems-tag-secondary ztna-geo-tag`
	//nolint:misspell // one name has the British spelling, and it is FortiOS's own
	policyTexts = `
action anti-replay application-list auth-cert auth-path auth-redirect-addr auto-asic-offload av-profile block-notification captive-portal-exempt
capture-packet casb-profile cifs-profile comments decrypted-traffic-mirror delay-tcp-npu-session diameter-filter-profile diffserv-copy
diffserv-forward diffserv-reverse diffservcode-forward diffservcode-rev disclaimer dlp-profile dnsfilter-profile dsri dstaddr-negate dstaddr6-negate
dynamic-shaping email-collect emailfilter-profile fec file-filter-profile firewall-session-dirty fixedport fsso-agent-for-ntlm geoip-anycast
geoip-match global-label http-policy-redirect icap-profile identity-based-route inbound inspection-mode internet-service internet-service-negate
internet-service-src internet-service-src-negate internet-service6 internet-service6-negate internet-service6-src internet-service6-src-negate
ip-version-type ippool ips-sensor ips-voip-filter label logtraffic logtraffic-start match-vip match-vip-only name nat nat46 nat64 natinbound natip
natoutbound ntlm ntlm-guest outbound passive-wan-health-measurement pcp-inbound pcp-outbound per-ip-shaper permit-any-host permit-stun-host
policy-behaviour-type policy-expiry policy-expiry-date-utc port-preserve profile-group profile-protocol-options profile-type radius-mac-auth-bypass
redirect-url replacemsg-override-group reputation-direction reputation-direction6 rtp-nat schedule schedule-timeout sctp-filter-profile
send-deny-packet service-negate session-ttl sgt-check srcaddr-negate srcaddr6-negate ssh-filter-profile ssh-policy-redirect ssl-ssh-profile status
tcp-session-without-syn timeout-send-rst tos tos-mask tos-negate traffic-shaper traffic-shaper-reverse utm-status uuid videofilter-profile
virtual-patch-profile vlan-filter voip-profile vpntunnel waf-profile wanopt wanopt-detection wanopt-passive-opt wanopt-peer wanopt-profile wccp
webcache webcache-https webfilter-profile webproxy-forward-server webproxy-profile ztna-device-ownership ztna-policy-redirect ztna-status
ztna-tags-match-logic`
)

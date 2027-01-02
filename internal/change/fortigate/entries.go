// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/besfort-ai/besfort/connectors/fortigate"
	"github.com/besfort-ai/besfort/internal/anysetting"
	"github.com/besfort-ai/besfort/internal/change"
)

// New, deleted and moved entries of any table. What the FortiGate saves is in use at once, and it shows nothing before that. So every
// name here has to be exactly the one that the FortiGate itself uses, and nothing goes out in another form.

var entryEffects = map[string]string{
	change.Add:    "The new entry is in use at once. What isn't named here gets the FortiGate's own default value",
	change.Delete: "The entry is gone. Taking it back makes it again with the values that are listed here",
	change.Return: "The entry comes back with the values that are listed here, and is in use at once",
	change.Move:   "The FortiGate goes by the first entry that fits, so the place says which one that is",
}

// isEntry says whether the relay names an entry like this in an address. With a slash or an escape in it, it could mean something inside
// another entry.
func isEntry(id string) bool { return isID(addressObject, id) && !strings.ContainsAny(id, `/\%?#;`) }

// isPlain says whether a field has nothing in it, or what the FortiGate gives it by itself.
func isPlain(f *anysetting.Field, v any) bool {
	if f.Default != nil && fmt.Sprint(f.Default) != "" {
		return fmt.Sprint(v) == fmt.Sprint(f.Default)
	}
	switch v := v.(type) {
	case nil:
		return true
	case []any:
		return len(v) == 0
	case map[string]any:
		return len(v) == 0
	}
	return slices.Contains([]string{"", "0", "disable", "none"}, fmt.Sprint(v))
}

// against names the first field of an entry, also inside its lists, that the relay never changes and that has a value of its own. A
// secret alone is none of them.
func against(table string, fields []anysetting.Field, one map[string]any, at string) string {
	for _, name := range slices.Sorted(maps.Keys(one)) {
		if strings.HasPrefix(name, "q_") {
			continue
		}
		f := &anysetting.Field{Name: name} // the FortiGate doesn't describe it
		if i := slices.IndexFunc(fields, func(f anysetting.Field) bool { return f.Name == name }); i >= 0 {
			f = &fields[i]
		}
		if why := neverNamed(table, f); why != "" && !isPlain(f, one[name]) {
			if !fieldRE.MatchString(at + name) {
				return "whose name isn't shown, and the relay never changes that: " + why
			}
			return at + name + ", and the relay never changes that: " + why
		}
		for _, inside := range objectsIn(one[name]) {
			if why := against(table, f.Fields, inside, at+name+"."); why != "" {
				return why
			}
		}
	}
	return ""
}

// objectsIn are the entries of a list, or the one object that stands in a field.
func objectsIn(v any) (all []map[string]any) {
	switch v := v.(type) {
	case map[string]any:
		return []map[string]any{v}
	case []any:
		for _, one := range v {
			if m, ok := one.(map[string]any); ok {
				all = append(all, m)
			}
		}
	}
	return all
}

// marked says whether a mark stands in place of this value, or of one in this plain list.
func marked(v any) bool {
	switch v := v.(type) {
	case string:
		return change.IsMark(v)
	case []any:
		return slices.ContainsFunc(v, func(one any) bool { text, ok := one.(string); return ok && change.IsMark(text) })
	}
	return false
}

// bare are the fields without those that have a mark in place of a value, also inside a list.
func bare(fields map[string]any) map[string]any {
	out := map[string]any{}
	for name, v := range fields {
		if marked(v) {
			continue
		}
		switch is := v.(type) {
		case map[string]any:
			v = bare(is)
		case []any:
			all := make([]any, len(is))
			for i, one := range is {
				if all[i] = one; len(objectsIn(one)) == 1 {
					all[i] = bare(objectsIn(one)[0])
				}
			}
			v = all
		}
		out[name] = v
	}
	return out
}

// lost names the fields whose value the relay can't read, and so can't put back. unknown are those that the FortiGate doesn't describe.
func lost(fields map[string]any, unknown []string) []string {
	all := slices.Clone(unknown)
	var look func(fields map[string]any, at string)
	look = func(fields map[string]any, at string) {
		for name, v := range fields {
			if marked(v) && v != anysetting.EmptyMark {
				all = append(all, at+name)
			}
			for _, one := range objectsIn(v) {
				look(one, at+name+".")
			}
		}
	}
	look(fields, "")
	for i, name := range all {
		if !fieldRE.MatchString(name) {
			all[i] = "one whose name isn't shown"
		}
	}
	slices.Sort(all)
	return slices.Compact(all)
}

// entriesOf is a list inside an entry, for a person.
func entriesOf(all []any) (texts []string) {
	for _, one := range all {
		b, err := json.Marshal(one)
		if err != nil {
			b = []byte("(not shown)")
		}
		texts = append(texts, string(b))
	}
	return texts
}

// bringBack are the fields of a deleted entry as the FortiGate takes them for a new one. What the relay never writes has its default
// there, so it stays out.
func bringBack(table string, fields []anysetting.Field, all map[string]any) map[string]any {
	out := map[string]any{}
	for name, v := range bare(all) {
		i := slices.IndexFunc(fields, func(f anysetting.Field) bool { return f.Name == name })
		if i < 0 || v == nil {
			continue
		}
		f := &fields[i]
		if f.ReadOnly || f.Hidden() || neverNamed(table, f) != "" {
			continue
		}
		switch is := v.(type) {
		case map[string]any:
			inside := bringBack(table, f.Fields, is)
			if len(inside) == 0 {
				continue
			}
			v = inside
		case []any:
			list := make([]any, len(is))
			for i, one := range is {
				if list[i] = one; len(objectsIn(one)) == 1 {
					list[i] = bringBack(table, f.Fields, objectsIn(one)[0])
				}
			}
			v = list
		}
		out[name] = v
	}
	return out
}

// mayGo says whether a body has a field at all, and at no depth one that the relay never changes or a mark in place of a value.
func mayGo(table string, body []byte) bool {
	var sent map[string]any
	if json.Unmarshal(body, &sent) != nil || len(sent) == 0 {
		return false
	}
	var is func(fields map[string]any) bool
	is = func(fields map[string]any) bool {
		for name, v := range fields {
			if marked(v) || neverNamed(table, &anysetting.Field{Name: name}) != "" || slices.ContainsFunc(objectsIn(v), func(one map[string]any) bool { return !is(one) }) {
				return false
			}
		}
		return true
	}
	return is(sent)
}

// entries are all entries of a table, in their order.
func (c *Client) entries(ctx context.Context, table string) ([]change.Thing, error) {
	k, err := c.kind(ctx, table)
	if err != nil {
		return nil, err
	}
	var read []map[string]any
	if err := c.reads(func(r *fortigate.Client) (err error) {
		read, err = r.Settings().Read(ctx, k)
		return err
	}); err != nil {
		return nil, fmt.Errorf("the relay can't read %s, so it changes nothing there: %w", table, err)
	}
	all := make([]change.Thing, len(read))
	for i, one := range read {
		if k.Single || one[k.Key] == nil {
			return nil, fmt.Errorf("the relay can't tell the entries of %s apart, so it changes nothing there", table)
		}
		all[i] = thingOf(k, fmt.Sprint(one[k.Key]), one)
	}
	return all, nil
}

// checkSetting says what a person has to know about this step, such as the right that the key needs.
func (c *Client) checkSetting(ctx context.Context, s change.Step) ([]string, error) {
	k, err := c.kind(ctx, s.Object)
	if err != nil {
		return nil, err
	}
	know := []string{"the key for changes needs this right, read and write: " + rightOf(k)}
	if s.Action == change.Add {
		return know, c.fitsNew(ctx, k, s)
	}
	_, t, err := c.entry(ctx, s.Object, s.ID)
	if err != nil {
		return nil, err
	}
	if s.Action == change.Delete {
		if err := canReturn(k, t); err != nil {
			return nil, err
		}
		if err := c.unused(ctx, k, s); err != nil {
			return nil, err
		}
		return append(know, "as far as the FortiGate says, nothing else uses what this change deletes"), nil
	}
	if blind := unseen(t); blind != "" {
		know = append(know, blind)
	}
	return know, nil
}

// canReturn is an error when the relay couldn't make an entry again: under its own name or number, and with every field that a new one
// needs. Then it doesn't delete it either.
func canReturn(k *anysetting.Kind, t change.Thing) error {
	if _, err := keyOf(k, t.ID); err != nil {
		return fmt.Errorf("the relay doesn't delete this entry, because it couldn't make it again under the same %s: %w. Delete it on the device", k.Key, err)
	}
	name := missing(k.Name, k.Fields, t.Fields, k.Key, "")
	for i := range k.Fields {
		// The text of a change needs such a value, too.
		if f := &k.Fields[i]; name == "" && f.Required && !f.ReadOnly && f.Name != k.Key && len(f.Fields) == 0 && t.Values[f.Name] == nil && t.Lists[f.Name] == nil {
			name = f.Name
		}
	}
	if name == "" {
		return nil
	}
	if !fieldRE.MatchString(name) {
		name = "whose name isn't shown"
	}
	return fmt.Errorf("the relay doesn't delete this entry, because it couldn't make it again: a new one needs the field %s, and the relay can't read it or never writes it. Delete it on the device", name)
}

// missing names the first field that a new entry needs and that bringBack leaves out, also inside a list or a group. key is the field
// that names the entry, and goes back by itself.
func missing(table string, fields []anysetting.Field, was map[string]any, key, at string) string {
	back := bringBack(table, fields, was)
	for i := range fields {
		f := &fields[i]
		if f.ReadOnly || f.Name == key {
			continue
		}
		if _, there := back[f.Name]; f.Required && !there {
			return at + f.Name
		}
		if neverNamed(table, f) != "" {
			continue // all of it stays out
		}
		for _, inside := range objectsIn(was[f.Name]) {
			if name := missing(table, f.Fields, inside, "", at+f.Name+"."); name != "" {
				return name
			}
		}
	}
	return ""
}

// unused is an error when something uses the entry, or when nobody can tell.
func (c *Client) unused(ctx context.Context, k *anysetting.Kind, s change.Step) error {
	by, err := c.usedBy(ctx, k, s.ID)
	if err == nil && len(by) != 0 {
		err = &change.InUseError{Object: s.Object, ID: s.ID, By: by}
	}
	return err
}

// fitsNew refuses a new entry without a name of its own, or without a field that it needs.
func (c *Client) fitsNew(ctx context.Context, k *anysetting.Kind, s change.Step) error {
	if _, err := keyOf(k, s.Name); err != nil {
		return err
	}
	there, err := c.entries(ctx, s.Object)
	if err != nil {
		return err
	}
	// A deleted entry was there next to one whose name differs only in capital and small letters, so it can be again.
	if slices.ContainsFunc(there, func(t change.Thing) bool { return t.ID == s.Name || s.All == nil && strings.EqualFold(t.ID, s.Name) }) {
		return fmt.Errorf("the %s of the new entry in %s is taken already", k.Key, s.Object)
	}
	if s.All != nil {
		return nil // it was like this before
	}
	for i := range k.Fields {
		f := &k.Fields[i]
		if !f.Required || f.Name == k.Key || f.ReadOnly || slices.ContainsFunc(s.Values, func(v change.Value) bool { return v.Field == f.Name }) {
			continue
		}
		name := f.Name
		if !fieldRE.MatchString(name) {
			name = "whose name isn't shown"
		}
		return fmt.Errorf("a new entry in %s needs the field %s. If the relay doesn't take that one, add the entry on the device", s.Object, name)
	}
	return nil
}

// keyOf is the name or number of a new entry as the FortiGate takes it. With 0, it would choose a number itself.
func keyOf(k *anysetting.Kind, name string) (any, error) {
	i := slices.IndexFunc(k.Fields, func(f anysetting.Field) bool { return f.Name == k.Key })
	if k.Single || i < 0 {
		return nil, errOther
	}
	f := &k.Fields[i]
	switch why := neverField(k.Name, f); {
	case why != "":
		return nil, fmt.Errorf("the relay adds nothing to %s, because of the field %s: %s", k.Name, k.Key, why)
	case isInteger(f) && !isNumber(name):
		return nil, fmt.Errorf("a new entry in %s needs a number from 1 on that is free, in name. It is for the field %s", k.Name, k.Key)
	case !isInteger(f) && (!isEntry(name) || utf8.RuneCountInString(name) > longestObject || strings.ContainsAny(name, `<>()"'&`) || strings.TrimSpace(name) != name):
		return nil, fmt.Errorf("the name of a new entry has at most %d characters, and none of < > ( ) # \" ' / \\ ? %% & ;", longestObject)
	}
	if err := fits(k, f, []string{name}); err != nil {
		return nil, fmt.Errorf("the name of the new entry: %w", err)
	}
	return ownValue(f, name), nil
}

// The question of the FortiGate's own pages for what uses an entry.
const (
	usagePath = "/api/v2/monitor/system/object/usage"
	usesOf    = "mkey"
)

// usedBy says what uses an entry. The FortiGate counts the uses of each entry, and its other answer says where they are. When it doesn't
// count, nobody can tell, and that is an error.
func (c *Client) usedBy(ctx context.Context, k *anysetting.Kind, id string) ([]string, error) {
	asks := func(more url.Values, to any) error {
		b, _, err := c.ask(context.WithValue(ctx, settingKey{}, request{setting{k.Name, "", nil}, http.MethodGet, more}), http.MethodGet, k.Name, "", more, nil, new(change.Exchange))
		if err != nil {
			return err
		}
		d := json.NewDecoder(bytes.NewReader(b))
		d.UseNumber()
		if d.Decode(to) != nil {
			return fmt.Errorf("FortiGate %s: the answer can't be read", c.name)
		}
		return nil
	}
	var list struct {
		VDOM    string           `json:"vdom"`
		Results []map[string]any `json:"results"`
	}
	if err := asks(url.Values{withCount: {"1"}}, &list); err != nil {
		return nil, fmt.Errorf("the relay can't read what uses this entry, so it doesn't delete it: %w", err)
	}
	i := slices.IndexFunc(list.Results, func(one map[string]any) bool { return one[k.Key] != nil && fmt.Sprint(one[k.Key]) == id })
	if i < 0 || list.VDOM != c.vdom {
		return nil, errors.New("the relay can't read what uses this entry, so it doesn't delete it")
	}
	count, _ := list.Results[i][counted].(json.Number)
	n, err := count.Int64()
	if err != nil || n < 0 {
		return nil, errors.New("the FortiGate doesn't say whether something uses this entry, so the relay doesn't delete it. Delete it on the device")
	}
	if n == 0 {
		return nil, nil
	}
	var usage struct {
		Results struct {
			Using []struct {
				Path  string `json:"path"`
				Name  string `json:"name"`
				Key   any    `json:"mkey"`
				Field string `json:"attribute"`
			} `json:"currently_using"`
		} `json:"results"`
	}
	area, name, _ := strings.Cut(k.Name, "/")
	if asks(url.Values{"q_path": {area}, "q_name": {name}, usesOf: {id}}, &usage) != nil {
		usage.Results.Using = nil // the count alone is enough to leave the entry there
	}
	var by []string
	for _, one := range usage.Results.Using {
		table, entry := one.Path+"/"+one.Name, ""
		if one.Key != nil {
			entry = fmt.Sprint(one.Key)
		}
		if !fortigate.TableName(table) {
			table = "a table whose name isn't shown"
		} else if entry != "" && neverTable(table) == "" && utf8.RuneCountInString(entry) <= longestObject && !change.IsMark(entry) {
			table += " " + entry
		}
		if fieldRE.MatchString(one.Field) {
			table += " (" + one.Field + ")"
		}
		by = append(by, table)
	}
	switch more := n - int64(len(by)); {
	case more > 0 && len(by) == 0:
		by = append(by, fmt.Sprintf("the FortiGate counts %d uses and doesn't say where", n))
	case more > 0:
		by = append(by, fmt.Sprintf("and %d more that the FortiGate doesn't name", more))
	}
	return by, nil
}

// request is what one request about a table may be, and nothing else.
type request struct {
	setting
	method string
	more   url.Values // besides the VDOM
}

// allows says whether this is the request. q is its question without the VDOM.
func (one request) allows(r *http.Request, q url.Values, body []byte) bool {
	if r.Method != one.method || len(q) != len(one.more) || len(q) != 0 && !reflect.DeepEqual(q, one.more) {
		return false
	}
	if one.method == http.MethodPut && len(q) == 0 {
		return one.setting.allows(r, body)
	}
	if !fortigate.TableName(one.table) || neverTable(one.table) != "" || wordOf(one.table) != "" || !bytes.Equal(body, one.body) {
		return false
	}
	list, entry := cmdb+one.table, ""
	if isEntry(one.id) && one.id != one.table {
		entry = list + "/" + url.PathEscape(one.id)
	}
	switch at := r.URL.EscapedPath(); one.method {
	case http.MethodPost:
		return at == list && one.id == "" && len(q) == 0 && mayGo(one.table, body)
	case http.MethodDelete:
		return at == entry && len(q) == 0 && len(body) == 0
	case http.MethodPut:
		to := slices.Concat(q["before"], q["after"])
		return at == entry && ordered.MatchString(one.table) && len(q) == 2 && slices.Equal(q["action"], []string{"move"}) && len(to) == 1 && isEntry(to[0]) && to[0] != one.id && len(body) == 0
	case http.MethodGet:
		return len(body) == 0 && one.id == "" && (at == list && len(q) == 1 && q.Has(withCount) || at == usagePath && len(q) == 3 && q.Get("q_path")+"/"+q.Get("q_name") == one.table)
	}
	return false
}

// sendEntry adds, deletes or moves one entry.
func (c *Client) sendEntry(ctx context.Context, k *anysetting.Kind, s change.Step) (string, []change.Exchange, error) {
	refuse := func(err error) (string, []change.Exchange, error) {
		return "", nil, fmt.Errorf("%w: %w", change.ErrRefused, err)
	}
	placed := s.Action == change.Move || s.Action == change.Add && s.Next != ""
	if k.Single || s.Action != change.Add && (!isEntry(s.ID) || s.ID == s.Object) || placed && !ordered.MatchString(s.Object) {
		return refuse(errOther)
	}
	var went []change.Exchange
	sends := func(method, id string, more url.Values, body []byte) ([]byte, error) {
		b, e, err := c.sendTable(ctx, k, method, id, more, body)
		went = append(went, e)
		return b, err
	}
	switch s.Action {
	case change.Delete:
		_, t, err := c.entry(ctx, s.Object, s.ID)
		if err != nil {
			return refuse(err)
		}
		if err := canReturn(k, t); err != nil {
			return refuse(err)
		}
		if err := c.unused(ctx, k, s); err != nil {
			return s.ID, nil, &change.KeptError{Err: err}
		}
		_, err = sends(http.MethodDelete, s.ID, nil, nil)
		return s.ID, went, err
	case change.Move:
		to, err := c.place(ctx, s)
		if err != nil {
			return refuse(err)
		}
		_, err = sends(http.MethodPut, s.ID, to, nil)
		return s.ID, went, err
	case change.Add:
	default:
		return refuse(errOther)
	}
	key, err := keyOf(k, s.Name)
	if err != nil {
		return refuse(err)
	}
	var fields map[string]any
	if s.All != nil {
		fields = bringBack(s.Object, k.Fields, s.All)
	} else if fields, err = c.newValues(k, s); err != nil {
		return refuse(err)
	}
	fields[k.Key] = key
	body, err := json.Marshal(fields)
	if err != nil || !mayGo(s.Object, body) {
		return refuse(errOther)
	}
	b, err := sends(http.MethodPost, "", nil, body)
	if err != nil {
		return "", went, err
	}
	var answer struct {
		Key any `json:"mkey"`
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if err := d.Decode(&answer); err != nil || fmt.Sprint(answer.Key) != s.Name {
		return "", went, fmt.Errorf("FortiGate %s: it did not say that the new entry has the %s that was sent", c.name, k.Key)
	}
	// gone takes the new entry away again, and says why.
	gone := func(why error) (string, []change.Exchange, error) {
		if _, err := sends(http.MethodDelete, s.Name, nil, nil); err != nil {
			return s.Name, went, errors.Join(errors.New("the new entry is there, and the relay could not delete it again"), err)
		}
		return "", went, why
	}
	_, t, err := c.entry(ctx, s.Object, s.Name) // the FortiGate can have put something in by itself
	if err != nil {
		return s.Name, went, err
	}
	if t.Never != "" {
		return gone(&change.WithdrawnError{Why: "The FortiGate gave the new entry something in the field " + t.Never + ". So the relay deleted the entry again"})
	}
	if s.Next == "" {
		return s.Name, went, nil // a new entry stands at the end
	}
	if _, err = sends(http.MethodPut, s.Name, url.Values{"action": {"move"}, "before": {s.Next}}, nil); errors.Is(err, change.ErrRefused) {
		return gone(err)
	}
	return s.Name, went, err
}

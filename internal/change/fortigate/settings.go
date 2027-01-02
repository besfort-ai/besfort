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
	"regexp"
	"slices"
	"strings"

	reader "github.com/besfort-ai/besfort/connectors/fortigate"
	"github.com/besfort-ai/besfort/internal/anysetting"
	"github.com/besfort-ai/besfort/internal/change"
)

var _ change.Describer = (*Client)(nil)

const cmdb = "/api/v2/cmdb/"

// What the text of a change of a table begins with.
const (
	notTried = "The relay hasn't tried this kind of change on a real FortiGate"
	mayLose  = "The relay may lose this firewall. It doesn't take such a change back by itself, so somebody has to be able to do that on the FortiGate"
)

func isOne(steps []change.Step) bool { return len(steps) == 1 && change.IsSetting(steps[0].Object) }

// wordOf is the relay's own word for a table that has one. Those have checks of their own, and nothing goes around them.
func wordOf(table string) string {
	for word, path := range paths {
		if strings.EqualFold(path, cmdb+table) {
			return word
		}
	}
	return ""
}

// reads runs do with the client for reading. After a broken line, that client waits a minute before it asks again, because the key could
// be wrong. Here the key was right a moment ago, and the relay has to see soon whether the line is back. So the next question gets
// a new client. After an answer that refuses the key, the old one stays, and it waits.
func (c *Client) reads(do func(*reader.Client) error) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.open == nil {
		var err error
		if c.open, err = c.reader(); err != nil {
			return err
		}
	}
	err := do(c.open)
	said := (*reader.APIError)(nil)
	switch {
	case err == nil:
		c.refused = false
	case errors.As(err, &said):
		c.refused = c.refused || said.Status == http.StatusUnauthorized || said.Status == http.StatusTooManyRequests
	case !c.refused:
		c.open = nil
	}
	return err
}

// kind asks the FortiGate what a table consists of, and refuses one that the relay never changes.
func (c *Client) kind(ctx context.Context, table string) (*anysetting.Kind, error) {
	if c.reader == nil || !reader.TableName(table) {
		return nil, errors.New("object has to be one from change_options, or the name of a table, such as system/ntp")
	}
	if word := wordOf(table); word != "" {
		return nil, fmt.Errorf("for %s, the relay has an object of its own: %s. Take that one", table, word)
	}
	if why := neverTable(table); why != "" {
		return nil, fmt.Errorf("the relay never changes %s: %s. Change it on the device", table, why)
	}
	var k *anysetting.Kind
	if err := c.reads(func(r *reader.Client) (err error) {
		k, err = r.Settings().Describe(ctx, table)
		return err
	}); err != nil {
		return nil, fmt.Errorf("the relay can't read what %s consists of, so it changes nothing there: %w", table, err)
	}
	// A device can take a shorter name or another spelling. What counts is the table that it really means.
	if k.Own != table {
		if k.Own == "" {
			return nil, fmt.Errorf("the FortiGate doesn't say which table it means by %s, so the relay changes nothing there", table)
		}
		if why := neverTable(k.Own); why != "" {
			return nil, fmt.Errorf("this is %s for the FortiGate, and the relay never changes that: %s. Change it on the device", k.Own, why)
		}
		return nil, fmt.Errorf("the FortiGate calls this table %s. Take exactly that name", k.Own)
	}
	i := slices.IndexFunc(k.Fields, func(f anysetting.Field) bool { return f.Name == k.Key })
	if !k.Single && (i < 0 || k.Fields[i].Hidden()) {
		return nil, fmt.Errorf("the relay can't tell the entries of %s apart without showing a secret, so it changes nothing there", table)
	}
	return k, nil
}

// Setting implements [change.Describer].
func (c *Client) Setting(ctx context.Context, table string) (change.Object, error) {
	k, err := c.kind(ctx, table)
	if err != nil {
		return change.Object{}, err
	}
	has := ""
	if err := c.reads(func(r *reader.Client) error { has = r.Version(); return nil }); err != nil {
		return change.Object{}, err
	}
	_, version, err := noteVersion(has)
	if err != nil {
		return change.Object{}, err
	}
	o := change.Object{Actions: []string{change.Edit}, Right: k.Right, Fields: map[string]change.Field{}}
	if !k.Single {
		o.Actions = []string{change.Add, change.Edit, change.Delete}
		if o.Ordered = ordered.MatchString(table); o.Ordered {
			o.Actions = append(o.Actions, change.Move)
		}
		o.Bare, o.Given, o.Effects = bare, []string{"uuid", "uuid-idx"}, entryEffects
	}
	for _, one := range version {
		o.First = append(o.First, "Not tried on this version: "+one)
	}
	if !harmless.MatchString(table) {
		o.First = append(o.First, mayLose)
	}
	o.First = append(o.First, notTried)
	for i := range k.Fields {
		f := &k.Fields[i]
		if !fieldRE.MatchString(f.Name) {
			continue
		}
		one := change.Field{Name: f.Name, Is: change.Own, Fits: func(values []string) error { return fits(k, f, values) }}
		switch why := neverField(table, f); {
		case why != "":
			one.No = "the relay never changes it: " + why
		case f.Name == k.Key || f.ReadOnly:
			one.No = "the FortiGate gives it, or it names the entry, so it stays"
		case len(f.Fields) != 0:
			one.No = "it is a list, and the relay doesn't change those. Change it on the device"
		default:
			one.Needed = f.Required
		}
		o.Fields[f.Name] = one
	}
	return o, nil
}

var (
	fieldRE  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
	numberRE = regexp.MustCompile(`^(0|-?[1-9][0-9]{0,18})$`)
)

func isInteger(f *anysetting.Field) bool { return f.Type == "integer" || f.Type == "number" }

// fits says why a field doesn't take these values. The FortiGate looks at them again.
func fits(k *anysetting.Kind, f *anysetting.Field, values []string) error {
	if len(f.Fields) != 0 || len(values) != 1 {
		return errors.New("it takes one value")
	}
	v := values[0]
	switch {
	case isInteger(f) && !numberRE.MatchString(v):
		return errors.New("it takes a whole number, without a zero in front")
	case strings.HasPrefix(f.Type, "ipv4") && strings.Contains(v, "/"):
		return errors.New("write a network as the FortiGate does, such as 192.0.2.0 255.255.255.0")
	case f.Type == "option" && len(f.Values) == 0:
		return errors.New("the FortiGate doesn't say which words it takes")
	case f.Type == "option" && strings.Join(strings.Fields(v), " ") != v:
		return errors.New("write one blank between two words, and none around them")
	case f.Type == "option" && slices.ContainsFunc(strings.Fields(v), func(one string) bool { return !slices.Contains(f.Values, one) }):
		return errors.New("it takes only these words: " + strings.Join(f.Values, ", "))
	case change.IsMark(v):
		return errors.New(noSecret)
	case secretIn(k.Show(map[string]any{f.Name: ownValue(f, v)}, true).Values[f.Name]):
		return errors.New(noSecret)
	}
	return nil
}

// secretIn says whether the relay put a mark in the place of something in this value.
func secretIn(v any) bool {
	switch v := v.(type) {
	case string:
		return slices.Contains([]string{anysetting.Secret, anysetting.LongText, anysetting.People}, v)
	case []any:
		return slices.ContainsFunc(v, secretIn)
	case map[string]any:
		return slices.ContainsFunc(slices.Collect(maps.Values(v)), secretIn)
	}
	return false
}

// ownValue is the value of a field as the FortiGate takes it.
func ownValue(f *anysetting.Field, v string) any {
	if isInteger(f) {
		return json.Number(v)
	}
	return v
}

// unread is what stands in place of a value that the FortiGate doesn't describe.
const unread = "(not described, not shown)"

// unsent is what stands in place of a field that the FortiGate describes and didn't send.
const unsent = "(not sent by the FortiGate)"

// entry reads one entry as far as it may be shown. In place of a secret, and of a field that the FortiGate
// doesn't describe or doesn't send, stands a mark.
func (c *Client) entry(ctx context.Context, table, id string) (*anysetting.Kind, change.Thing, error) {
	k, err := c.kind(ctx, table)
	if err != nil {
		return nil, change.Thing{}, err
	}
	if k.Single != (id == table) {
		if k.Single {
			return nil, change.Thing{}, fmt.Errorf("%s is one page and has no entries, so leave out id", table)
		}
		return nil, change.Thing{}, fmt.Errorf("%s has several entries. Put the %s of the right one into id", table, k.Key)
	}
	if !k.Single && !isEntry(id) {
		return nil, change.Thing{}, errors.New("the relay can't send a change for an entry with this name. Change it on the device")
	}
	var read []map[string]any
	if err := c.reads(func(r *reader.Client) (err error) {
		read, err = r.Settings().Read(ctx, k)
		return err
	}); err != nil {
		return nil, change.Thing{}, fmt.Errorf("the relay can't read %s, so it changes nothing there: %w", table, err)
	}
	var one map[string]any
	if k.Single && len(read) == 1 {
		one = read[0]
	} else if one, err = k.Find(read, id); err != nil {
		return nil, change.Thing{}, fmt.Errorf("the relay can't read this entry, so it doesn't change it: %w", err)
	}
	return k, thingOf(k, id, one), nil
}

// thingOf is an entry as far as it may be shown.
func thingOf(k *anysetting.Kind, id string, one map[string]any) change.Thing {
	shown := k.Show(one, true)
	t := change.Thing{ID: id, Name: id, Values: map[string][]string{}, Fields: shown.Values, Lists: map[string][]string{}, Never: against(k.Name, k.Fields, one, "")}
	for i := range k.Fields {
		name := k.Fields[i].Name
		// A mark is no value, and must never go back to the device as one. Neither is a list.
		switch v := shown.Values[name].(type) {
		case string:
			if !secretIn(v) {
				t.Values[name] = []string{v}
			}
		case json.Number:
			t.Values[name] = []string{v.String()}
		case map[string]any:
			t.Lists[name] = entriesOf([]any{v})
		case []any:
			if len(v) != 0 {
				t.Lists[name] = entriesOf(v)
			}
		}
		if _, sent := one[name]; !sent {
			t.Fields[name] = unsent
		}
	}
	for _, name := range shown.Unknown {
		t.Fields[name] = unread
	}
	t.Lost = lost(t.Fields, shown.Unknown)
	return t
}

// unseen names the fields of an entry that the relay can't compare.
func unseen(t change.Thing) string {
	var blind []string
	for _, name := range slices.Sorted(maps.Keys(t.Fields)) {
		if v := t.Fields[name]; v != unread && v != unsent && !secretIn(v) {
			continue
		}
		if !fieldRE.MatchString(name) {
			name = "one whose name isn't shown"
		}
		blind = append(blind, name)
	}
	if len(blind) == 0 {
		return ""
	}
	return "the relay can't see whether these fields change, because they can hold a secret or the FortiGate doesn't send them: " + change.Listed(blind)
}

func rightOf(k *anysetting.Kind) string {
	if k.Right == "" {
		area, _, _ := strings.Cut(k.Name, "/")
		return "the one for the area " + area
	}
	return k.Right
}

// backupSetting is the entry without its secrets. For a new one, and where a place counts, it has the names of all entries in their order.
func (c *Client) backupSetting(ctx context.Context, s change.Step) ([]byte, error) {
	one := map[string]any{"table": s.Object}
	if s.Action != change.Add {
		_, t, err := c.entry(ctx, s.Object, s.ID)
		if err != nil {
			return nil, err
		}
		one["entry"], one["values"] = s.ID, t.Fields
	}
	if s.Action == change.Add || s.Placed {
		there, err := c.entries(ctx, s.Object)
		if err != nil {
			return nil, err
		}
		names := []string{}
		for _, t := range there {
			names = append(names, t.ID)
		}
		one["order"] = names
	}
	return json.Marshal(one)
}

// settingKey is for the one request that changes a table.
type settingKey struct{}

// setting is what this request may be, and nothing else.
type setting struct {
	table, id string
	body      []byte
}

// allows says whether this is the request. It looks at the table again, whatever came before.
func (one setting) allows(r *http.Request, body []byte) bool {
	path := cmdb + one.table
	if one.id != one.table {
		if !isEntry(one.id) {
			return false
		}
		path += "/" + url.PathEscape(one.id)
	}
	return r.Method == http.MethodPut && reader.TableName(one.table) && neverTable(one.table) == "" && wordOf(one.table) == "" &&
		r.URL.EscapedPath() == path && bytes.Equal(body, one.body) && mayGo(one.table, body)
}

// sendSetting sends the new values of one entry, once.
func (c *Client) sendSetting(ctx context.Context, s change.Step) (string, []change.Exchange, error) {
	refuse := func(err error) (string, []change.Exchange, error) {
		return "", nil, fmt.Errorf("%w: %w", change.ErrRefused, err)
	}
	if !c.anySetting || (s.Action == change.Edit) != (len(s.Values) != 0) && s.Action != change.Add && s.Action != change.Delete {
		return refuse(errOther)
	}
	k, err := c.kind(ctx, s.Object)
	if err != nil {
		return refuse(err)
	}
	// Or a name would change the whole table, or the other way round. And what the last check stops would look like a broken line.
	if s.Action != change.Edit {
		return c.sendEntry(ctx, k, s)
	}
	if k.Single != (s.ID == s.Object) || !k.Single && !isEntry(s.ID) {
		return refuse(errOther)
	}
	fields, err := c.newValues(k, s)
	if err != nil {
		return refuse(err)
	}
	body, err := json.Marshal(fields)
	if err != nil {
		return refuse(err)
	}
	_, e, err := c.sendTable(ctx, k, http.MethodPut, s.ID, nil, body)
	return s.ID, []change.Exchange{e}, err
}

// newValues are the values of a step as the FortiGate takes them.
func (c *Client) newValues(k *anysetting.Kind, s change.Step) (map[string]any, error) {
	fields := map[string]any{}
	for _, v := range s.Values {
		i := slices.IndexFunc(k.Fields, func(f anysetting.Field) bool { return f.Name == v.Field })
		if i < 0 || v.Field == k.Key || k.Fields[i].ReadOnly || neverField(s.Object, &k.Fields[i]) != "" {
			return nil, errOther
		}
		if err := fits(k, &k.Fields[i], v.After); err != nil {
			return nil, err
		}
		fields[v.Field] = ownValue(&k.Fields[i], v.After[0])
	}
	return fields, nil
}

// sendTable sends one request about a table, once.
func (c *Client) sendTable(ctx context.Context, k *anysetting.Kind, method, id string, more url.Values, body []byte) ([]byte, change.Exchange, error) {
	var e change.Exchange
	answer, refused, err := c.ask(context.WithValue(ctx, settingKey{}, request{setting{k.Name, id, body}, method, more}), method, k.Name, id, more, body, &e)
	e.Answer = kept(e.Answer)
	if told := (*change.Told)(nil); errors.As(err, &told) && told.Status == http.StatusForbidden {
		told.Advice = "the key for changes may not do this; on the FortiGate's own page, give the profile of its API admin read and write access to this right: " + rightOf(k)
	}
	if refused {
		err = fmt.Errorf("%w: %w", change.ErrRefused, err)
	}
	return answer, e, err
}

// kept keeps of an answer only what it says about the request. The rest could repeat a value of the entry.
func kept(answer string) string {
	if answer == "" {
		return ""
	}
	var all struct {
		Status string `json:"status"`
		HTTP   int    `json:"http_status"`
		Error  int    `json:"error"`
	}
	if json.Unmarshal([]byte(answer), &all) != nil || all.Status != "success" && all.Status != "error" {
		return "(not kept)"
	}
	b, _ := json.Marshal(all)
	return string(b)
}

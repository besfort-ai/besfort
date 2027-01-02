// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"errors"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/internal/anysetting"
	"github.com/besfort-ai/besfort/internal/change"
	"github.com/besfort-ai/besfort/mock/fortios"
)

// step is one step for an entry. For a new one, id is its name or number.
func step(action, table, id string, fields ...string) change.Step {
	s := set(table, id, fields...).Steps[0]
	if s.Action = action; action == change.Add {
		s.ID, s.Name = "", id
	}
	return s
}

func steps(all ...change.Step) change.Wish { return change.Wish{Device: "edge", Steps: all, For: ann} }

func before(next string, s change.Step) change.Step { s.Next = next; return s }

func (w *world) refused(x change.Wish, why string) {
	w.t.Helper()
	sent := len(w.fgt.Changes())
	if _, err := w.relay.Prepare(w.t.Context(), x); err == nil || !strings.Contains(err.Error(), why) || strings.Contains(err.Error(), "made-up") {
		w.t.Errorf("%+v: %v, want %q", x.Steps, err, why)
	}
	if got := w.fgt.Changes(); len(got) != sent {
		w.t.Errorf("the device got %q", got)
	}
}

func (w *world) ends(s change.State, where string, says ...string) {
	w.t.Helper()
	if s.Where != where {
		w.t.Errorf("%s, want %s: %s", s.Where, where, s.Reason())
	}
	wants(w.t, s.Reason(), says...)
}

func (w *world) back(s change.State) change.Preview {
	w.t.Helper()
	p, err := w.relay.TakeBack(w.t.Context(), s.ID, ann)
	if err != nil {
		w.t.Fatal(err)
	}
	return p
}

// A new entry has what was named, and the defaults of the FortiGate for the rest. Taken back, it is gone.
func TestAddAnEntry(t *testing.T) {
	w := anySetting(t)
	was := w.fgt.Entries("system/link-monitor")
	p := w.wish(steps(step(change.Add, "system/link-monitor", "backup line", "srcintf", "lan", "interval", "900")))
	wants(t, p.Text(), mayLose, notTried, "add one entry of a table", `new, "backup line"`, `With:     interval: "900"`, `With:     srcintf: "lan"`, "the FortiGate's own default value", "read and write: Network")
	if strings.Contains(p.Text(), "ha-priority") {
		t.Error(p.Text())
	}
	s := w.approved(p)
	w.ends(s, change.Done)
	if got := strings.Join(w.fgt.Changes(), ""); got != `{"interval":900,"name":"backup line","srcintf":"lan"}` {
		t.Error(got)
	}
	wants(t, w.fgt.Entries("system/link-monitor"), `"name":"backup line"`, `"status":"enable"`)
	w.ends(w.approved(w.back(s)), change.Done)
	if got := w.fgt.Entries("system/link-monitor"); strings.Count(got, `"name"`) != strings.Count(was, `"name"`) {
		t.Error(got)
	}
}

// What the relay never writes has its default in an entry that it deletes. So that doesn't go back, and the FortiGate sets it itself.
func TestWhatNeverGoesBack(t *testing.T) {
	w := anySetting(t)
	s := w.approved(w.wish(steps(step(change.Delete, "system/link-monitor", "provider"))))
	w.ends(s, change.Done)
	w.fgt.Also = map[string]any{"ipv6": map[string]any{"ip6-allowaccess": ""}}
	w.ends(w.approved(w.back(s)), change.Done)
	if sent := w.fgt.Changes(); sent[len(sent)-1] != `{"interval":500,"name":"provider","srcintf":"wan1","status":"enable"}` {
		t.Error(sent)
	}
}

// A name that is there, or that can't be one.
func TestANameThatIsTaken(t *testing.T) {
	w := anySetting(t)
	const monitor, static = "system/link-monitor", "router/static"
	w.refused(steps(step(change.Add, monitor, "provider")), "taken already")
	w.refused(steps(step(change.Add, monitor, "Provider")), "taken already")
	w.refused(steps(step(change.Add, static, "2")), "taken already")
	for _, id := range []string{"0", "-1", "007", "x", "7/x"} {
		w.refused(steps(step(change.Add, static, id)), "a number from 1 on")
	}
	for _, id := range []string{"a/b", "a%2Fb", " a", "a?b", "..", strings.Repeat("x", 80)} {
		w.refused(steps(step(change.Add, monitor, id)), "the name of a new entry has")
	}
	w.refused(steps(step(change.Add, monitor, "")), "needs a name")
	w.refused(steps(step(change.Add, "system/ddns", "2")), "needs the field ddns-server")

	// Somebody takes the name after the preview.
	p := w.wish(steps(step(change.Add, monitor, "new")))
	w.fgt.AddEntry(monitor, map[string]any{"name": "new"})
	w.ends(w.approved(p), change.NotDone)
	if got := w.fgt.Changes(); len(got) != 0 {
		t.Errorf("the device got %q", got)
	}
}

// A deleted entry comes back with its values, also with its lists and at its place. When somebody used its number again, it doesn't.
func TestDeleteAnEntry(t *testing.T) {
	w := anySetting(t)
	was := w.fgt.Entries("router/policy")
	p := w.wish(steps(step(change.Delete, "router/policy", "1")))
	wants(t, p.Text(), "delete one entry of a table", `Has:      comments: "first"`, `10.1.0.0/255.255.0.0`, "nothing else uses what this change deletes", `right before 2 "2"`)
	if strings.Contains(p.Text(), "complete") {
		t.Error(p.Text())
	}
	s := w.approved(p)
	w.ends(s, change.Done)
	backup, err := os.ReadFile(w.relay.BackupFile(s.ID))
	if wants(t, string(backup), `"comments":"first"`, `"order":["1","2","3"]`); err != nil {
		t.Error(err)
	}
	again := w.back(s)
	wants(t, again.Text(), `new, "1"`, `With:     comments: "first"`)
	w.ends(w.approved(again), change.Done)
	if got := w.fgt.Entries("router/policy"); strings.Index(got, "first") > strings.Index(got, "second") || strings.Count(got, "10.1.0.0") < strings.Count(was, "10.1.0.0")-1 {
		t.Error(got)
	}

	s = w.approved(w.wish(steps(step(change.Delete, "router/policy", "3"))))
	w.ends(s, change.Done)
	w.fgt.AddEntry("router/policy", map[string]any{"seq-num": 3, "comments": "of somebody else"})
	if _, err := w.relay.TakeBack(t.Context(), s.ID, ann); err == nil || !strings.Contains(err.Error(), "taken already") {
		t.Error(err)
	}
	wants(t, w.fgt.Entries("router/policy"), "of somebody else")
}

// The new entry of the change is gone, and another one has its number. That one stays.
func TestANumberThatIsUsedAgain(t *testing.T) {
	w := anySetting(t)
	s := w.approved(w.wish(steps(step(change.Add, "router/static", "3", "comment", "mine"))))
	w.ends(s, change.Done)
	w.fgt.DeleteEntry("router/static", "3")
	w.fgt.AddEntry("router/static", map[string]any{"seq-num": 3, "comment": "of somebody else"})
	if _, err := w.relay.TakeBack(t.Context(), s.ID, ann); err == nil || !strings.Contains(err.Error(), "so it stays") {
		t.Error(err)
	}
}

// The secret of a deleted entry is gone for good. The first line says so, and no mark goes to the FortiGate in its place.
func TestDeleteAnEntryWithASecret(t *testing.T) {
	w := anySetting(t)
	const why = "can't come back complete, because the relay can't read these fields of it: ddns-password.\n"
	p := w.wish(steps(step(change.Delete, "system/ddns", "1")))
	if first, _, _ := strings.Cut(p.Text(), "\n"); !strings.HasSuffix(first+"\n", why) {
		t.Error(first)
	}
	s := w.approved(p)
	w.ends(s, change.Done)
	again := w.back(s)
	if !strings.HasPrefix(again.Text(), "The entry doesn't come back complete.") || !strings.Contains(again.Text(), "ddns-password") {
		t.Error(again.Text())
	}
	w.ends(w.approved(again), change.Done)
	sent := w.fgt.Changes()
	if got := sent[len(sent)-1]; got != `{"ddns-domain":"office.example.net","ddns-server":"noip.com","ddnsid":1,"monitor-interface":[{"interface-name":"wan1"}]}` {
		t.Error(got)
	}
	record, err := os.ReadFile(w.log)
	if err != nil || strings.Contains(string(record)+p.Text()+again.Text(), "made-up") {
		t.Errorf("a secret is kept: %v", err)
	}
	if p := w.wish(steps(step(change.Delete, "system/ddns", "1"))); strings.Contains(p.Text(), "come back complete") { // it has no secret any more
		t.Error(p.Text())
	}
}

// What the relay couldn't make again under the same name or number, it doesn't delete. So no delete is without a way back.
func TestADeleteThatCouldNotComeBack(t *testing.T) {
	w := anySetting(t)
	const monitor, static = "system/link-monitor", "router/static"
	for _, id := range []string{"R&D", "line (old)", "it's", " blank", strings.Repeat("x", longestObject+1)} {
		w.fgt.AddEntry(monitor, map[string]any{"name": id})
		del := step(change.Delete, monitor, id)
		w.refused(steps(del), "couldn't make it again")
		if _, sent, err := w.dev.sendSetting(t.Context(), del); !errors.Is(err, change.ErrRefused) || len(sent) != 0 {
			t.Errorf("%.9s was sent: %v", id, err)
		}
	}
	w.ends(w.approved(w.wish(set(monitor, "R&D", "interval", "900"))), change.Done) // a change of it has a way back

	w.fgt.AddEntry(static, map[string]any{"seq-num": 0})
	del := step(change.Delete, static, "0")
	w.refused(steps(del), "couldn't make it again")
	if _, sent, err := w.dev.sendSetting(t.Context(), del); !errors.Is(err, change.ErrRefused) || len(sent) != 0 {
		t.Errorf("0 was sent: %v", err)
	}
}

// An entry whose required field the relay can't read, or never writes, couldn't be made again at all. So it stays, and nothing is sent.
func TestADeleteWithoutARequiredField(t *testing.T) {
	const ddns, needs = "system/ddns", `,"required":true`
	for name, one := range map[string]struct {
		required string         // the field that the FortiGate has to have
		fields   map[string]any // what the entry has
		names    string         // the field that the answer names. Empty: the entry goes, and comes back
	}{
		"a hidden one":              {"ddns-password", nil, "ddns-password"},
		"a hidden one that's empty": {"ddns-password", map[string]any{"ddns-password": ""}, "ddns-password"},
		"an address with a secret":  {"ddns-domain", map[string]any{"ddns-domain": "https://me:made-up@example.net/"}, "ddns-domain"},
		"a long text":               {"ddns-domain", map[string]any{"ddns-domain": strings.Repeat("made-up ", 40)}, "ddns-domain"},
		"one that isn't sent":       {"ttl", nil, "ttl"},
		"one that is never written": {"ha-priority", map[string]any{"ha-priority": 1}, "ha-priority"},
		"one inside a list":         {"pin", map[string]any{"monitor-interface": []any{map[string]any{"interface-name": "wan1", "pin": "made-up"}}}, "monitor-interface.pin"},
		"one inside a group":        {"ip6-allowaccess", map[string]any{"ipv6": map[string]any{"ip6-allowaccess": ""}}, "ipv6.ip6-allowaccess"},
		"one inside an empty list":  {"pin", map[string]any{"monitor-interface": []any{}}, ""},
		"one that can be read":      {"ddns-domain", nil, ""},
	} {
		t.Run(name, func(t *testing.T) {
			w := anySetting(t)
			is := func(field, more string) string {
				if field == one.required {
					more += needs
				}
				return `"` + field + `":{"name":"` + field + `",` + more + `}`
			}
			w.fgt.Describes = map[string]string{"/api/v2/cmdb/" + ddns: `{"path":"system","name":"ddns","category":"table","mkey":"ddnsid","children":{` + strings.Join([]string{
				is("ddnsid", `"type":"integer"`), is("ddns-server", `"type":"option","options":[{"name":"noip.com"}]`), is("ddns-domain", `"type":"string"`),
				is("ddns-password", `"type":"password"`), is("ttl", `"type":"integer"`), is("ha-priority", `"type":"integer","default":"1"`),
				is("monitor-interface", `"category":"table","mkey":"interface-name","children":{`+is("interface-name", `"type":"string"`)+`,`+is("pin", `"type":"password"`)+`}`),
				is("ipv6", `"category":"complex","children":{`+is("ip6-allowaccess", `"type":"option","options":[{"name":"ping"}]`)+`}`),
			}, ",") + `}}`}
			if one.fields != nil && !w.fgt.SetEntry(ddns, "1", one.fields) {
				t.Fatal("no such entry")
			}
			del := step(change.Delete, ddns, "1")
			if one.names == "" {
				s := w.approved(w.wish(steps(del)))
				w.ends(s, change.Done)
				w.approved(w.back(s))
				wants(t, w.fgt.Entries(ddns), `"ddns-domain":"office.example.net"`)
				return
			}
			w.refused(steps(del), "couldn't make it again: a new one needs the field "+one.names+",")
			if _, sent, err := w.dev.sendSetting(t.Context(), del); !errors.Is(err, change.ErrRefused) || len(sent) != 0 || len(w.fgt.Changes()) != 0 {
				t.Errorf("it was sent: %v", err)
			}
		})
	}
}

// Two entries whose names differ only in capital and small letters are two. Each one comes back next to the other.
func TestTwoNamesInOtherLetters(t *testing.T) {
	w := anySetting(t)
	const monitor = "system/link-monitor"
	w.fgt.Also = map[string]any{"ipv6": map[string]any{"ip6-allowaccess": ""}} // as the entries have it that are there
	w.fgt.AddEntry(monitor, map[string]any{"name": "Provider", "interval": 700})
	s := w.approved(w.wish(steps(step(change.Delete, monitor, "provider"))))
	w.ends(s, change.Done)
	w.ends(w.approved(w.back(s)), change.Done)
	wants(t, w.fgt.Entries(monitor), `"name":"Provider"`, `"name":"provider"`)
}

// What is in use stays: at the preview, after it, and when nobody can tell.
func TestAnEntryInUse(t *testing.T) {
	w := anySetting(t)
	del := steps(step(change.Delete, "router/policy", "2"))
	p := w.wish(del)
	w.fgt.Used = map[string][][3]string{"router/policy 2": {{"firewall/policy", "7", "srcaddr"}, {"user/group", "made-up", "member"}}}
	w.ends(w.approved(p), change.NotDone, "still in use")
	w.refused(del, "still in use: firewall/policy 7 (srcaddr), user/group (member)")
	w.fgt.Hidden[fortios.PathUsage] = true
	w.refused(del, "the FortiGate counts 2 uses and doesn't say where")
	w.fgt.Used, w.fgt.NoCount = nil, true
	w.refused(del, "doesn't say whether something uses this entry")
	w.fgt.NoCount = false
	w.fgt.Used = map[string][][3]string{"router/policy 2": {{"firewall/policy", "7", "srcaddr"}}}
	if _, sent, err := w.dev.sendSetting(t.Context(), del.Steps[0]); !errors.Is(err, change.ErrRefused) || len(sent) != 0 {
		t.Errorf("%v %v", sent, err)
	}
}

// Somebody changes the entry or the table after the preview, and the line breaks right after a step went out.
func TestEntriesThatChangeMeanwhile(t *testing.T) {
	w := anySetting(t)
	const table = "router/policy"
	p := w.wish(steps(step(change.Delete, table, "2")))
	w.fgt.SetEntry(table, "2", map[string]any{"gateway": "192.0.2.77"})
	w.ends(w.approved(p), change.NotDone, "was changed since the preview")
	p = w.wish(steps(before("1", step(change.Move, table, "3"))))
	w.fgt.MoveEntry(table, "2", "1", "")
	w.ends(w.approved(p), change.NotDone, "The list on the device changed since the preview")
	if got := w.fgt.Changes(); len(got) != 0 {
		t.Errorf("the device got %q", got)
	}
	for _, x := range []change.Step{step(change.Add, table, "8"), before("1", step(change.Move, table, "3")), step(change.Delete, table, "2")} {
		down, sent := false, len(w.fgt.Changes())
		w.fgt.Cut = func() bool { return down }
		w.fgt.After = func() bool { down = true; return false }
		s := w.approved(w.wish(steps(x)))
		w.ends(s, change.Started)
		down, w.fgt.After = false, nil
		w.later(time.Hour)
		if err := w.relay.Finish(t.Context()); err != nil {
			t.Error(err)
		}
		if s, err := w.relay.State(s.ID); err != nil || s.Where != change.Done || len(w.fgt.Changes()) != sent+1 {
			t.Errorf("%s: %s %v %q", x.Action, s.Where, err, w.fgt.Changes())
		}
	}
}

func TestMoveAnEntry(t *testing.T) {
	w := anySetting(t)
	p := w.wish(steps(before("1", step(change.Move, "router/policy", "3"))))
	wants(t, p.Text(), "move one entry of a table", "the first entry that fits", "at the end of the list", `right before 1 "1"`)
	s := w.approved(p)
	w.ends(s, change.Done)
	if got := w.fgt.Entries("router/policy"); strings.Index(got, "third") > strings.Index(got, "first") {
		t.Error(got)
	}
	w.ends(w.approved(w.back(s)), change.Done)
	if got := w.fgt.Entries("router/policy"); strings.Index(got, "third") < strings.Index(got, "second") {
		t.Error(got)
	}
	w.ends(w.approved(w.wish(steps(before("2", step(change.Add, "router/policy", "9", "comments", "between"))))), change.Done)
	if got := w.fgt.Entries("router/policy"); strings.Index(got, "between") > strings.Index(got, "second") || strings.Index(got, "between") < strings.Index(got, "first") {
		t.Error(got)
	}
	w.refused(steps(before("1", step(change.Move, "router/static", "2"))), "no order that counts")
	placed := before("1", step(change.Add, "router/static", "9"))
	w.refused(steps(placed), "no order that counts in router/static, so leave out right_before")
	if _, sent, err := w.dev.sendSetting(t.Context(), placed); !errors.Is(err, change.ErrRefused) || len(sent) != 0 {
		t.Errorf("it was sent: %v", err)
	}
	if _, _, err := w.dev.sendSetting(t.Context(), before("1", step(change.Move, "router/static", "2"))); !errors.Is(err, change.ErrRefused) {
		t.Error(err)
	}
}

// A new entry with a place takes two requests. When the FortiGate refuses the second one, the relay deletes the entry again. And when it
// refuses a move or a delete, all stays as it was.
func TestARequestRefusedInTheMiddle(t *testing.T) {
	w := anySetting(t)
	const table = "router/policy"
	w.fgt.MoveEntry(table, "1", "2", "") // it stays where it is, and the mock writes the list in its own way
	was := w.fgt.Entries(table)
	w.fgt.Refuses = func(r *http.Request) bool { return r.URL.Query().Get("action") == "move" }
	w.ends(w.approved(w.wish(steps(before("1", step(change.Add, table, "9"))))), change.NotDone)
	if n := len(w.fgt.Changes()); n != 3 { // added, not moved, deleted
		t.Errorf("%d %q", n, w.fgt.Changes())
	}
	w.ends(w.approved(w.wish(steps(before("1", step(change.Move, table, "3"))))), change.NotDone)
	w.fgt.Refuses = func(r *http.Request) bool { return r.Method == http.MethodDelete }
	w.ends(w.approved(w.wish(steps(step(change.Delete, table, "1")))), change.NotDone)
	if got := w.fgt.Entries(table); got != was {
		t.Error(got)
	}
	w.refused(steps(step(change.Delete, table, "1"), step(change.Delete, table, "2")), "a change of its own")
}

// Each way to write something from the list in another form. Nothing of it reaches the FortiGate.
func TestNoOtherFormGetsPastTheList(t *testing.T) {
	w := anySetting(t)
	const monitor = "system/link-monitor"
	for field, why := range map[string]string{
		"ha-priority":          noHA,            // the plain name
		"ha-prio":              "no such field", // a shortened one
		"HA-Priority":          "no such field", // another spelling
		"ha_priority":          "no such field",
		"ipv6.ip6-allowaccess": "no such field", // a nested one
		"ipv6":                 noWay,           // the group that it stands in
	} {
		w.refused(steps(step(change.Edit, monitor, "provider", field, "2")), why)
		x := step(change.Add, monitor, "new", field, "2")
		if _, err := w.relay.Prepare(t.Context(), steps(x)); err == nil {
			t.Errorf("a new entry takes %s", field)
		}
		if _, sent, err := w.dev.sendSetting(t.Context(), x); !errors.Is(err, change.ErrRefused) || len(sent) != 0 {
			t.Errorf("%s was sent: %v", field, err)
		}
	}
	for _, v := range []string{"enab", "Enable", " enable", "enable ", "enable  disable"} {
		if f := (&anysetting.Field{Name: "status", Type: "option", Values: []string{"enable", "disable"}}); fits(&anysetting.Kind{Fields: []anysetting.Field{*f}}, f, []string{v}) == nil {
			t.Errorf("%q is taken", v)
		}
	}
	if f := (&anysetting.Field{Name: "x", Type: "option"}); fits(&anysetting.Kind{Fields: []anysetting.Field{*f}}, f, []string{"y"}) == nil {
		t.Error("a word is taken that the FortiGate doesn't name")
	}
	for body, ok := range map[string]bool{
		`{"interval":5}`:                                        true,
		`{"ha-priority":5}`:                                     false,
		`{"ipv6":{"ip6-allowaccess":"https"}}`:                  false,
		`{"list":[{"id":1,"allowaccess":"https"}]}`:             false,
		`{"srcintf":"(secret, not shown)"}`:                     false,
		`{"list":[{"id":1,"x":"ENC c29tZXRoaW5n"}]}`:            false,
		`{"list":["********"]}`:                                 false,
		`{"srcintf":"(not sent by the FortiGate)"}`:             false,
		`{"srcintf":"(long text, not shown: it can hold a x)"}`: false,
		`{}`: false,
	} {
		if mayGo(monitor, []byte(body)) != ok {
			t.Errorf("the last check says %v for %s", !ok, body)
		}
	}
}

// The FortiGate takes a shorter name or another spelling for a table. What counts is the name in its answer.
func TestATableByAnotherName(t *testing.T) {
	for own, why := range map[string]string{"system/admin": noAccounts, "router/static": "Take exactly that name", "": "doesn't say which table"} {
		w := anySetting(t)
		area, name, _ := strings.Cut(own, "/")
		w.fgt.Describes = map[string]string{"/api/v2/cmdb/router/stat": `{"path":"` + area + `","name":"` + name + `","category":"table","mkey":"id","children":{"id":{"type":"integer"},"comment":{"type":"string"}}}`}
		for _, action := range []string{change.Add, change.Edit, change.Delete, change.Move} {
			w.refused(steps(step(action, "router/stat", "1", "comment", "x")), why)
			if _, sent, err := w.dev.sendSetting(t.Context(), step(action, "router/stat", "1")); !errors.Is(err, change.ErrRefused) || len(sent) != 0 {
				t.Errorf("%s was sent: %v", action, err)
			}
		}
	}
}

// A mark in place of a value, of the relay or of the device, is no value for an entry.
func TestAMarkIsNoValue(t *testing.T) {
	w := anySetting(t)
	for _, v := range []string{anysetting.Secret, anysetting.People, anysetting.LongText, anysetting.EmptyMark, unread, unsent, "ENC XXXX", " ENC c29tZXRoaW5n", "********", "•••", "(Secret, not shown)"} {
		for _, x := range []change.Step{step(change.Add, "router/static", "8", "comment", v), step(change.Edit, "router/static", "2", "comment", v)} {
			if _, err := w.relay.Prepare(t.Context(), steps(x)); err == nil {
				t.Errorf("%s takes %q", x.Action, v)
			}
			if _, sent, err := w.dev.sendSetting(t.Context(), x); !errors.Is(err, change.ErrRefused) || len(sent) != 0 {
				t.Errorf("%s of %q was sent", x.Action, v)
			}
		}
	}
}

// The FortiGate itself gives a new entry something from the list. The relay sees it and deletes the entry again. And it deletes none
// that has something like that, because it couldn't put it back.
func TestWhatTheNewEntryReallyGot(t *testing.T) {
	w := anySetting(t)
	const monitor = "system/link-monitor"
	for also, field := range map[string]string{"ha-priority": "ha-priority", "ipv6": "ipv6.ip6-allowaccess"} {
		w.fgt.Also = map[string]any{also: 7}
		if also == "ipv6" {
			w.fgt.Also[also] = map[string]any{"ip6-allowaccess": "https"}
		}
		w.ends(w.approved(w.wish(steps(step(change.Add, monitor, "new")))), change.NotDone, "The relay took it back.", field, "deleted the entry again")
		if got := w.fgt.Entries(monitor); strings.Contains(got, `"new"`) {
			t.Error(got)
		}
	}
	w.refused(steps(step(change.Delete, monitor, "second")), "ha-priority")

	// The FortiGate refuses to delete it again. Then it is there, and the change says so and names the field.
	w.fgt.Also = map[string]any{"ha-priority": 7}
	w.fgt.Refuses = func(r *http.Request) bool { return r.Method == http.MethodDelete }
	w.ends(w.approved(w.wish(steps(step(change.Add, monitor, "stays")))), change.Different, "ha-priority", "Look at it on the device")
	wants(t, w.fgt.Entries(monitor), `"stays"`)
	w.fgt.Refuses = nil

	// The same when a deleted entry comes back.
	w.fgt.Also = nil
	s := w.approved(w.wish(steps(step(change.Delete, monitor, "provider"))))
	w.fgt.Also = map[string]any{"ha-priority": 7}
	w.ends(w.approved(w.back(s)), change.NotDone, "The relay took it back.", "deleted the entry again")
}

// The last check lets only the prepared request through, and never one for a table on the list.
func TestOnlyThePreparedRequest(t *testing.T) {
	body := []byte(`{"comment":"x"}`)
	for _, one := range []struct {
		name, method, path string
		is                 request
		body               []byte
		ok                 bool
	}{
		{"add", http.MethodPost, "router/static", request{setting{"router/static", "", body}, http.MethodPost, nil}, body, true},
		{"another body", http.MethodPost, "router/static", request{setting{"router/static", "", body}, http.MethodPost, nil}, []byte(`{}`), false},
		{"delete", http.MethodDelete, "router/static/2", request{setting{"router/static", "2", nil}, http.MethodDelete, nil}, nil, true},
		{"the whole table", http.MethodDelete, "router/static", request{setting{"router/static", "", nil}, http.MethodDelete, nil}, nil, false},
		{"something inside", http.MethodDelete, "router/static/2%2Fx", request{setting{"router/static", "2/x", nil}, http.MethodDelete, nil}, nil, false},
		{"an account", http.MethodDelete, "system/admin/x", request{setting{"system/admin", "x", nil}, http.MethodDelete, nil}, nil, false},
		{"a new account", http.MethodPost, "system/admin", request{setting{"system/admin", "", body}, http.MethodPost, nil}, body, false},
		{"a rule", http.MethodDelete, "firewall/policy/5", request{setting{"firewall/policy", "5", nil}, http.MethodDelete, nil}, nil, false},
	} {
		r, err := http.NewRequestWithContext(t.Context(), one.method, "https://192.0.2.1"+cmdb+one.path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if one.is.allows(r, nil, one.body) != one.ok {
			t.Errorf("%s: want %v", one.name, one.ok)
		}
	}
}

// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	reader "github.com/besfort-ai/besfort/connectors/opnsense"
	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/change"
	"github.com/besfort-ai/besfort/internal/devicetls"
	"github.com/besfort-ai/besfort/internal/guard"
	mock "github.com/besfort-ai/besfort/mock/opnsense"
)

const (
	open  = "00000000-0000-4000-8000-000000000901"
	other = "00000000-0000-4000-8000-000000000902"
)

var ann = audit.Party{ID: "u1", Name: "Ann"}

type world struct {
	t     *testing.T
	fw    *mock.Changeable
	dev   *Client
	relay *change.Relay
	reads *reader.Connector
	log   string
	at    time.Time
}

func start(t *testing.T) *world {
	t.Helper()
	w := &world{t: t, at: time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC), log: filepath.Join(t.TempDir(), "audit.jsonl")}
	w.fw = &mock.Changeable{Server: mock.New("read-secret", 0), Key: "change-key", Secret: "change-secret"}
	w.fw.Exact = true // a rule that is not in use has no counters, and nobody may add them
	rows := w.fw.Answers["firewall/filter/search_rule"].([]any)
	w.fw.Answers["firewall/filter/search_rule"] = append(rows,
		mock.Rule(901, "400000", map[string]any{"interface": "wan", "%interface": "WAN", "protocol": "TCP", "destination_net": "192.0.2.10", "destination_port": "3389", "description": "Remote desktop from outside"}),
		mock.Rule(902, "400000", map[string]any{"protocol": "TCP", "destination_port": "8080", "description": "Printer page"}))
	w.fw.Apply()
	ts := httptest.NewUnstartedServer(w.fw)
	ts.Config.ErrorLog = log.New(io.Discard, "", 0)
	ts.StartTLS()
	t.Cleanup(ts.Close)
	sum := sha256.Sum256(ts.Certificate().Raw)
	pin := devicetls.FormatPin(sum[:])
	cl, err := reader.NewClient(reader.DeviceConfig{Name: "edge", URL: ts.URL, Key: mock.Key, Secret: "read-secret", PinSHA256: pin})
	if err != nil {
		t.Fatal(err)
	}
	reads, err := reader.New(cl)
	if err != nil {
		t.Fatal(err)
	}
	if w.dev, err = New(Config{Name: "edge", URL: ts.URL, PinSHA256: pin, Read: Key{mock.Key, "read-secret"}, Change: Key{"change-key", "change-secret"}, Ports: reads.Ports, Version: reads.Version}); err != nil {
		t.Fatal(err)
	}
	w.reads = reads
	l, err := audit.Open(w.log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	w.relay = &change.Relay{Name: "office", Version: "test", Dir: filepath.Join(t.TempDir(), "changes"), Log: l, Devices: map[string]change.Device{"edge": w.dev},
		Hides: func(string) bool { return false }, Now: func() time.Time { return w.at }, Finds: reads.Found}
	return w
}

func (w *world) wish(id string) (change.Preview, error) {
	return w.relay.Prepare(w.t.Context(), change.Wish{Device: "edge", Kind: change.Status, Rule: id, Finding: "OPN-002", For: ann})
}

func (w *world) prepare() change.Preview {
	w.t.Helper()
	p, err := w.wish(open)
	if err != nil {
		w.t.Fatal(err)
	}
	return p
}

func (w *world) approve(p change.Preview) change.State {
	w.t.Helper()
	s, err := w.relay.Approve(w.t.Context(), p.ID, p.Hash(), "local:root")
	if err != nil {
		w.t.Fatal(err)
	}
	return s
}

// is checks the rule: whether it is saved as on, and whether the firewall uses it.
func (w *world) is(saved string, used bool) {
	w.t.Helper()
	if r := w.fw.Rule(open); r["enabled"] != saved || (r["pf_rules"] != nil) != used {
		w.t.Errorf("the rule is saved as %v and used: %v", r["enabled"], r["pf_rules"] != nil)
	}
}

func (w *world) record() string {
	w.t.Helper()
	if _, _, err := audit.VerifyFile(w.log); err != nil {
		w.t.Error(err)
	}
	b, err := os.ReadFile(w.log)
	if err != nil {
		w.t.Fatal(err)
	}
	return string(b)
}

// From the finding to the check afterwards, and back.
func TestWholeWay(t *testing.T) {
	w := start(t)
	// OPNsense sends the beginning of an alias with each rule that uses it.
	w.fw.Edit(other, map[string]any{"source_net": "Bad_hosts", "alias_meta_source_net": []any{map[string]any{"value": "Bad_hosts", "summary": "https://list:not-asked-for-2@lists.example.com/bad.txt"}}})
	before := w.fw.Rule(open)
	p := w.prepare()
	for _, part := range []string{open + ` "Remote desktop from outside"`, "Finding:  OPN-002", `Before:   "enable"`, `After:    "disable"`, "THIS CHANGES TRAFFIC", "loads all saved rules", "only a person at the firewall", "nothing is sent. It stays until this change is undone or another one follows on this device"} {
		if !strings.Contains(p.Text(), part) {
			t.Errorf("%s is missing in\n%s", part, p.Text())
		}
	}
	if n := len(w.fw.Sent()); n != 0 {
		t.Fatalf("%d changes before the approval", n)
	}
	s := w.approve(p)
	w.is("0", false)
	toggle := "firewall/filter/toggle_rule/" + open
	if s.Where != change.Done || s.Gone != "yes" || !slices.Equal(w.fw.Sent(), []string{toggle + "/0", "firewall/filter/apply"}) {
		t.Fatalf("%+v\n%q", s, w.fw.Sent())
	}

	// The backup is what the firewall said before, and only this user reads it.
	file := filepath.Join(w.relay.Dir, "backups", p.ID+".json")
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(file)
	if err != nil || info.Mode().Perm() != 0o600 && runtime.GOOS != "windows" { // Windows has no such rights
		t.Errorf("%v %v", info.Mode(), err)
	}
	var kept struct {
		Rows []map[string]any `json:"/api/firewall/filter/search_rule"`
	}
	if json.Unmarshal(b, &kept) != nil {
		t.Fatal("the backup can't be read")
	}
	if strings.Contains(string(b), "not-asked-for") {
		t.Error("the backup holds the sign-in of an alias")
	}
	i := slices.IndexFunc(kept.Rows, func(r map[string]any) bool { return r["uuid"] == open })
	if sum := sha256.Sum256(b); s.Backup != hex.EncodeToString(sum[:]) || i < 0 || kept.Rows[i]["enabled"] != "1" || kept.Rows[i]["destination_port"] != "3389" {
		t.Error("the backup is not the state before")
	}

	// The record has everything that was sent and answered, and no key.
	record := w.record()
	for _, part := range []string{`"path":"/api/` + toggle + `/0"`, `"sent":"{}"`, `"answer":"{\"changed\":true,\"result\":\"Disabled\"}\n"`, `"path":"/api/firewall/filter/apply"`, `"backup_sha256":"` + s.Backup, `"finding_gone":"yes"`, `"approver":"local:root"`} {
		if !strings.Contains(record, part) {
			t.Errorf("%s is missing in the record\n%s", part, record)
		}
	}
	for _, secret := range []string{"change-key", "change-secret", "read-secret", mock.Key} {
		if strings.Contains(record+string(b), secret) {
			t.Errorf("%s is in the record or the backup", secret)
		}
	}

	// The way back is a change of its own.
	back, err := w.relay.TakeBack(t.Context(), p.ID, ann)
	if err != nil {
		t.Fatal(err)
	}
	if s := w.approve(back); s.Where != change.Done {
		t.Fatalf("%+v", s)
	}
	w.is("1", true)
	after := w.fw.Rule(open)
	for _, k := range counters {
		delete(before, k)
		delete(after, k)
	}
	a, _ := json.Marshal(before)
	c, _ := json.Marshal(after)
	if string(a) != string(c) {
		t.Errorf("before %s\nafter %s", a, c)
	}
	if _, err := w.relay.Approve(t.Context(), p.ID, p.Hash(), "local:root"); err == nil {
		t.Error("one approval counted twice")
	}
}

func TestRefusedBeforehand(t *testing.T) {
	for name, c := range map[string]struct {
		id   string
		edit map[string]any
		live bool // the edit is applied
		also map[string]any
		want string
	}{
		"any port":                   {open, map[string]any{"destination_port": ""}, true, nil, "let the relay itself in"},
		"the port of the relay":      {open, map[string]any{"destination_port": "443"}, true, nil, "let the relay itself in"},
		"a range over it":            {open, map[string]any{"destination_port": "22-3389"}, true, nil, "let the relay itself in"},
		"an alias":                   {open, map[string]any{"destination_port": "Web_ports"}, true, nil, "let the relay itself in"},
		"an alias that nobody knows": {open, map[string]any{"destination_port": "Not_there"}, true, nil, "let the relay itself in"},
		"a tunnel":                   {open, map[string]any{"protocol": "UDP", "destination_port": "51820"}, true, nil, "let the relay itself in"},
		"any protocol":               {open, map[string]any{"protocol": "any"}, true, nil, "let the relay itself in"},
		"ESP":                        {open, map[string]any{"protocol": "ESP"}, true, nil, "let the relay itself in"},
		"saved and not applied":      {open, nil, false, map[string]any{"enabled": "0"}, "somebody switched off a rule"},
		"off already":                {open, map[string]any{"enabled": "0"}, true, nil, "like this already"},
		"on and not in use":          {open, map[string]any{"pf_rules": nil}, false, nil, "does not use it now"},
		"no such finding":            {other, nil, true, nil, "no such finding"},
		"the old form":               {"0123456789abcdef0123456789abcdef", nil, true, nil, "old form"},
		"the old form with an ID":    {open, map[string]any{"legacy": true}, false, nil, "no rule with this ID"},
		"one of its own":             {open, map[string]any{"is_automatic": true}, false, nil, "no rule with this ID"},
		"no such rule":               {"00000000-0000-4000-8000-000000000999", nil, true, nil, "no rule with this ID"},
		"another address":            {"../apply", nil, true, nil, "not the ID of a rule"},
	} {
		w := start(t)
		if c.edit != nil {
			w.fw.Edit(open, c.edit)
		}
		if c.also != nil {
			w.fw.Edit(other, c.also)
		}
		if c.live {
			w.fw.Apply()
		}
		if p, err := w.wish(c.id); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v\n%s", name, err, p.Text())
		}
		if n := len(w.fw.Sent()); n != 0 {
			t.Errorf("%s: %d changes", name, n)
		}
	}
}

// An alias of ports that surely holds none of the relay's own.
func TestAliasOfPorts(t *testing.T) {
	w := start(t)
	aliases := w.fw.Answers["firewall/alias/search_item"].([]any)
	i := slices.IndexFunc(aliases, func(a any) bool { return a.(map[string]any)["name"] == "Web_ports" })
	desk := maps.Clone(aliases[i].(map[string]any))
	desk["name"], desk["uuid"], desk["content"] = "Desk", "00000000-0000-4000-8000-000000000903", "3389\n5900"
	w.fw.Answers["firewall/alias/search_item"] = append(slices.Clone(aliases), desk)
	w.fw.Edit(open, map[string]any{"destination_port": "Desk"})
	if s := w.approve(w.prepare()); s.Where != change.Done || s.Gone != "yes" {
		t.Errorf("%+v", s)
	}
}

func TestRulesThatWait(t *testing.T) {
	w := start(t)
	w.fw.Edit(other, map[string]any{"pf_rules": nil})
	p := w.prepare()
	if !strings.Contains(p.Text(), "1 other rules are on and not in use now") {
		t.Error(p.Text())
	}
	w.fw.Apply() // now nothing waits any more, so the person read something else
	if s := w.approve(p); s.Where != change.NotDone || !strings.Contains(s.Why, "Something else on the device changed") || len(w.fw.Sent()) != 0 {
		t.Errorf("%+v", s)
	}
}

func TestChangedAfterThePreview(t *testing.T) {
	for name, edit := range map[string]func(w *world){
		"the rule":     func(w *world) { w.fw.Edit(open, map[string]any{"source_net": "192.0.2.0/24"}) },
		"another rule": func(w *world) { w.fw.Edit(other, map[string]any{"enabled": "0"}) },
		"no backup": func(w *world) {
			reads := 0
			w.fw.Before = func(r *http.Request) bool { // the rule, the check, and then the backup
				if strings.HasSuffix(r.URL.Path, "/search_rule") {
					reads++
				}
				return reads != 3
			}
		},
	} {
		w := start(t)
		p := w.prepare()
		edit(w)
		s := w.approve(p)
		if s.Where != change.NotDone || len(w.fw.Sent()) != 0 {
			t.Errorf("%s: %+v", name, s)
		}
		if _, err := os.Stat(filepath.Join(w.relay.Dir, "backups", p.ID+".json")); err == nil {
			t.Errorf("%s: there is a backup", name)
		}
		if name == "another rule" && !strings.Contains(s.Why, "somebody switched off a rule") {
			t.Error(s.Why)
		}
		w.is("1", true)
	}
}

func TestRefusedByTheDevice(t *testing.T) {
	w := start(t)
	p := w.prepare()
	w.fw.Refuse = http.StatusForbidden
	if s := w.approve(p); s.Where != change.NotDone || s.Why != "The device refused it." || len(w.fw.Sent()) != 1 || s.Exchanges[0].Status != 403 {
		t.Errorf("%+v", s)
	}
	w.is("1", true)
}

// The firewall saves the change and then refuses to load it. The person who approved reads that, and what to do about it.
func TestLoadingIsRefused(t *testing.T) {
	const guide = "docs/change-rules.md"
	for _, status := range []int{http.StatusForbidden, http.StatusBadGateway} {
		w := start(t)
		p := w.prepare()
		w.fw.Says = map[string]mock.Reply{"/filter/apply": {Status: status}}
		s := w.approve(p)
		if refused := status == http.StatusForbidden; s.Where != change.Started || len(w.fw.Sent()) != 4 ||
			strings.Contains(s.Why, "refused to put it into use") != refused || strings.Contains(s.Why, "could not see") == refused ||
			strings.Contains(s.Reason(), "key for changes") != refused || strings.Contains(s.Reason(), guide) != refused {
			t.Errorf("%d: it is %q after %q: %s", status, s.Where, w.fw.Sent(), s.Reason())
		}
		if kept, err := w.relay.State(p.ID); err != nil || kept.Reason() != s.Reason() {
			t.Errorf("%d: %v, kept: %s", status, err, kept.Reason())
		}
		if later := w.later(p.ID, 6*time.Minute); later.Where != change.NotDone || !strings.HasPrefix(later.Reason(), s.Why) || !strings.HasSuffix(later.Reason(), s.Advice) {
			t.Errorf("%d: later it is %q: %s", status, later.Where, later.Reason())
		}
		w.is("1", true)
	}
}

// With a 5xx, a script behind the web server can still be at work. So this is no no.
func TestWebServerGaveUp(t *testing.T) {
	for _, status := range []int{500, 502, 503, 504} {
		w := start(t)
		p := w.prepare()
		w.fw.Refuse = status
		if s := w.approve(p); s.Where != change.Started || len(w.fw.Sent()) != 2 {
			t.Errorf("%d: %+v", status, s)
		}
		w.fw.Refuse = 0
		w.fw.Edit(open, map[string]any{"enabled": "0"}) // now it is saved, but not loaded
		w.at = w.at.Add(6 * time.Minute)
		err := w.relay.Finish(t.Context())
		if s, _ := w.relay.State(p.ID); s.Where != change.Started || err == nil || !strings.Contains(err.Error(), "saved something else than it does") {
			t.Errorf("%d, saved late: %v %+v", status, err, s)
		}
		w.fw.Edit(open, map[string]any{"enabled": "1"})
		if s := w.later(p.ID, 6*time.Minute); s.Where != change.NotDone {
			t.Errorf("%d, in the end: %+v", status, s)
		}
	}
}

// While nobody knows how the change of one person ended, the approval of another one for the same rule has to wait.
func TestTwoPreviewsOfOneRule(t *testing.T) {
	w := start(t)
	p := w.prepare()
	bobs, err := w.relay.Prepare(t.Context(), change.Wish{Device: "edge", Kind: change.Logging, Rule: open, For: audit.Party{ID: "u-bob", Name: "Bob"}})
	if err != nil {
		t.Fatal(err)
	}
	w.fw.Refuse = http.StatusBadGateway
	if s := w.approve(p); s.Where != change.Started {
		t.Fatalf("%+v", s)
	}
	w.fw.Refuse = 0
	before := len(w.fw.Sent())
	if s, err := w.relay.Approve(t.Context(), bobs.ID, bobs.Hash(), "local:root"); err == nil || !strings.Contains(err.Error(), "nobody knows yet how change "+p.ID) || s.Where != change.Prepared || len(w.fw.Sent()) != before {
		t.Errorf("%v %+v", err, s)
	}
	if _, err := w.wish(open); err != nil { // it can wait
		t.Error(err)
	}
	w.later(p.ID, 25*time.Hour)
	if s, err := w.relay.State(bobs.ID); err != nil || s.Where != change.NotDone || s.Why != "Nobody approved it in time." {
		t.Errorf("%v %+v", err, s)
	}
}

// Without a look at the end, the relay takes the change back once by itself.
func TestTakenBackByItself(t *testing.T) {
	w := start(t)
	p := w.prepare()
	var gone atomic.Bool // reading ends with the first loaded change, and comes back with the second
	var loads atomic.Int32
	w.fw.Before = func(r *http.Request) bool { return r.Method == http.MethodPost || !gone.Load() }
	w.fw.After = func(path string) bool {
		if strings.HasSuffix(path, "apply") {
			gone.Store(loads.Add(1) == 1)
		}
		return true
	}
	s := w.approve(p)
	if s.Where != change.NotDone || !strings.Contains(s.Why, "tried once to take it back") || len(s.Exchanges) != 4 || len(w.fw.Sent()) != 4 {
		t.Errorf("%+v\n%q", s, w.fw.Sent())
	}
	w.is("1", true)
	if !strings.Contains(w.record(), "/1\"") {
		t.Error("the record doesn't have the way back")
	}
}

// Saved and not loaded: the relay sees that the rule is still in use, and puts back what is saved.
func TestSavedAndNotLoaded(t *testing.T) {
	w := start(t)
	p := w.prepare()
	w.fw.Before = func(r *http.Request) bool { return !strings.HasSuffix(r.URL.Path, "/apply") }
	s := w.approve(p)
	if s.Where != change.Started || len(s.Exchanges) != 4 || s.Exchanges[1].Status != 0 {
		t.Errorf("%+v", s)
	}
	w.is("1", true)
	if s := w.later(p.ID, 6*time.Minute); s.Where != change.NotDone {
		t.Errorf("%+v", s)
	}
}

// later is what the relay says after a while.
func (w *world) later(id string, d time.Duration) change.State {
	w.t.Helper()
	w.at = w.at.Add(d)
	if err := w.relay.Finish(w.t.Context()); err != nil {
		w.t.Fatal(err)
	}
	s, err := w.relay.State(id)
	if err != nil {
		w.t.Fatal(err)
	}
	return s
}

// OPNsense shows for 5 minutes which rules were in use before the change.
func TestCountersComeLater(t *testing.T) {
	w := start(t)
	w.fw.Keeps = true
	p := w.prepare()
	if s := w.approve(p); s.Where != change.Done || s.Gone != "yes" || s.InUse != "" || len(w.fw.Sent()) != 2 {
		t.Fatalf("%+v", s)
	}
	w.is("0", true)
	if s := w.later(p.ID, 5*time.Minute); s.InUse != "" {
		t.Errorf("too early: %+v", s)
	}
	w.fw.Fresh()
	if s := w.later(p.ID, time.Minute); s.InUse != "yes" || !strings.Contains(w.record(), `"state":"looked again"`) {
		t.Errorf("%+v", s)
	}

	// At once off and on again, while the counters are still the old ones.
	back, err := w.relay.TakeBack(t.Context(), p.ID, ann)
	if err != nil {
		t.Fatal(err)
	}
	w.approve(back)
	again := w.prepare()
	if s := w.approve(again); s.Where != change.Done {
		t.Fatalf("%+v", s)
	}
	if s := w.later(back.ID, 6*time.Minute); !strings.Contains(s.InUse, "changed again") {
		t.Errorf("%+v", s)
	}
}

// The firewall says that it loaded the rules, and it did not.
func TestSaidAndNotDone(t *testing.T) {
	w := start(t)
	w.fw.Keeps = true
	p := w.prepare()
	w.approve(p)
	if s := w.later(p.ID, 6*time.Minute); s.InUse != "no" || !strings.Contains(w.record(), `"in_use":"no"`) {
		t.Errorf("%+v", s)
	}
}

// The line stays away: nobody knows the end, and the relay finds it when the firewall is back.
func TestGoneInTheMiddle(t *testing.T) {
	w := start(t)
	p := w.prepare()
	var gone atomic.Bool
	w.fw.Before = func(*http.Request) bool { return !gone.Load() }
	w.fw.After = func(path string) bool { gone.Store(strings.HasSuffix(path, "apply")); return !gone.Load() }
	s := w.approve(p)
	if s.Where != change.Started || !strings.Contains(s.Why, "tried once") {
		t.Fatalf("%+v", s)
	}
	if _, err := w.wish(open); err == nil {
		t.Error("a second change before the end of the first one")
	}
	gone.Store(false)
	w.fw.After = nil
	if s := w.later(p.ID, 3*time.Minute); s.Where != change.Started {
		t.Errorf("too early: %+v", s)
	}
	if s := w.later(p.ID, 3*time.Minute); s.Where != change.Done || s.Gone != "yes" || !strings.Contains(w.record(), `"state":"done"`) {
		t.Errorf("%+v", s)
	}
	w.is("0", false)
}

func TestOnlyThis(t *testing.T) {
	w := start(t)
	for _, c := range [][2]string{{http.MethodPost, delPath + open + "," + other}, {http.MethodPost, movePath + open}, {http.MethodPost, movePath + open + "/x"}, {http.MethodPost, "/api/firewall/filter/add_rule"}, {http.MethodPost, "/api/firewall/filter/del_rule/" + open + "/0"}, {http.MethodPost, "/api/firewall/filter/set_rule/" + open}, {http.MethodPost, togglePath + open}, {http.MethodPost, togglePath + open + "," + other + "/0"},
		{http.MethodPost, logPath + open}, {http.MethodPost, logPath + open + "/2"}, {http.MethodPost, applyPath + "/x"}, {http.MethodPost, rulesPath}, {http.MethodGet, applyPath}, {http.MethodGet, "/api/core/backup/download/this"}, {http.MethodPut, togglePath + open + "/0"}} {
		if _, err := w.dev.ask(t.Context(), c[0], c[1], ""); err == nil || !strings.Contains(err.Error(), errOther.Error()) {
			t.Errorf("%v: %v", c, err)
		}
	}
	for _, c := range [][2]string{{change.Comment, "disable"}, {change.Logging, "enable"}, {change.Logging, "utm"}, {change.Status, "2"}, {change.Status, "all"}} {
		if _, _, err := w.dev.Do(context.Background(), change.Step{Action: change.Edit, Object: change.RuleObject, ID: open, Values: []change.Value{{Field: c[0], After: []string{c[1]}}}}); err == nil {
			t.Errorf("%v went out", c)
		}
	}
	if n := len(w.fw.Sent()) + int(w.fw.Changes.Load()); n != 0 {
		t.Errorf("%d changes", n)
	}
}

func TestConfig(t *testing.T) {
	good := Config{Name: "edge", URL: "https://192.0.2.1", PinSHA256: strings.TrimSuffix(strings.Repeat("AB:", 32), ":"), Read: Key{"a", "b"}, Change: Key{"c", "d"}, Ports: func(context.Context, string, string, []map[string]any) ([][2]int, error) { return nil, nil }, Version: func(context.Context, string) (string, error) { return "", nil }}
	if _, err := New(good); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Config){
		"http": func(c *Config) { c.URL = "http://192.0.2.1" }, "a path": func(c *Config) { c.URL += "/x" }, "no name": func(c *Config) { c.Name = "" },
		"one key for both": func(c *Config) { c.Change = c.Read }, "no key for changes": func(c *Config) { c.Change = Key{} }, "no key for reading": func(c *Config) { c.Read = Key{} },
	} {
		c := good
		change(&c)
		if _, err := New(c); err == nil {
			t.Error(name)
		}
	}
}

// The relay is made for 26.7 from 26.7.11 on. On another version the preview says so, and an update since the preview stops the change.
func TestEachVersion(t *testing.T) {
	w := start(t)
	info := w.fw.Answers["diagnostics/system/system_information"].(map[string]any)
	const note = "Besfort was made for OPNsense 26.7"
	wish := func(version string) (string, error) {
		info["versions"] = []any{"OPNsense " + version + "-amd64"}
		p, err := w.wish(open)
		return p.Text(), err
	}
	for _, version := range []string{"26.7.11", "26.7.11p3", "26.7.11_1", "26.7.12", "26.7.100"} {
		if text, err := wish(version); err != nil || strings.Contains(text, note) {
			t.Errorf("%s: %v\n%s", version, err, text)
		}
	}
	p := w.prepare()
	for _, version := range []string{"26.7", "26.7.1", "26.7.10", "26.7.10p11", "26.10.11", "27.1", "27.1.11", "27.7.11", "27.1.b_317", "27.1.r1"} {
		if text, err := wish(version); err != nil || !strings.Contains(text, note) || !strings.Contains(text, "This one has "+version+". Please") {
			t.Errorf("%s: %v\n%s", version, err, text)
		}
	}
	if s := w.approve(p); s.Where != change.NotDone || !strings.Contains(s.Why, "changed since the preview") || len(w.fw.Sent()) != 0 {
		t.Errorf("%+v", s)
	}
	for _, versions := range []any{[]any{}, nil, "x", []any{"OPNsense 27.1.custom-amd64"}, []any{"Other 26.7.11-amd64"}} {
		info["versions"] = versions
		if _, err := w.wish(open); !errors.Is(err, change.ErrVersion) || len(w.fw.Sent()) != 0 {
			t.Errorf("a change on %v: %v", versions, err)
		}
	}
}

// A rule with a field that is missing or of another kind stays as it is, and the answer names the field. The preview names a new one.
func TestOnlyKnownFields(t *testing.T) {
	for name, c := range map[string]struct {
		field string
		value any
		want  string
	}{
		"a missing one":             {"sched", nil, `without the field "sched"`},
		"a new one":                 {"allow-all", "1", ""},
		"a new one that is shown":   {"%allow-all", "Yes", ""},
		"the old form":              {"legacy", false, ""},
		"a text that is a switch":   {"quick", true, `the field "quick" in a form`},
		"a text that is a list":     {"interface", []any{}, `the field "interface" in a form`},
		"a counter that is a text":  {"packets", "7", `the field "packets" in a form`},
		"a list that is a text":     {"category_colors", "", `the field "category_colors" in a form`},
		"what is shown for a value": {"%gateway", "Default", ""},
		"what is behind an alias":   {"alias_meta_source_net", []any{map[string]any{"value": "any"}}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			w := start(t)
			w.fw.Edit(open, map[string]any{c.field: c.value})
			p, err := w.wish(open)
			if isNew := strings.HasPrefix(name, "a new one") || name == "the old form"; isNew != strings.Contains(p.Text(), fmt.Sprintf("does: %q", c.field)) {
				t.Errorf("the note is not right:\n%s", p.Text())
			}
			if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
				t.Error(err)
			}
			if len(w.fw.Sent()) != 0 {
				t.Error("something was changed")
			}
		})
	}
}

// Without a backup, nothing goes out.
func TestNoBackupNoChange(t *testing.T) {
	w := start(t)
	p := w.prepare()
	if err := os.WriteFile(filepath.Join(w.relay.Dir, "backups"), nil, 0o600); err != nil { // a file where the folder has to be
		t.Fatal(err)
	}
	if s := w.approve(p); s.Where != change.NotDone || !strings.Contains(s.Why, "There is no backup, so nothing was sent") || len(w.fw.Sent()) != 0 {
		t.Errorf("%+v", s)
	}
}

// Only the backup that undoes the last change stays.
func TestOneBackupStays(t *testing.T) {
	w := start(t)
	dir := filepath.Join(w.relay.Dir, "backups")
	notes := filepath.Join(dir, "notes.txt") // of somebody else
	if err := errors.Join(os.MkdirAll(dir, 0o700), os.WriteFile(notes, nil, 0o600)); err != nil {
		t.Fatal(err)
	}
	stay := func(when string, want ...string) {
		t.Helper()
		files, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, f := range files {
			if f.Name() != "notes.txt" {
				got = append(got, strings.TrimSuffix(f.Name(), ".json"))
			}
		}
		if !slices.Equal(got, want) || len(files) != len(want)+1 {
			t.Errorf("%s: %q stay, want %q", when, got, want)
		}
	}
	undo := func(id string) change.Preview {
		t.Helper()
		p, err := w.relay.TakeBack(t.Context(), id, ann)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	first := w.prepare()
	if s := w.approve(first); s.Where != change.Done {
		t.Fatalf("%+v", s)
	}
	stay("after a change", first.ID)
	if back := undo(first.ID); !strings.Contains(back.Text(), "It goes when this is done") {
		t.Error(back.Text())
	} else if s := w.approve(back); s.Where != change.Done {
		t.Fatalf("%+v", s)
	}
	stay("after it was undone")
	second := w.prepare()
	w.approve(second)
	stay("after the next change", second.ID)
	w.fw.Says = map[string]mock.Reply{"/0": {Body: `{"result":"failed"}`}, "/1": {Body: `{"result":"failed"}`}}
	if s := w.approve(undo(second.ID)); s.Where != change.NotDone {
		t.Fatalf("%+v", s)
	}
	stay("after one that did nothing", second.ID)
	w.fw.Says, w.fw.Refuse = nil, http.StatusBadGateway
	third := undo(second.ID)
	if s := w.approve(third); s.Where != change.Started {
		t.Fatalf("%+v", s)
	}
	both := []string{second.ID, third.ID}
	slices.Sort(both)
	stay("while nobody knows the end", both...)
	next, err := w.relay.Prepare(t.Context(), change.Wish{Device: "edge", Kind: change.Logging, Rule: other, For: ann})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.relay.Approve(t.Context(), next.ID, next.Hash(), "local:root"); err == nil || !strings.Contains(err.Error(), "nobody knows yet how change "+third.ID+" of this device ended") {
		t.Error("another rule of the same device:", err)
	}
	stay("after another one could not begin", both...)
	w.fw.Refuse = 0
	if s := w.later(third.ID, 6*time.Minute); s.Where != change.NotDone {
		t.Fatalf("%+v", s)
	}
	stay("after the relay looked", second.ID)
	if n := strings.Count(w.record(), `"state":"backup removed"`); n != 4 {
		t.Errorf("the record names %d removed backups", n)
	}
	s, err := w.relay.State(first.ID)
	if err != nil || s.Removed.IsZero() {
		t.Errorf("%+v, %v", s, err)
	}
}

// Somebody has to look at the device after a way back that ended as different. So the state before both changes stays.
func TestBackupStaysAfterHalfAWayBack(t *testing.T) {
	w := start(t)
	files := func() (got []string) {
		all, err := os.ReadDir(filepath.Join(w.relay.Dir, "backups"))
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range all {
			got = append(got, strings.TrimSuffix(f.Name(), ".json"))
		}
		return got
	}
	logging := func(rule string) change.Preview {
		p, err := w.relay.Prepare(t.Context(), change.Wish{Device: "edge", Kind: change.Logging, Rule: rule, For: ann})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	broken := func(p change.Preview) {
		w.fw.Before = func(r *http.Request) bool { return !strings.HasSuffix(r.URL.Path, "/apply") }
		if s := w.approve(p); s.Where != change.Started {
			t.Fatalf("%+v", s)
		}
		w.fw.Before = nil
		if s := w.later(p.ID, 6*time.Minute); s.Where != change.Different {
			t.Fatalf("%+v", s)
		}
	}
	w.fw.Edit(open, map[string]any{"log": "0"})
	w.fw.Edit(other, map[string]any{"log": "0"})
	first := logging(open)
	if s := w.approve(first); s.Where != change.Done {
		t.Fatalf("%+v", s)
	}
	back, err := w.relay.TakeBack(t.Context(), first.ID, ann)
	if err != nil {
		t.Fatal(err)
	}
	broken(back)
	want := []string{first.ID, back.ID}
	slices.Sort(want)
	if got := files(); !slices.Equal(got, want) {
		t.Errorf("after the way back: %q, want %q", got, want)
	}
	if s, err := w.relay.State(first.ID); err != nil || !s.Removed.IsZero() {
		t.Errorf("%+v %v", s, err)
	}
	next := logging(other)
	broken(next) // another one without a good end takes nothing away from it
	if got := files(); !slices.Contains(got, first.ID) || !slices.Contains(got, next.ID) {
		t.Errorf("after another one that ended as different: %q", got)
	}
	w.fw.Edit(other, map[string]any{"log": "0"})
	last := logging(other)
	if s := w.approve(last); s.Where != change.Done {
		t.Fatalf("%+v", s)
	}
	if got := files(); !slices.Equal(got, []string{last.ID}) {
		t.Errorf("after one that was done: %q", got)
	}
}

// What the firewall answers counts, and not only its status.
func TestAnswersOfTheDevice(t *testing.T) {
	const saving, loading = "/0", "/apply"
	good := `{"result":"Disabled","changed":true`
	for name, c := range map[string]struct {
		says        map[string]mock.Reply
		where, last string // at once, and after 6 minutes
		sent        int
	}{
		"not saved":              {map[string]mock.Reply{saving: {Body: `{"result":"failed"}`}}, change.NotDone, change.NotDone, 1},
		"saved the other way":    {map[string]mock.Reply{saving: {Body: `{"result":"Enabled","changed":false}`}}, change.NotDone, change.NotDone, 1},
		"refused, but it did it": {map[string]mock.Reply{saving: {Status: 500, Body: `{}`, Does: true}}, change.NotDone, change.NotDone, 3},
		"not loaded":             {map[string]mock.Reply{loading: {Body: `{"status":"failed"}`}}, change.Started, change.NotDone, 4},
		"loading says nothing":   {map[string]mock.Reply{loading: {Body: ``}}, change.Started, change.NotDone, 4},
		"a long answer":          {map[string]mock.Reply{saving: {Body: good + `,"x":"` + strings.Repeat("ab ", 1000) + `"}`, Does: true}}, change.Done, change.Done, 2},
		"a password in it":       {map[string]mock.Reply{saving: {Body: good + `,"password":"made-up-Hunter22"}`, Does: true}}, change.Done, change.Done, 2},
	} {
		w := start(t)
		p := w.prepare()
		w.fw.Says = c.says
		s := w.approve(p)
		if s.Where != c.where || len(w.fw.Sent()) != c.sent {
			t.Errorf("%s: %+v\n%q", name, s, w.fw.Sent())
		}
		if short := strings.HasPrefix(s.Exchanges[0].Answer, "(not kept: "); short != (name == "a long answer" || name == "a password in it") || strings.Contains(w.record(), "Hunter22") {
			t.Errorf("%s: the record has %.80s", name, s.Exchanges[0].Answer)
		}
		w.fw.Says = nil
		if s := w.later(p.ID, 6*time.Minute); s.Where != c.last {
			t.Errorf("%s, later: %+v", name, s)
		}
	}
}

// The line is gone after saving, also for the way back. So the rule is saved as off and still in use, and that is no end.
func TestSavedAndStillInUse(t *testing.T) {
	w := start(t)
	p := w.prepare()
	w.fw.Before = func(r *http.Request) bool {
		return !strings.HasSuffix(r.URL.Path, "/apply") && !strings.HasSuffix(r.URL.Path, "/1")
	}
	if s := w.approve(p); s.Where != change.Started {
		t.Fatalf("%+v", s)
	}
	w.is("0", true)
	w.at = w.at.Add(6 * time.Minute)
	if err := w.relay.Finish(t.Context()); err == nil || !strings.Contains(err.Error(), "saved something else than it does") {
		t.Error(err)
	}
}

func TestFindingAfterwards(t *testing.T) {
	for want, after := range map[string]func() ([]string, error){
		"yes":       func() ([]string, error) { return []string{"OPN-005"}, nil },
		"no":        func() ([]string, error) { return []string{"OPN-002"}, nil },
		"not known": func() ([]string, error) { return nil, io.EOF },
	} {
		w := start(t)
		p := w.prepare()
		w.relay.Finds = func(context.Context, string, string) ([]string, error) { return after() }
		if s := w.approve(p); s.Where != change.Done || s.Gone != want {
			t.Errorf("%s: %+v", want, s)
		}
	}
}

// The relay's own port, whatever it is, and an alias with a part that nobody knows.
func TestPortsThatCanBeTheRelays(t *testing.T) {
	w := start(t)
	for _, port := range []string{w.dev.base.Port(), "53", "853", "50-60"} {
		w.fw.Edit(open, map[string]any{"destination_port": port})
		if _, err := w.wish(open); err == nil || !strings.Contains(err.Error(), errWay.Error()) {
			t.Error(port, err)
		}
	}
	aliases := w.fw.Answers["firewall/alias/search_item"].([]any)
	i := slices.IndexFunc(aliases, func(a any) bool { return a.(map[string]any)["name"] == "Web_ports" })
	desk := maps.Clone(aliases[i].(map[string]any))
	desk["name"], desk["uuid"], desk["content"] = "Desk", "00000000-0000-4000-8000-000000000903", "3389\nNot_there"
	w.fw.Answers["firewall/alias/search_item"] = append(slices.Clone(aliases), desk)
	w.fw.Edit(open, map[string]any{"destination_port": "Desk"})
	if _, err := w.wish(open); err == nil || !strings.Contains(err.Error(), errWay.Error()) {
		t.Error(err)
	}
}

func TestHalfAList(t *testing.T) {
	w := start(t)
	w.fw.Says = map[string]mock.Reply{"/search_rule": {Body: `{"total":2,"rowCount":1,"current":1,"rows":[{"uuid":"` + open + `","enabled":"1","description":"x"}]}`}}
	if _, err := w.dev.Read(t.Context(), change.RuleObject, open); err == nil || !strings.Contains(err.Error(), "not complete") {
		t.Error(err)
	}
}

// Without the counters, nobody knows what loading the rules would do.
func TestNoCounters(t *testing.T) {
	w := start(t)
	p := w.prepare()
	w.approve(p)
	w.at = w.at.Add(6 * time.Minute)
	for _, r := range w.fw.Answers["firewall/filter/search_rule"].([]any) {
		delete(r.(map[string]any), "pf_rules")
	}
	if _, err := w.relay.TakeBack(t.Context(), p.ID, ann); err == nil || !strings.Contains(err.Error(), "does not say which rules it uses") {
		t.Error(err)
	}
}

// Found has to be about this rule, and about all of it.
func TestFoundIsSure(t *testing.T) {
	w := start(t)
	if found, err := w.relay.Finds(t.Context(), "edge", open); err != nil || !slices.Contains(found, "OPN-002") {
		t.Fatal(found, err)
	}
	w.fw.Refused["firewall/alias/search_item"] = http.StatusForbidden
	if _, err := w.relay.Finds(t.Context(), "edge", open); err == nil || !strings.Contains(err.Error(), "aliases could not be read") {
		t.Error(err)
	}
	delete(w.fw.Refused, "firewall/alias/search_item")
	reads := 0
	w.fw.Before = func(r *http.Request) bool {
		if strings.HasSuffix(r.URL.Path, "/search_rule") {
			if reads++; reads == 3 { // somebody puts a rule in front
				rows := w.fw.Answers["firewall/filter/search_rule"].([]any)
				w.fw.Answers["firewall/filter/search_rule"] = append([]any{mock.Rule(904, "1", map[string]any{"description": "New"})}, rows...)
			}
		}
		return true
	}
	if _, err := w.relay.Finds(t.Context(), "edge", open); err == nil || !strings.Contains(err.Error(), "rules changed while") {
		t.Error(reads, err)
	}
}

// Logging on and back. The firewall never shows whether a loaded rule logs, so the relay doesn't say it.
func TestLogging(t *testing.T) {
	w := start(t)
	w.fw.Edit(open, map[string]any{"log": "0"})
	before := w.fw.Rule(open)
	p, err := w.relay.Prepare(t.Context(), change.Wish{Device: "edge", Kind: change.Logging, Rule: open, Finding: "OPN-003", For: ann})
	if err != nil {
		t.Fatal(err)
	}
	for _, part := range []string{"What:     the logging", `Before:   "disable"`, `After:    "all"`, "No traffic changes", "loads all saved rules"} {
		if !strings.Contains(p.Text(), part) {
			t.Errorf("%s is missing in\n%s", part, p.Text())
		}
	}
	toggle := "firewall/filter/toggle_rule_log/" + open
	if s := w.approve(p); s.Where != change.Done || s.Gone != "yes" || !slices.Equal(w.fw.Sent(), []string{toggle + "/1", "firewall/filter/apply"}) {
		t.Fatalf("%+v\n%q", s, w.fw.Sent())
	}
	if s := w.later(p.ID, 6*time.Minute); !strings.HasPrefix(s.InUse, "not known") {
		t.Errorf("%+v", s)
	}
	back, err := w.relay.TakeBack(t.Context(), p.ID, ann)
	if err != nil {
		t.Fatal(err)
	}
	if s := w.approve(back); s.Where != change.Done || !slices.Equal(w.fw.Sent()[2:], []string{toggle + "/0", "firewall/filter/apply"}) {
		t.Errorf("%+v\n%q", s, w.fw.Sent())
	}
	after := w.fw.Rule(open)
	for _, k := range counters {
		delete(before, k)
		delete(after, k)
	}
	if !reflect.DeepEqual(before, after) {
		t.Errorf("before %v\nafter %v", before, after)
	}
}

// Without an answer about loading, what is saved says nothing about what the firewall does.
func TestLoggingWithoutAnEnd(t *testing.T) {
	for _, back := range []bool{false, true} { // whether the way back is saved
		w := start(t)
		w.fw.Edit(open, map[string]any{"log": "0"})
		p, err := w.relay.Prepare(t.Context(), change.Wish{Device: "edge", Kind: change.Logging, Rule: open, For: ann})
		if err != nil {
			t.Fatal(err)
		}
		w.fw.Before = func(r *http.Request) bool {
			return !strings.HasSuffix(r.URL.Path, "/apply") && (back || !strings.HasSuffix(r.URL.Path, "/0"))
		}
		if s := w.approve(p); s.Where != change.Started {
			t.Errorf("%+v", s)
		}
		if s := w.later(p.ID, 6*time.Minute); s.Where != change.Different {
			t.Errorf("%+v", s)
		}
	}
}

func TestLoggingRefused(t *testing.T) {
	w := start(t)
	wish := change.Wish{Device: "edge", Kind: change.Logging, Rule: open, For: ann}
	for want, log := range map[string]any{"like this already": "1", "did not say what the logging": "2"} {
		w.fw.Edit(open, map[string]any{"log": log})
		if _, err := w.relay.Prepare(t.Context(), wish); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%v: %v", log, err)
		}
	}
	w.fw.Edit(open, map[string]any{"log": "0"})
	p, err := w.relay.Prepare(t.Context(), wish)
	if err != nil {
		t.Fatal(err)
	}
	w.fw.Says = map[string]mock.Reply{"/1": {Body: `{"status":"error","message":"made up"}`}}
	if s := w.approve(p); s.Where != change.NotDone || len(w.fw.Sent()) != 1 {
		t.Errorf("%+v", s)
	}
}

const third = "00000000-0000-4000-8000-000000000905"

// Two people switch off two rules in the same moment. One of them begins, and the other one is told to wait, or comes after
// its end.
func TestTwoPeopleAtOnce(t *testing.T) {
	both := 0
	for range 20 {
		w := start(t)
		rows := w.fw.Answers["firewall/filter/search_rule"].([]any)
		w.fw.Answers["firewall/filter/search_rule"] = append(rows, mock.Rule(905, "400000", map[string]any{"protocol": "TCP", "destination_port": "5900", "description": "Screens"}))
		w.fw.Apply()
		var made []change.Preview
		for i, id := range []string{open, third} {
			p, err := w.relay.Prepare(t.Context(), change.Wish{Device: "edge", Kind: change.Status, Rule: id, For: audit.Party{ID: fmt.Sprint("u", i), Name: "Somebody"}})
			if err != nil {
				t.Fatal(err)
			}
			made = append(made, p)
		}
		ends, said := make([]change.State, 2), make([]error, 2)
		var all sync.WaitGroup
		for i, p := range made {
			all.Go(func() {
				ends[i], said[i] = w.relay.Approve(context.WithoutCancel(t.Context()), p.ID, p.Hash(), "local:root")
			})
		}
		all.Wait()
		done := 0
		for i, s := range ends {
			r := w.fw.Rule(made[i].Steps[0].ID)
			off := r["enabled"] == "0" && r["pf_rules"] == nil
			switch {
			case s.Where == change.Done && off:
				done++
			case s.Where == change.Prepared && said[i] != nil && strings.Contains(said[i].Error(), "of this device ended") && r["enabled"] == "1" && r["pf_rules"] != nil:
			default:
				t.Errorf("%s (%s), and the rule is saved as %v, used: %v", s.Where, s.Why, r["enabled"], r["pf_rules"] != nil)
			}
		}
		if done == 2 {
			both++
		}
		if done == 0 {
			t.Errorf("none was done: %v | %v", said[0], said[1])
		}
	}
	t.Logf("both done %d of 20 times", both)
}

// The relay ends in the middle of a change, as when the power goes. The next one looks, sends nothing and says what is.
func TestRelayEndsInTheMiddle(t *testing.T) {
	for at, want := range map[string]string{"/0": "", "/apply": change.Done} { // after this was done, without its answer
		w := start(t)
		p := w.prepare()
		there, stay := make(chan bool), make(chan bool)
		var once sync.Once
		var cut atomic.Bool
		w.fw.After = func(path string) bool {
			if strings.HasSuffix(path, at) {
				once.Do(func() { close(there); <-stay; cut.Store(true) })
			}
			return !cut.Load()
		}
		old := w.relay
		ended := make(chan bool)
		go func() {
			defer close(ended)
			_, _ = old.Approve(context.Background(), p.ID, p.Hash(), "local:root")
		}()
		<-there
		// What is on the disk in this moment is all that the next relay has.
		dir := filepath.Join(t.TempDir(), "changes")
		if err := os.CopyFS(dir, os.DirFS(w.relay.Dir)); err != nil {
			t.Fatal(err)
		}
		next := &change.Relay{Name: "office", Version: "test", Dir: dir, Log: w.relay.Log, Devices: w.relay.Devices, Hides: w.relay.Hides, Now: func() time.Time { return w.at.Add(6 * time.Minute) }, Finds: w.relay.Finds}
		close(stay)
		<-ended
		w.fw.After = nil
		// The old one is gone and took nothing back: the rule is as in the moment of the end.
		w.fw.Edit(open, map[string]any{"enabled": "0"})
		if want == "" {
			w.fw.Edit(open, map[string]any{"pf_rules": 1})
		} else {
			w.fw.Apply()
		}
		sent := len(w.fw.Sent())
		err := next.Finish(t.Context())
		s, err2 := next.State(p.ID)
		if err2 != nil {
			t.Fatal(err2)
		}
		if want == "" {
			if s.Where != change.Started || err == nil || !strings.Contains(err.Error(), "saved something else than it does") {
				t.Errorf("%s: %v %+v", at, err, s)
			}
		} else if s.Where != want || err != nil {
			t.Errorf("%s: %v %+v", at, err, s)
		}
		if _, err := next.Approve(t.Context(), p.ID, p.Hash(), "local:root"); err == nil {
			t.Errorf("%s: approved a second time", at)
		}
		if len(w.fw.Sent()) != sent {
			t.Errorf("%s: the next relay sent something", at)
		}
	}
}

// sends is the last stop before the network. It counts what gets there and answers nothing.
type sends struct{ n int }

func (s *sends) RoundTrip(*http.Request) (*http.Response, error) {
	s.n++
	return nil, io.EOF
}

// A request that the relay knows goes only to the address in its settings, and only over HTTPS.
func TestOnlyThisFirewall(t *testing.T) {
	w := start(t)
	gate, next := w.dev.http.Transport.(only), &sends{}
	gate.next = next
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		for name, c := range map[string]struct {
			edit func(r *http.Request)
			goes bool
		}{
			"as it is":               {func(*http.Request) {}, true},
			"the same host, by name": {func(r *http.Request) { r.Host = r.URL.Host }, true},
			"no name of a host":      {func(r *http.Request) { r.Host = "" }, true},
			"HTTP":                   {func(r *http.Request) { r.URL.Scheme = "http" }, false},
			"another computer":       {func(r *http.Request) { r.URL.Host, r.Host = "192.0.2.99", "192.0.2.99" }, false},
			"another port":           {func(r *http.Request) { r.URL.Host, r.Host = r.URL.Hostname()+":1", "" }, false},
			"another Host header":    {func(r *http.Request) { r.Host = "other.example.com" }, false},
			"an empty question":      {func(r *http.Request) { r.URL.RawQuery, r.URL.ForceQuery = "", true }, false},
		} {
			path, body := aliasesPath, io.Reader(nil)
			if method == http.MethodPost {
				path, body = applyPath, strings.NewReader(nothing)
			}
			r, err := http.NewRequestWithContext(t.Context(), method, w.dev.base.String()+path, body)
			if err != nil {
				t.Fatal(err)
			}
			c.edit(r)
			next.n = 0
			if _, err := gate.RoundTrip(r); errors.Is(err, errOther) == c.goes || (next.n == 1) != c.goes {
				t.Errorf("%s, %s: %d went out, %v", method, name, next.n, err)
			}
		}
	}
}

// Both keys are the relay's own, so no text that goes out can show one of their parts.
func TestKeysStayInTheRelay(t *testing.T) {
	w := start(t)
	parts := []string{"made-up-read-key-4711", "made-up-read-secret-4712", "made-up-change-key-4713", "made-up-change-secret-4714"}
	if _, err := New(Config{Name: "edge", URL: w.dev.base.String(), Read: Key{parts[0], parts[1]}, Change: Key{parts[2], parts[3]}, Ports: w.reads.Ports, Version: w.reads.Version}); err != nil {
		t.Fatal(err)
	}
	for _, part := range parts {
		if clean, reason := guard.Text(t.Context(), "the firewall said "+part); reason == "" || strings.Contains(clean, part) {
			t.Errorf("%s goes out: %s", part, clean)
		}
	}
}

// A change goes only to the firewall with the right certificate, and the relay sees when that one ends.
func TestCertificateOfAChange(t *testing.T) {
	w := start(t)
	for _, c := range [][3]string{{http.MethodGet, rulesPath, allFields}, {http.MethodPost, applyPath, ""}} {
		ctx, shown := devicetls.Look(t.Context())
		if _, err := w.dev.ask(ctx, c[0], c[1], c[2]); err != nil {
			t.Fatal(err)
		}
		if shown.Certificate(time.Now(), true).CertificateEnds == "" {
			t.Errorf("%s: nobody saw the certificate", c[0])
		}
	}
	sent := len(w.fw.Sent())
	other, err := New(Config{Name: "edge", URL: w.dev.base.String(), PinSHA256: strings.Repeat("ab", 32), Read: Key{mock.Key, "read-secret"}, Change: Key{"change-key", "change-secret"}, Ports: w.reads.Ports, Version: w.reads.Version})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.ask(t.Context(), http.MethodPost, applyPath, ""); err == nil || !strings.Contains(err.Error(), "does not match the pinned") || len(w.fw.Sent()) != sent {
		t.Errorf("another certificate: %v", err)
	}
}

// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/internal/anysetting"
	mock "github.com/besfort-ai/besfort/mock/opnsense"
)

type wentOut struct{ paths []string }

func (s *wentOut) RoundTrip(r *http.Request) (*http.Response, error) {
	s.paths = append(s.paths, r.URL.Path)
	return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
}

// Every address only reads, and every field with a name like a secret is hidden or somebody has decided that it is none.
func TestKinds(t *testing.T) {
	like := regexp.MustCompile(`(?i)pass|secret|psk|key|priv|prv|seed|token|credential`)
	if len(kinds) < 90 {
		t.Errorf("only %d kinds", len(kinds))
	}
	for name, k := range kinds {
		if !onlyReads.MatchString(k.path) {
			t.Errorf("%s asks %s", name, k.path)
		}
		if len(k.right) < 5 {
			t.Errorf("%s needs a right without a name", name)
		}
		if len(k.Fields) < 2 && !k.Single || len(k.Fields) == 0 {
			t.Errorf("%s has no fields", name)
		}
		for _, f := range k.Fields {
			if like.MatchString(f.Name) && !f.Hidden() && !f.Harmless && !strings.Contains(" boolean integer number option reference port network ", " "+f.Type+" ") {
				t.Errorf("%s: %s (%s) would be shown", name, f.Name, f.Type)
			}
		}
	}
}

// These names sound like a secret, and the values are what somebody asks for.
func TestNoSecrets(t *testing.T) {
	for kind, name := range map[string]string{"kea/dhcpv4/option": "code", "kea/dhcpv6/option": "code", "captiveportal/zone": "authEnforceGroup"} {
		k := kinds[kind]
		if k == nil || !slices.ContainsFunc(k.Fields, func(f anysetting.Field) bool { return f.Name == name && !f.Hidden() }) {
			t.Errorf("%s: %s is hidden or missing", kind, name)
		}
	}
}

// An address goes out only when its last part is a word for reading, also when the list holds it.
func TestOnlyReadingGoesOut(t *testing.T) {
	next := &wentOut{}
	g := gate{host: "192.0.2.1", next: next}
	ask := func(path string) error {
		r, err := http.NewRequest(http.MethodGet, "https://192.0.2.1"+base+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		r.URL.RawQuery = readPaths[path].query
		_, err = g.RoundTrip(r)
		return err
	}
	for path := range readPaths {
		if err := ask(path); err != nil {
			t.Errorf("%s: %v", path, err)
		}
	}
	all := len(next.paths)
	for _, path := range []string{
		"firewall/filter/apply", "unbound/service/reconfigure", "unbound/service/restart", "unbound/service/start", "unbound/service/stop",
		"core/system/reboot", "core/system/halt", "firewall/filter/savepoint", "firewall/alias/set", "firewall/alias/set_item",
		"firewall/alias/add_item", "firewall/alias/del_item", "firewall/alias/toggle_item", "firewall/alias/reconfigure", "cron/service/reconfigure",
		"core/firmware/update", "firewall/alias/get/../set", "firewall/alias/search_item/apply/now",
	} {
		readPaths[path] = struct{ query, right string }{}
		if err := ask(path); !errors.Is(err, ErrNotReadOnly) {
			t.Errorf("%s went out", path)
		}
		delete(readPaths, path)
	}
	if len(next.paths) != all {
		t.Errorf("%d requests went out", len(next.paths)-all)
	}
}

// Every kind that list_settings names is in the list of the calls: with the ones that change it, or with the reason why there are none.
// None of them gets past the gate for reading, also when somebody puts it on the list of what may be read.
func TestEveryKindHasItsCalls(t *testing.T) {
	g := gate{host: "192.0.2.1", next: &wentOut{}}
	call := regexp.MustCompile(`^[a-z0-9_]+/[a-z0-9_]+/[a-z0-9_]+$`)
	for name, k := range kinds {
		c, there := calls[name]
		if !there {
			t.Errorf("%s has no line", name)
			continue
		}
		if c.Only != "" {
			if c.Add+c.Set+c.Del+c.Apply != "" {
				t.Errorf("%s is only read and has calls", name)
			}
			continue
		}
		if c.Around == "" || len(c.Right) < 5 || strings.HasSuffix(c.Right, "and ") || k.Single != (c.Add == "") || k.Single != (c.Del == "") {
			t.Errorf("%s: %+v", name, c)
		}
		for _, field := range slices.Concat(c.With, c.Not, []string{c.Name}) {
			if field != "" && !slices.ContainsFunc(k.Fields, func(f anysetting.Field) bool { return f.Name == field }) {
				t.Errorf("%s has no field %s", name, field)
			}
		}
		for _, path := range []string{c.Add, c.Set, c.Del, c.Apply} {
			if path == "" {
				continue
			}
			if !call.MatchString(path) || onlyReads.MatchString(path) {
				t.Errorf("%s: %s", name, path)
			}
			if _, read := readPaths[path]; read {
				t.Errorf("%s is on the list for reading", path)
			}
			readPaths[path] = struct{ query, right string }{}
			for _, method := range []string{http.MethodGet, http.MethodPost} {
				r, err := http.NewRequest(method, "https://192.0.2.1"+base+path, nil)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := g.RoundTrip(r); !errors.Is(err, ErrNotReadOnly) {
					t.Errorf("%s %s went out with the key for reading", method, path)
				}
			}
			delete(readPaths, path)
		}
	}
	for name := range calls {
		if kinds[name] == nil {
			t.Errorf("list_settings has no %s", name)
		}
	}
	for _, name := range []string{"cron/job", "monit", "monit/service", "monit/test", "monit/alert", "auth/user", "auth/group", "auth/priv", "trust", "trust/ca", "trust/cert", "core/hasync"} {
		if calls[name].Only == "" {
			t.Errorf("%s can be changed", name)
		}
	}
}

// The simulated OPNsense takes the calls of the list, under the names that each part has for them, and does what OPNsense does with them.
func TestSimulatedSave(t *testing.T) {
	part := func(kind string) *mock.Part {
		c, _ := CallsOf(kind)
		return &mock.Part{List: kinds[kind].path, Set: c.Set, Apply: c.Apply, Around: c.Around, Page: kinds[kind].Single}
	}
	routes, hosts, aliases, syslog := part("routes/route"), part("unbound/host"), part("unbound/alias"), part("syslog")
	fw := &mock.Changeable{Server: mock.New("read-secret", 0), Key: "change-key", Secret: "change-secret", Parts: []*mock.Part{routes, hosts, aliases, syslog}}
	fw.Answers[routes.List] = []any{map[string]any{"uuid": "r-1", "network": "192.0.2.0/24", "descr": "old"}}
	fw.Answers[hosts.List] = []any{map[string]any{"uuid": "h-1", "hostname": "www", "description": "old"}}
	fw.Answers[aliases.List] = []any{map[string]any{"uuid": "a-1", "hostname": "web"}}
	fw.Answers[syslog.List] = map[string]any{"syslog": map[string]any{"general": map[string]any{"enabled": "1", "maxpreserve": "31"}}}
	send := func(path, body string) (int, map[string]any) {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, "/api/"+path, strings.NewReader(body))
		r.SetBasicAuth("change-key", "change-secret")
		w := httptest.NewRecorder()
		fw.ServeHTTP(w, r)
		var answer map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &answer); err != nil {
			t.Fatalf("%s: %v %s", path, err, w.Body)
		}
		return w.Code, answer
	}
	field := func(rows []any, at int, name string) any { return rows[at].(map[string]any)[name] }

	// Two parts with different names. A save leaves the fields that nobody sent, and is not in use yet.
	for _, c := range []struct {
		part                *mock.Part
		id, body, name, was string
	}{
		{routes, "r-1", `{"route":{"descr":"new","unknown":"1"}}`, "network", "192.0.2.0/24"},
		{hosts, "h-1", `{"host":{"description":"new"}}`, "hostname", "www"},
	} {
		if _, a := send(c.part.Set+"/"+c.id, c.body); a["result"] != "saved" {
			t.Errorf("%s: %v", c.part.Set, a)
		}
		rows := fw.Rows(c.part)
		if _, there := rows[0].(map[string]any)["unknown"]; len(rows) != 1 || field(rows, 0, c.name) != c.was || there || c.part.Used != nil {
			t.Errorf("%s: %v, in use %v", c.part.Set, rows, c.part.Used)
		}
	}
	if field(fw.Rows(routes), 0, "descr") != "new" || field(fw.Rows(hosts), 0, "description") != "new" {
		t.Error("a new text is not saved")
	}

	// An apply puts all that is saved for the same part into use, whoever saved it, and nothing of another part.
	send(aliases.Set+"/a-1", `{"alias":{"hostname":"by somebody else"}}`)
	send(hosts.Apply, `{}`)
	if len(hosts.Used) != 1 || len(aliases.Used) != 1 || field(aliases.Used, 0, "hostname") != "by somebody else" || routes.Used != nil {
		t.Errorf("in use: %v %v %v", hosts.Used, aliases.Used, routes.Used)
	}

	// A UUID that nobody has makes a new entry.
	if _, a := send(routes.Set+"/r-2", `{"route":{"network":"198.51.100.0/24"}}`); a["result"] != "saved" || len(fw.Rows(routes)) != 2 {
		t.Errorf("%v %v", a, fw.Rows(routes))
	}

	// A page keeps what nobody sent, also inside of something.
	send(syslog.Set, `{"syslog":{"general":{"maxpreserve":"7"}}}`)
	if g := fw.Answers[syslog.List].(map[string]any)["syslog"].(map[string]any)["general"].(map[string]any); g["enabled"] != "1" || g["maxpreserve"] != "7" {
		t.Errorf("the page is %v", g)
	}

	// A value that it doesn't take, a name around the values that is not the one of this part, and a refused save change nothing.
	before := len(fw.Rows(routes))
	if _, a := send(routes.Set+"/r-3", `{"rule":{"descr":"x"}}`); a["result"] != "failed" {
		t.Errorf("the wrong name: %v", a)
	}
	fw.Invalid = "network"
	if _, a := send(routes.Set+"/r-3", `{"route":{"network":"x"}}`); a["result"] != "failed" || a["validations"] == nil {
		t.Errorf("not valid: %v", a)
	}
	fw.Invalid, fw.Refuse = "", http.StatusInternalServerError
	if status, a := send(routes.Set+"/r-3", `{"route":{"network":"203.0.113.0/24"}}`); status != http.StatusInternalServerError || !strings.Contains(a["message"].(string), "denied for write access") {
		t.Errorf("refused: %d %v", status, a)
	}
	if len(fw.Rows(routes)) != before {
		t.Errorf("saved all the same: %v", fw.Rows(routes))
	}
}

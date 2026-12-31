// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package switches_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/connectors/switches"
	"github.com/besfort-ai/besfort/internal/snmp"
	mock "github.com/besfort-ai/besfort/mock/snmp"
)

const outDiscards = "1.3.6.1.2.1.2.2.1.19."

// twoLooks asks a switch that changes between the two looks, and says for how long the relay wanted to wait.
func twoLooks(t *testing.T, before, between func(mock.Values), args string) (answer string, waited time.Duration) {
	t.Helper()
	first, second := mock.Switch(), mock.Switch()
	before(first)
	before(second)
	between(second)
	var now atomic.Pointer[http.Handler]
	set := func(v mock.Values) { h := v.Handler(); now.Store(&h) }
	set(first)
	cl := open(t, agent("a-long-password"), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { (*now.Load()).ServeHTTP(w, r) }),
		snmp.Config{User: "besfort", Auth: "sha256", AuthPassword: "a-long-password", Priv: "aes128", PrivPassword: "a-long-password"})
	cl.SetWait(func(_ context.Context, d time.Duration) error { waited = d; set(second); return nil })
	c, err := switches.New(cl)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range c.Tools() {
		if tool.Name == "list_ports_with_errors" {
			res, err := tool.Call(t.Context(), json.RawMessage(args))
			if err != nil {
				return "error: " + err.Error(), waited
			}
			b, _ := json.Marshal(res)
			return string(b), waited
		}
	}
	return "no such tool", 0
}

func TestPortsWithErrors(t *testing.T) {
	set := func(oid, kind string, value any) func(mock.Values) {
		return func(v mock.Values) { v.Set(oid, kind, value) }
	}
	both := func(all ...func(mock.Values)) func(mock.Values) {
		return func(v mock.Values) {
			for _, change := range all {
				change(v)
			}
		}
	}
	nothing := func(mock.Values) {}
	traffic := both(set(inBytes+"102", "counter64", uint64(5_000_000_009_102)), set(outBytes+"102", "counter64", 9102))
	for name, c := range map[string]struct {
		before, between func(mock.Values)
		want            []string
	}{
		"old ones, no traffic": {nothing, nothing, []string{`"total":1,"offset":0,"items":[{"name":"1/1/2","description":"","state":"up","state_for_seconds":199940,"speed_mbps":1000,"duplex":"full","errors_go_on":"not known","discards_go_on":"not known",` +
			`"in":{"errors":17,"new_errors":0,"discards":19,"new_discards":0,"new_bytes":0},"out":{"errors":18,"new_errors":0,"discards":20,"new_discards":0,"new_bytes":0}}],"more":false,`, `"ports_without_any":4}`}},
		"old ones, with traffic": {nothing, traffic, []string{`"errors_go_on":"no new ones","discards_go_on":"no new ones",`, `"new_bytes":9000`}},
		"new errors":             {nothing, both(traffic, set(inErrors+"102", "counter", 20)), []string{`"errors_go_on":"yes","discards_go_on":"no new ones","in":{"errors":20,"new_errors":3,`}},
		"new ones, no bytes":     {nothing, set(outErrors+"102", "counter", 19), []string{`"errors_go_on":"yes","discards_go_on":"not known",`, `"out":{"errors":19,"new_errors":1,`}},
		"new ones thrown away":   {nothing, both(traffic, set(outDiscards+"102", "counter", 21)), []string{`"errors_go_on":"no new ones","discards_go_on":"yes",`, `"discards":21,"new_discards":1`}},
		"the first ones ever":    {nothing, set(inErrors+"101", "counter", 1), []string{`"total":2,`, `"items":[{"name":"1/1/1","description":"reception",`, `"errors_go_on":"yes","in":{"errors":1,"new_errors":1,"discards":0,`, `"ports_without_any":3}`}},
		"traffic only out":       {nothing, set(outBytes+"102", "counter64", 9102), []string{`"errors_go_on":"not known","discards_go_on":"not known",`}},
		"errors only out, traffic only out": {both(set(inErrors+"102", "counter", 0), set(inDiscards+"102", "counter", 0)), set(outBytes+"102", "counter64", 9102),
			[]string{`"errors_go_on":"no new ones","discards_go_on":"no new ones",`}},
		"a counter began again":       {nothing, both(traffic, set(inErrors+"102", "counter", 3)), []string{`"errors_go_on":"not known","discards_go_on":"no new ones","in":{"errors":3,"discards":19,`}},
		"a counter began again at 0":  {nothing, both(traffic, set(inErrors+"102", "counter", 0)), []string{`"total":1,`, `"errors_go_on":"not known","discards_go_on":"no new ones","in":{"errors":0,"discards":19,`, `"ports_without_any":4}`}},
		"all began again at 0":        {nothing, both(traffic, set(inErrors+"102", "counter", 0), set(outErrors+"102", "counter", 0), set(inDiscards+"102", "counter", 0), set(outDiscards+"102", "counter", 0)), []string{`"total":1,`, `"errors_go_on":"not known","discards_go_on":"not known",`, `"ports_without_any":4}`}},
		"gone in the second look":     {nothing, both(traffic, without(inErrors+"101", outErrors+"101", inDiscards+"101", outDiscards+"101", inBytes+"101", outBytes+"101")), []string{`"total":1,`, `"ports_without_any":3,"ports_not_known":1}`}},
		"one is gone, with errors":    {nothing, without(inErrors+"102", outErrors+"102", inDiscards+"102", outDiscards+"102", inBytes+"102", outBytes+"102"), []string{`"total":1,`, `"errors_go_on":"not known","discards_go_on":"not known","in":{"errors":17,"discards":19},`}},
		"only in the second look":     {without(inErrors + "101"), both(traffic, set(inErrors+"101", "counter", 0)), []string{`"total":1,`, `"ports_without_any":3,"ports_not_known":1}`}},
		"new in the second look":      {nothing, both(traffic, set(inErrors+"177", "counter", 77)), []string{`"total":1,`, `"ports_without_any":4,"ports_not_known":1}`}},
		"only one direction":          {without(outErrors + "102"), traffic, []string{`"errors_go_on":"not known","discards_go_on":"no new ones",`}},
		"one direction, and new ones": {without(outErrors + "102"), both(traffic, set(inErrors+"102", "counter", 20)), []string{`"errors_go_on":"yes",`}},
		"no errors on arrival":        {without(inErrors + "101"), traffic, []string{`"ports_without_any":3,"ports_not_known":1}`}},
		"none thrown on arrival":      {without(inDiscards + "101"), traffic, []string{`"ports_without_any":3,"ports_not_known":1}`}},
		"none thrown when leaving":    {without(outDiscards + "101"), traffic, []string{`"ports_without_any":3,"ports_not_known":1}`}},
		"the switch started again":    {nothing, both(traffic, set(inErrors+"102", "counter", 40), set("1.3.6.1.2.1.1.3.0", "ticks", 500)), []string{`"errors_go_on":"not known","discards_go_on":"not known","in":{"errors":40,"discards":19},`, `"clock_started_again":true`}},
		"no clock":                    {without(uptime), traffic, []string{`"errors_go_on":"no new ones"`}},
		"the second look has none":    {nothing, without(inErrors, outErrors), []string{`"errors_go_on":"not known",`, `"in":{"errors":17,"discards":19,"new_discards":0,`}},
		"no counters of discards":     {without(inDiscards, outDiscards), traffic, []string{`"errors_go_on":"no new ones","in":{"errors":17,"new_errors":0,"new_bytes":9000}`, `"not_offered":["in_discards","out_discards"]`, `"ports_without_any":0,"ports_not_known":4}`}},
		"one counter of one port":     {without(outErrors + "101"), traffic, []string{`"total":1,`, `"ports_without_any":3,"ports_not_known":1}`}},
		"a group of ports":            {set(kindOf+"102", "int", 161), traffic, []string{`"total":0,"offset":0,"items":[],`, `"ports_without_any":4}`}},
		"what it is isn't known":      {without(kindOf + "102"), traffic, []string{`"total":1,`, `"errors_go_on":"no new ones"`}},
		"no clock in the second look": {nothing, both(traffic, without(uptime)), []string{`"errors_go_on":"no new ones"`}},
		"another with the same name":  {set(names+"101", "text", "1/1/2"), traffic, []string{`{"name":"1/1/2","another_port_has_this_name":true,`}},
	} {
		got, waited := twoLooks(t, c.before, c.between, `{}`)
		for _, want := range c.want {
			if !strings.Contains(got, want) {
				t.Errorf("%s\n got %s\nwant %s", name, got, want)
			}
		}
		if waited != 10*time.Second || strings.Contains(got, "clock_started_again") != (name == "the switch started again") {
			t.Errorf("%s: %s %s", name, waited, got)
		}
	}
	if got, _ := twoLooks(t, nothing, set(inErrors+"101", "counter", 1), `{"offset":1}`); !strings.Contains(got, `"total":2,"offset":1,"items":[{"name":"1/1/2",`) {
		t.Errorf("the second one: %s", got)
	}
	for args, want := range map[string]time.Duration{`{"seconds":5}`: 5 * time.Second, `{"seconds":60}`: time.Minute} {
		if got, waited := twoLooks(t, nothing, nothing, args); waited != want {
			t.Errorf("%s: %s %s", args, waited, got)
		}
	}
	for args, want := range map[string]string{`{"seconds":4}`: "seconds must be from 5 to 60", `{"seconds":61}`: "seconds must be from 5 to 60", `{"seconds":-1}`: "seconds must be from 5 to 60", `{"offset":-1}`: "must not be negative", `{"limit":-1}`: "must not be negative"} {
		if got, waited := twoLooks(t, nothing, nothing, args); !strings.Contains(got, want) || waited != 0 {
			t.Errorf("%s: %s %s", args, waited, got)
		}
	}
}

// Who asks reads from the top: what goes on now is more important than a high number from last year.
func TestWhatGoesOnComesFirst(t *testing.T) {
	ports := []struct {
		name          string
		errors, more  int
		thrown, extra int
	}{{"old, many", 9000, 0, 0, 0}, {"thrown away now", 0, 0, 5, 2}, {"thrown away before", 0, 0, 800, 0}, {"new, few", 1, 1, 0, 0}, {"new, more", 1, 7, 0, 0}, {"old, few", 3, 0, 0, 0}}
	put := func(later bool) func(mock.Values) {
		return func(v mock.Values) {
			without(inErrors, outErrors, inDiscards, outDiscards)(v)
			for i, p := range ports {
				n := 200 + i
				if later {
					p.errors, p.thrown = p.errors+p.more, p.thrown+p.extra
				}
				v.Set(fmt.Sprint(names, n), "text", p.name)
				v.Set(fmt.Sprint(kindOf, n), "int", 6)
				v.Set(fmt.Sprint(inErrors, n), "counter", p.errors)
				v.Set(fmt.Sprint(outDiscards, n), "counter", p.thrown)
			}
		}
	}
	got, _ := twoLooks(t, put(false), put(true), `{"limit":5}`)
	var page struct {
		Items []struct{ Name string }
		More  bool
	}
	if err := json.Unmarshal([]byte(got), &page); err != nil {
		t.Fatal(err)
	}
	var order []string
	for _, p := range page.Items {
		order = append(order, p.Name)
	}
	if want := []string{"new, more", "new, few", "thrown away now", "old, many", "old, few"}; !slices.Equal(order, want) || !page.More {
		t.Errorf("%q", order)
	}
}

// When the time that is left is shorter than the wait, waiting would only end in an error about the time.
func TestSlowSwitchIsNotAskedTwice(t *testing.T) {
	cl := open(t, agent("a-long-password"), mock.Switch().Handler(), snmp.Config{User: "besfort", Auth: "sha256", AuthPassword: "a-long-password", Priv: "aes128", PrivPassword: "a-long-password"})
	waited := false
	cl.SetWait(func(context.Context, time.Duration) error { waited = true; return nil })
	ctx, stop := context.WithTimeout(t.Context(), 30*time.Second)
	defer stop()
	if got, err := cl.BadPorts(ctx, 60, 0, 0); err == nil || !strings.Contains(err.Error(), "Ask with fewer seconds") || waited {
		t.Errorf("%+v %v", got, err)
	}
	if _, err := cl.BadPorts(ctx, 5, 0, 0); err != nil || !waited {
		t.Error(err)
	}
}

// Somebody who stops the call doesn't wait for the second look.
func TestStopBetweenTheLooks(t *testing.T) {
	ctx, stop := context.WithCancel(t.Context())
	h := mock.Switch().Handler()
	cl := open(t, agent("a-long-password"), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.AfterFunc(200*time.Millisecond, stop)
		h.ServeHTTP(w, r)
	}), snmp.Config{User: "besfort", Auth: "sha256", AuthPassword: "a-long-password", Priv: "aes128", PrivPassword: "a-long-password"})
	began := time.Now()
	if got, err := cl.BadPorts(ctx, 60, 0, 0); !errors.Is(err, context.Canceled) || time.Since(began) > 20*time.Second {
		t.Errorf("%s: %v %+v", time.Since(began), err, got)
	}
}

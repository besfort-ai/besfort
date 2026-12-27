// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package veeam_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/besfort-ai/relay/connectors/veeam"
	"github.com/besfort-ai/relay/internal/guard"
	mock "github.com/besfort-ai/relay/mock/veeam"
	"github.com/besfort-ai/relay/pkg/sdk"
)

const machines = "list_backed_up_machines"

type machine struct {
	Name, Kind, Platform, State, Reason string
	Copies                              *int
	Newest                              string `json:"newest_copy"`
	Sent                                string `json:"newest_copy_as_sent"`
	Age                                 *int   `json:"age_hours"`
	Malware                             string `json:"malware_mark"`
	Failed                              *bool  `json:"last_run_failed"`
}

type found struct {
	States map[string]int
	Total  int
	Offset int
	More   bool
	Items  []machine
	Notes  []string
}

func (f found) names() (names []string) {
	for _, m := range f.Items {
		names = append(names, m.Name)
	}
	return names
}

func (f found) notes() string { return strings.Join(f.Notes, "\n") }

func find(ctx context.Context, t *testing.T, c *veeam.Connector, args string) found {
	t.Helper()
	got, err := call(ctx, c, machines, args)
	var f found
	if err != nil || json.Unmarshal([]byte(got), &f) != nil {
		t.Fatalf("%s: %v, %s", args, err, got)
	}
	return f
}

// one has a single machine with these copies.
func one(sim *mock.Server, fields mock.Object, copies ...mock.Object) {
	sim.Objects = []mock.Object{mock.Machine(1, "a", max(len(copies), 1), fields)}
	sim.Copies = map[string][]mock.Object{mock.ObjectID(1): copies}
}

func TestMachines(t *testing.T) {
	_, c := atHalfPastEight(t, nil)
	got, err := call(t.Context(), c, machines, `{}`)
	for _, want := range []string{
		`{"device":"backup","server_time":"2026-12-25T08:30:15+01:00","states":{"copy with a malware mark":1,"copy, not checked for corruption":1,"good copy":2,"no copy":1,"no good copy":1},"total":6,"offset":0,"more":false,"items":[`,
		`[{"name":"archive","kind":"VM","platform":"HyperV","state":"no copy","copies":0,"last_run_failed":false},`,
		`{"name":"ledger","kind":"VM","platform":"HyperV","state":"good copy","copies":2,"newest_copy":"2026-12-20T01:02:00+01:00","age_hours":127,"malware_mark":"Clean","last_run_failed":true},`,
		`{"name":"intranet","kind":"VM","platform":"HyperV","state":"no good copy","copies":1,"last_run_failed":false},`,
		`{"name":"mail","kind":"VM","platform":"HyperV","state":"good copy","copies":3,"newest_copy":"2026-12-24T22:05:00+01:00","age_hours":10,"malware_mark":"Clean","last_run_failed":false},`,
		`{"name":"plans on the file server","kind":"Share","platform":"UnstructuredData","state":"copy, not checked for corruption","copies":1,"newest_copy":"2026-12-25T02:30:00+01:00","age_hours":6,`,
		`{"name":"printserver","kind":"VM","platform":"HyperV","state":"copy with a malware mark","copies":2,"newest_copy":"2026-12-24T22:06:00+01:00","age_hours":10,"malware_mark":"Suspicious",`,
		`Newest copies with a malware mark, called corrupted or incomplete, or only a snapshot or the like: 1. Don't call them good.`,
		`File shares, or maybe one: 1. The question for copies that aren't corrupted doesn't count for them.`,
	} {
		if err != nil || !strings.Contains(got, want) {
			t.Errorf("%v, %s\nwant %s", err, got, want)
		}
	}
	for _, args := range []string{`{"offset":-1}`, `{"limit":-1}`} {
		_, err := call(t.Context(), c, machines, args)
		if wrong := (*sdk.ArgError)(nil); !errors.As(err, &wrong) {
			t.Errorf("%s: %v", args, err)
		}
	}
}

// A machine has one ID in all backups that hold it. Each entry is about the copies of its own backup.
func TestOneMachineInTwoBackups(t *testing.T) {
	sim, c := atHalfPastEight(t, nil)
	sim.Objects = []mock.Object{mock.Machine(1, "mail", 1, nil), mock.Machine(1, "mail", 1, mock.Object{"backupId": mock.BackupID(1)})}
	sim.Copies = map[string][]mock.Object{mock.ObjectID(1): {mock.Copy(1, "2026-12-20T22:00:00+01:00", nil), mock.Copy(1, "2026-12-24T22:00:00+01:00", mock.Object{"backupId": mock.BackupID(1), "malwareStatus": "Infected"})}}
	f := find(t.Context(), t, c, `{}`)
	if len(f.Items) != 2 || f.States["good copy"] != 1 || f.States["copy with a malware mark"] != 1 {
		t.Fatalf("%+v", f)
	}
	for _, m := range f.Items {
		if day := map[string]string{"good copy": "2026-12-20", "copy with a malware mark": "2026-12-24"}[m.State]; !strings.HasPrefix(m.Newest, day) {
			t.Errorf("%+v", m)
		}
	}
	sim.Objects = append(sim.Objects, mock.Machine(1, "mail", 1, nil)) // the same entry once more
	if _, err := call(t.Context(), c, machines, `{}`); err == nil || !strings.Contains(err.Error(), "stands in it twice") {
		t.Error(err)
	}
}

func TestStateOfAMachine(t *testing.T) {
	sim, c := atHalfPastEight(t, nil)
	const at, broken, snapshot = "2026-12-24T22:00:00+01:00", "copy that Veeam calls corrupted or incomplete", "snapshot or the like, not a backup"
	files := mock.Object{"platformName": "UnstructuredData"}
	for name, x := range map[string]struct {
		machine mock.Object
		copies  []mock.Object
		want    string
	}{
		"clean":                   {nil, []mock.Object{mock.Copy(1, at, nil)}, "good copy"},
		"suspicious":              {nil, []mock.Object{mock.Copy(1, at, mock.Object{"malwareStatus": "Suspicious"})}, "copy with a malware mark"},
		"infected":                {nil, []mock.Object{mock.Copy(1, at, mock.Object{"malwareStatus": "Infected"})}, "copy with a malware mark"},
		"informative":             {nil, []mock.Object{mock.Copy(1, at, mock.Object{"malwareStatus": "Informative"})}, "copy with a malware mark"},
		"an unknown mark":         {nil, []mock.Object{mock.Copy(1, at, mock.Object{"malwareStatus": "Great"})}, "not known"},
		"no mark":                 {nil, []mock.Object{mock.Copy(1, at, mock.Object{"malwareStatus": nil})}, "not known"},
		"an older one is clean":   {nil, []mock.Object{mock.Copy(1, "2026-12-23T22:00:00+01:00", nil), mock.Copy(1, at, mock.Object{"malwareStatus": "Infected"})}, "copy with a malware mark"},
		"only corrupted":          {nil, []mock.Object{mock.Copy(1, at, mock.Object{mock.Corrupted: true})}, "no good copy"},
		"only incomplete":         {nil, []mock.Object{mock.Copy(1, at, mock.Object{mock.Incomplete: true})}, "no good copy"},
		"a number is missing":     {mock.Object{"restorePointsCount": nil}, nil, "no good copy"},
		"none":                    {mock.Object{"restorePointsCount": 0}, nil, "no copy"},
		"a share":                 {files, []mock.Object{mock.Copy(1, at, nil)}, "copy, not checked for corruption"},
		"a marked share":          {files, []mock.Object{mock.Copy(1, at, mock.Object{"malwareStatus": "Infected"})}, "copy with a malware mark"},
		"a share without one":     {files, nil, "not known"},
		"called corrupted":        {nil, []mock.Object{mock.Copy(1, at, mock.Object{"isCorrupted": true})}, broken},
		"called incomplete":       {nil, []mock.Object{mock.Copy(1, at, mock.Object{"isIncomplete": true})}, broken},
		"called fine":             {nil, []mock.Object{mock.Copy(1, at, mock.Object{"isCorrupted": false, "isIncomplete": false})}, "good copy"},
		"a corrupted share":       {files, []mock.Object{mock.Copy(1, at, mock.Object{"isCorrupted": true})}, broken},
		"both":                    {nil, []mock.Object{mock.Copy(1, at, mock.Object{"isCorrupted": true, "malwareStatus": "Infected"})}, broken},
		"a full one":              {nil, []mock.Object{mock.Copy(1, at, mock.Object{"type": "Full"})}, "good copy"},
		"one backwards":           {nil, []mock.Object{mock.Copy(1, at, mock.Object{"type": "Rollback"})}, "good copy"},
		"a snapshot":              {nil, []mock.Object{mock.Copy(1, at, mock.Object{"type": "Snapshot"})}, snapshot},
		"a snapshot of a share":   {files, []mock.Object{mock.Copy(1, at, mock.Object{"type": "Snapshot"})}, snapshot},
		"one that runs along":     {nil, []mock.Object{mock.Copy(1, at, mock.Object{"type": "Cdp"})}, snapshot},
		"a type of its own":       {nil, []mock.Object{mock.Copy(1, at, mock.Object{"type": "Different"})}, "not known"},
		"no type":                 {nil, []mock.Object{mock.Copy(1, at, mock.Object{"type": nil})}, "not known"},
		"no platform":             {mock.Object{"platformName": nil}, []mock.Object{mock.Copy(1, at, nil)}, "copy, not checked for corruption"},
		"no platform, no copy":    {mock.Object{"platformName": nil}, nil, "not known"},
		"no kind":                 {mock.Object{"type": nil}, []mock.Object{mock.Copy(1, at, nil)}, "good copy"},
		"another backup":          {nil, []mock.Object{mock.Copy(1, at, mock.Object{"backupId": "x", mock.Elsewhere: true})}, "not complete"},
		"an odd ID of the backup": {mock.Object{"backupId": "../jobs"}, nil, "not complete"},
		"an odd ID":               {mock.Object{"id": "../jobs"}, nil, "not complete"},
	} {
		one(sim, x.machine, x.copies...)
		f := find(t.Context(), t, c, `{}`)
		m := f.Items[0]
		if m.State != x.want || f.States[x.want] != 1 || (m.Reason != "") != (x.want == "not complete") || strings.Contains(f.notes(), "could not look at: 1.") != (x.want == "not complete") {
			t.Errorf("%s: %+v", name, f)
		}
		if marked := x.want == "copy with a malware mark" || x.want == broken || x.want == snapshot; strings.Contains(f.notes(), "Don't call them good") != marked {
			t.Errorf("%s: %q", name, f.Notes)
		}
		if no := "not known"; (m.Kind == no) != (name == "no kind") || (m.Platform == no) != strings.HasPrefix(name, "no platform") {
			t.Errorf("%s: %+v", name, m)
		}
		if m.State == "good copy" && m.Malware != "Clean" || strings.HasSuffix(name, " mark") && m.Malware != "not known" {
			t.Errorf("%s: %+v", name, m)
		}
	}
	sim.Objects = nil
	if f := find(t.Context(), t, c, `{}`); f.Items == nil || !strings.Contains(f.notes(), "That doesn't prove that there is none") {
		t.Errorf("%+v", f)
	}
}

func TestAgeOfACopy(t *testing.T) {
	sim, c, cl, _ := start(t, nil)
	now := time.Date(2026, 12, 25, 7, 30, 15, 0, time.UTC)
	cl.SetNowForTest(func() time.Time { return now })
	for _, x := range []struct {
		sent, shown, as string
		age             int // -1: not known
		note            string
	}{
		{"2026-12-25T07:30:16+01:00", "2026-12-25T07:30:16+01:00", "", 0, ""},
		{"2026-12-25T07:30:15+01:00", "2026-12-25T07:30:15+01:00", "", 1, ""},
		{"2026-12-24T07:30:15Z", "2026-12-24T07:30:15Z", "", 24, ""},
		{"2026-12-25T08:33:00+01:00", "2026-12-25T08:33:00+01:00", "", 0, ""},
		{"2026-12-24T22:00:00", "not known", "2026-12-24T22:00:00", -1, "Times without a time zone: 1."},
		{"2026-12-26T22:00:00+01:00", "not known", "2026-12-26T22:00:00+01:00", -1, "later than the server's own clock: 1."},
		{"yesterday", "not known", "", -1, ""},
		{"0001-01-01T00:00:00Z", "not known", "", -1, ""},
		{"", "not known", "", -1, ""},
	} {
		one(sim, nil, mock.Copy(1, x.sent, nil))
		f := find(t.Context(), t, c, `{}`)
		if m := f.Items[0]; m.Newest != x.shown || m.Sent != x.as || (m.Age == nil) != (x.age < 0) || m.Age != nil && *m.Age != x.age || !strings.Contains(f.notes(), x.note) {
			t.Errorf("%q: %+v", x.sent, f)
		}
	}
	now = now.Add(-16 * time.Minute)
	one(sim, nil, mock.Copy(1, "2026-12-24T22:00:00+01:00", nil))
	if f := find(t.Context(), t, c, `{}`); f.Items[0].Newest != "not known" || f.Items[0].Age != nil || !strings.Contains(f.notes(), "differ by") {
		t.Errorf("a clock that is wrong: %+v", f)
	}
}

// Each machine in the answer costs one question, and nothing is said about the others.
func TestManyMachines(t *testing.T) {
	var lists, questions atomic.Int32
	sim, c := atHalfPastEight(t, func(_ http.ResponseWriter, r *http.Request) bool {
		switch r.URL.Path {
		case objects:
			lists.Add(1)
		case copies:
			questions.Add(1)
		}
		return false
	})
	sim.Objects, sim.Copies = nil, map[string][]mock.Object{}
	for i := range 2000 {
		sim.Objects = append(sim.Objects, mock.Machine(i, fmt.Sprintf("n%04d", i), 1, nil))
		sim.Copies[mock.ObjectID(i)] = []mock.Object{mock.Copy(i, "2026-12-24T22:00:00+01:00", nil)}
	}
	sim.Objects[1500]["restorePointsCount"] = 0
	sim.Objects[1700]["lastRunFailed"] = true
	for args, want := range map[string]struct {
		first     []string
		questions int32
		items     int
		left      string
	}{
		`{}`:                          {[]string{"n1500", "n1700", "n0000"}, 49, 50, "Not looked at in this answer: 1950 more. Ask again with offset 50."},
		`{"limit":9999}`:              {[]string{"n1500"}, 199, 200, "1800 more. Ask again with offset 200."},
		`{"offset":1990,"limit":100}`: {[]string{"n1990"}, 10, 10, ""},
		`{"offset":5000}`:             {nil, 0, 0, ""},
		`{"search":"N170"}`:           {[]string{"n1700", "n1701"}, 10, 10, ""},
		`{"search":"none of them"}`:   {nil, 0, 0, ""},
	} {
		lists.Store(0)
		questions.Store(0)
		f := find(t.Context(), t, c, args)
		if questions.Load() != want.questions || lists.Load() != 11 || len(f.Items) != want.items || f.More != (want.left != "") || !strings.Contains(f.notes(), want.left) || want.left == "" && len(f.Notes) != 0 && !strings.Contains(args, "search") ||
			!slices.Equal(f.names()[:len(want.first)], want.first) {
			t.Errorf("%s: %d questions, %d parts, %d items, more: %t, %q, %.60q", args, questions.Load(), lists.Load(), len(f.Items), f.More, f.Notes, f.names())
		}
	}
}

// The order and the names of the machines don't depend on the server.
func TestOrderOfMachines(t *testing.T) {
	sim, c := atHalfPastEight(t, nil)
	sim.Objects = []mock.Object{
		mock.Machine(1, "b", 1, nil), mock.Machine(2, "A", 1, nil), mock.Machine(3, "a", 1, nil), mock.Machine(5, "same", 1, nil), mock.Machine(4, "same", 3, nil),
		mock.Machine(6, "z", 0, nil), mock.Machine(7, "y", 1, mock.Object{"lastRunFailed": true}),
	}
	for range len(sim.Objects) {
		f := find(t.Context(), t, c, `{}`)
		if !slices.Equal(f.names(), []string{"z", "y", "A", "a", "b", "same", "same"}) || *f.Items[5].Copies != 3 {
			t.Errorf("%q", f.names())
		}
		sim.Objects = append(sim.Objects[1:], sim.Objects[0])
	}
}

// What goes wrong with one machine is said about this one. What goes wrong with all of them is an error.
func TestMachinesThatCannotBeAsked(t *testing.T) {
	const secondID = "00000000-0000-4000-8000-000000004002"
	for name, x := range map[string]struct {
		code   int
		answer string
		reason string // of the machine
		all    string // when it goes wrong with all of them
	}{
		"no right":       {403, `{"message":"quoted"}`, "HTTP 403: the application of the relay needs the role Backup Viewer", "HTTP 403: the application"},
		"gone":           {404, `{"message":"quoted"}`, "HTTP 404: Veeam doesn't find it; maybe it is gone", "HTTP 404: Veeam doesn't find it"},
		"a fault":        {500, `{"message":"quoted"}`, "HTTP 500: the server has a problem of its own", "HTTP 500: the server"},
		"more than one":  {200, `{"data":[{"backupId":"quoted"},{"backupId":"quoted"}],"pagination":{"total":2}}`, "the answer of Veeam doesn't fit this machine: it has 2 copies and names 2", ""},
		"one is missing": {200, `{"data":[],"pagination":{"total":2}}`, "the answer of Veeam doesn't fit this machine: it has 0 copies and names 2", ""},
		"one too many":   {200, `{"data":[{"backupId":"quoted"}],"pagination":{"total":0}}`, "the answer of Veeam doesn't fit this machine: it has 1 copies and names 0", ""},
	} {
		for _, every := range []bool{false, true} {
			var asked atomic.Int32
			sim, c := atHalfPastEight(t, func(w http.ResponseWriter, r *http.Request) bool {
				if r.URL.Path != copies || !every && r.URL.Query().Get("backupObjectIdFilter") != secondID {
					return false
				}
				asked.Add(1)
				w.WriteHeader(x.code)
				_, _ = io.WriteString(w, x.answer)
				return true
			})
			if every {
				for i := range 20 {
					sim.Objects = append(sim.Objects, mock.Machine(100+i, fmt.Sprintf("n%02d", i), 1, nil))
				}
			}
			got, err := call(t.Context(), c, machines, `{}`)
			if strings.Contains(fmt.Sprint(got, err), "quoted") {
				t.Errorf("%s: quotes the server: %v, %s", name, err, got)
			}
			if every && x.all != "" {
				if err == nil || !strings.Contains(err.Error(), x.all) || asked.Load() != 10 {
					t.Errorf("%s with all: %v after %d, %s", name, err, asked.Load(), got)
				}
				continue
			}
			f := find(t.Context(), t, c, `{}`)
			for _, m := range f.Items {
				if bad := m.Name == "printserver" || every && m.Name != "archive"; (m.State == "not complete") != bad || strings.HasPrefix(m.Reason, x.reason) != bad || bad && m.Newest != "" {
					t.Errorf("%s: %+v", name, m)
				}
			}
		}
	}
	// Nine in front that are refused don't hide the one behind them, and after an answer it can be any number.
	for before, refused := range map[int]int{0: 9, 1: 30} {
		var asked atomic.Int32
		sim, c := atHalfPastEight(t, func(w http.ResponseWriter, r *http.Request) bool {
			n := int(asked.Add(1)) - 1
			if r.URL.Path != copies {
				asked.Add(-1)
				return false
			}
			if n < before || n >= before+refused {
				return false
			}
			w.WriteHeader(http.StatusNotFound)
			return true
		})
		sim.Objects = nil
		for i := range 40 {
			sim.Objects = append(sim.Objects, mock.Machine(i, fmt.Sprintf("n%02d", i), 1, nil))
		}
		if f := find(t.Context(), t, c, `{}`); f.States["not complete"] != refused || f.States["no good copy"] != 40-refused {
			t.Errorf("%d refused after %d: %v", refused, before, f.States)
		}
	}
	// These are no answer to anything, so they end the call.
	for answer, want := range map[string]string{`{}`: "it has no list", `{"data":[],"pagination":{}}`: "it has no list", `{"data":{"quoted":1}}`: "not in the form Veeam uses", `half`: "not in the form Veeam uses"} {
		_, c := atHalfPastEight(t, func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path == copies {
				_, _ = io.WriteString(w, answer)
			}
			return r.URL.Path == copies
		})
		if _, err := call(t.Context(), c, machines, `{}`); err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "quoted") {
			t.Errorf("%s: %v", answer, err)
		}
	}
}

// A slow server gets no more questions when most of the time is over, and the rest of the machines is named.
func TestSlowServer(t *testing.T) {
	sim, c := atHalfPastEight(t, func(_ http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == copies {
			time.Sleep(300 * time.Millisecond)
		}
		return false
	})
	sim.Objects = nil
	for i := range 100 {
		sim.Objects = append(sim.Objects, mock.Machine(i, fmt.Sprintf("n%03d", i), 1, nil))
	}
	ctx, stop := context.WithTimeout(t.Context(), 3*time.Second)
	defer stop()
	f := find(ctx, t, c, `{"limit":100}`)
	last := f.Items[len(f.Items)-1]
	if len(f.Items) != 100 || f.States["not complete"] < 50 || f.States["no good copy"] < 1 || last.State != "not complete" || !strings.Contains(last.Reason, "the time was over") || !strings.Contains(f.notes(), "could not look at: ") {
		t.Errorf("%v, %+v, %q", f.States, last, f.Notes)
	}
}

func TestNamesOfMachines(t *testing.T) {
	for _, on := range []bool{false, true} {
		sim, _, cl, _ := start(t, nil)
		cl.SetHideForTest(veeam.DeviceConfig{Hide: on})
		c, err := veeam.New(cl)
		if err != nil {
			t.Fatal(err)
		}
		sim.Objects = []mock.Object{mock.Machine(1, "web 198.51.100.7", 0, nil), mock.Machine(2, "password=Tr0ub4dor-made-up", 0, nil)}
		s := guard.NewStandIns("abc")
		got := shown(t, c, s, machines)
		if strings.Contains(got, "198.51.100") == on || strings.Contains(got, "web public-abc-1") != on || strings.Contains(got, "Tr0ub") || !strings.Contains(got, "removed by relay") {
			t.Errorf("%t: %s", on, got)
		}
		ctx := guard.WithStandIns(t.Context(), s)
		for search, want := range map[string]bool{"WEB": true, "198.51.100": !on, "public-abc-1": on, "Tr0ub": false, "password": false} {
			if f := find(ctx, t, c, fmt.Sprintf(`{"search":%q}`, search)); (f.Total == 1) != want || f.Notes[len(f.Notes)-1] != "A name that the relay hides can't be found." || strings.Contains(f.notes(), "No name in the list has this text. That doesn't prove") == want {
				t.Errorf("%t, %q: %+v", on, search, f)
			}
		}
	}
}

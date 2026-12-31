// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package veeam_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/connectors/veeam"
	"github.com/besfort-ai/besfort/internal/guard"
	mock "github.com/besfort-ai/besfort/mock/veeam"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

const missing = "find_machines_without_backup"

type lookup struct {
	Results map[string]int
	Items   []struct {
		Name, Result string
		Veeam        []string `json:"names_in_veeam"`
		More         int      `json:"more_names_in_veeam"`
		Failed       bool     `json:"last_run_failed"`
	}
	Notes []string
}

func lookFor(t *testing.T, c *veeam.Connector, names ...string) lookup {
	t.Helper()
	args, _ := json.Marshal(map[string]any{"names": names})
	got, err := call(t.Context(), c, missing, string(args))
	var l lookup
	if err != nil || json.Unmarshal([]byte(got), &l) != nil {
		t.Fatalf("%q: %v, %s", names, err, got)
	}
	return l
}

func TestMachinesWithoutBackup(t *testing.T) {
	sim, c := atHalfPastEight(t, nil)
	sim.Objects = []mock.Object{
		mock.Machine(1, "DC01", 3, nil), mock.Machine(2, "files.office.example", 3, nil), mock.Machine(3, "ledger", 0, nil), mock.Machine(4, "mail.a.example", 2, nil),
		mock.Machine(5, "mail.b.example", 2, nil), mock.Machine(6, "print-1-old", 2, nil), mock.Machine(7, "print-10", 2, nil), mock.Machine(8, "web", 0, nil),
		mock.Machine(9, "Web", 4, mock.Object{"lastRunFailed": true}), mock.Machine(10, "plans", 2, mock.Object{"platformName": "UnstructuredData"}),
		mock.Machine(11, "server 192.0.2.7", 1, nil), mock.Machine(12, "nas", 1, mock.Object{"restorePointsCount": nil}), mock.Machine(13, "cam.office.example.", 1, nil),
		mock.Machine(14, "sql", 2, mock.Object{"platformName": "MicrosoftSql"}), mock.Machine(15, "master", 2, mock.Object{"type": "Template"}),
		mock.Machine(16, "laptop", 2, mock.Object{"platformName": "WindowsPhysical", "type": "Computer"}), mock.Machine(17, "odd", 2, mock.Object{"platformName": nil}),
		mock.Machine(18, "odder", 2, mock.Object{"type": nil}), mock.Machine(19, "new", 2, mock.Object{"platformName": "SomethingNew"}),
		mock.Machine(20, "both", 2, mock.Object{"type": "Template"}), mock.Machine(21, "both", 2, nil),
	}
	for _, one := range []struct {
		name, result, veeam string
		failed              bool
	}{
		{"dc01", "in a backup", "", false}, {" Dc01. ", "in a backup", "", false}, {"dc01.office.example", "in a backup", "DC01", false},
		{"FILES", "in a backup", "files.office.example", false}, {"files.office.example", "in a backup", "", false}, {"files.other.example", "maybe", "files.office.example", false},
		{"ledger", "in a backup, but without a copy", "", false},
		{"mail", "maybe", "mail.a.example mail.b.example", false}, {"mail.b.example", "in a backup", "mail.a.example", false},
		{"print-1", "maybe", "print-1-old", false}, {"print-10", "in a backup", "", false}, {"print", "maybe", "print-1-old print-10", false}, {"rint", "not found", "", false},
		{"web", "in a backup", "", true}, // in two backups, and one has copies
		{"plans", "maybe", "plans", false}, {"192.0.2.7", "maybe", "server 192.0.2.7", false}, {"192.0.2.70", "not found", "", false}, {"192", "maybe", "server 192.0.2.7", false},
		{"sql", "maybe", "sql", false}, {"master", "maybe", "master", false}, {"laptop", "in a backup", "", false}, {"odd", "maybe", "odd", false},
		{"odder", "maybe", "odder", false}, {"new", "maybe", "new", false}, {"both", "in a backup", "", false},
		{"nas", "in a backup", "", false}, {"cam.office.example", "in a backup", "", false}, {"new-pc", "not found", "", false},
	} {
		l := lookFor(t, c, one.name)
		if i := l.Items[0]; i.Name != strings.TrimSpace(one.name) || i.Result != one.result || strings.Join(i.Veeam, " ") != one.veeam || i.More != 0 || i.Failed != one.failed || !maps.Equal(l.Results, map[string]int{one.result: 1}) {
			t.Errorf("%q: %+v", one.name, l)
		}
		if notes := strings.Join(l.Notes, "\n"); strings.Contains(notes, "Not found: 1. That doesn't prove") != (one.result == "not found") || strings.Contains(notes, "Maybe: 1.") != (one.result == "maybe") || !strings.Contains(notes, "compared names and nothing else") {
			t.Errorf("%q: %q", one.name, l.Notes)
		}
	}
	// What to look at comes first, and a name counts once.
	l := lookFor(t, c, "dc01", "print", "zebra", "ledger", "DC01", "new-pc")
	var order []string
	for _, i := range l.Items {
		order = append(order, i.Name)
	}
	if !slices.Equal(order, []string{"new-pc", "zebra", "ledger", "print", "dc01"}) || l.Results["not found"] != 2 || l.Results["in a backup"] != 1 {
		t.Errorf("%+v", l)
	}
	sim.Objects = nil
	if l := lookFor(t, c, "dc01"); l.Results["not found"] != 1 || !strings.Contains(l.Notes[0], "That doesn't prove that there is none") {
		t.Errorf("%+v", l)
	}
}

// Names with and without a domain, in every order. A wrong "in a backup" is the worst that this tool can say.
func TestSameNameOrNot(t *testing.T) {
	sim, c := atHalfPastEight(t, nil)
	const in, none, no, may = "in a backup", "in a backup, but without a copy", "not found", "maybe"
	for name, x := range map[string]struct {
		veeam []string // each with the number of its copies behind a "="
		asked string
		want  string // the result, and the names in Veeam behind it
	}{
		"another domain has the copies":           {[]string{"web=0", "web.b.example=3"}, "web", none + ": web.b.example"},
		"the name without a domain has them":      {[]string{"web.a.example=0", "web=3"}, "web.a.example", none + ": web"},
		"one of two backups has copies":           {[]string{"web=0", "web=3", "web=0"}, "web", in},
		"an exact name wins":                      {[]string{"mail=1", "mail.a.example=1", "mail.b.example=1"}, "mail", in + ": mail.a.example, mail.b.example"},
		"only one side has a domain":              {[]string{"mail.a.example=1", "Mail.a.example=0"}, "mail", in + ": Mail.a.example, mail.a.example"},
		"only one side, without a copy":           {[]string{"mail=0"}, "mail.a.example", none + ": mail"},
		"one without a domain, one in another":    {[]string{"mail=1", "mail.b.example=1"}, "mail.a.example", may + ": mail, mail.b.example"},
		"the same, the other way round":           {[]string{"mail.b.example=1", "mail=1"}, "mail.a.example", may + ": mail, mail.b.example"},
		"two domains":                             {[]string{"mail.a.example=1", "mail.b.example=1"}, "mail", may + ": mail.a.example, mail.b.example"},
		"a word behind the dot":                   {[]string{"dc01.old=1"}, "dc01", may + ": dc01.old"},
		"a sentence behind the dot":               {[]string{"dc01. old copy from 2024=1"}, "dc01", may + ": dc01. old copy from 2024"},
		"a sentence with dots":                    {[]string{"dc01.old copy.of.it=1"}, "dc01", may + ": dc01.old copy.of.it"},
		"a version":                               {[]string{"app 1.5=1"}, "app 1", may + ": app 1.5"},
		"a version without a blank":               {[]string{"app.1.5=1"}, "app", may + ": app.1.5"},
		"an address with a word":                  {[]string{"10.0.0.5 old=1"}, "10", may + ": 10.0.0.5 old"},
		"asked with a word behind the dot":        {[]string{"web=1"}, "web.prod", may + ": web"},
		"a domain with one part":                  {[]string{"dc01=1"}, "dc01.local", may + ": dc01"},
		"exactly the same free text":              {[]string{"DC01. Old copy=1"}, "dc01. old copy", in},
		"a longer name beside a hit isn't needed": {[]string{"dc01=1", "dc01-old=1"}, "dc01", in},
		"nothing like it":                         {[]string{"dc02=1"}, "dc01", no},
	} {
		sim.Objects = nil
		for i, one := range x.veeam {
			as, copies, _ := strings.Cut(one, "=")
			sim.Objects = append(sim.Objects, mock.Machine(i+1, as, int(copies[0]-'0'), nil))
		}
		l := lookFor(t, c, x.asked)
		got := l.Items[0].Result
		if names := l.Items[0].Veeam; len(names) > 0 {
			got += ": " + strings.Join(names, ", ")
		}
		if got != x.want {
			t.Errorf("%s: %s, want %s", name, got, x.want)
		}
		if half := strings.HasPrefix(name, "only one side"); strings.Contains(strings.Join(l.Notes, "\n"), "only one side has a domain: 1.") != half {
			t.Errorf("%s: %q", name, l.Notes)
		}
	}
	// What isn't a machine is no hit, also when only its name has a domain.
	for _, other := range []mock.Object{{"type": "Template"}, {"platformName": "UnstructuredData"}} {
		sim.Objects = []mock.Object{mock.Machine(1, "mail.a.example", 1, other)}
		if l := lookFor(t, c, "mail"); l.Results[may] != 1 || l.Items[0].Veeam[0] != "mail.a.example" {
			t.Errorf("%v: %+v", other, l)
		}
	}
	// One machine in Veeam can't be two computers.
	sim.Objects = []mock.Object{mock.Machine(1, "mail", 1, nil)}
	if l := lookFor(t, c, "mail.a.example", "mail.b.example", "mail", "mail."); l.Results[may] != 2 || l.Results[in] != 1 || len(l.Items) != 3 || l.Items[0].Veeam[0] != "mail" {
		t.Errorf("%+v", l)
	}
	if l := lookFor(t, c, "mail.a.example", "mail"); l.Results[in] != 2 {
		t.Errorf("%+v", l)
	}
	// A failed run belongs to its own machine, and a number that is missing is named.
	failed := mock.Object{"lastRunFailed": true}
	sim.Objects = []mock.Object{mock.Machine(1, "web", 1, nil), mock.Machine(2, "web.b.example", 1, failed), mock.Machine(3, "app", 1, failed), mock.Machine(4, "app", 1, nil), mock.Machine(5, "nas", 1, mock.Object{"restorePointsCount": nil})}
	l := lookFor(t, c, "web", "app", "nas")
	if l.Results[in] != 3 || !l.Items[0].Failed || l.Items[1].Failed || l.Items[2].Failed || !strings.Contains(l.Notes[0], "doesn't say how many copies there are: 1.") {
		t.Errorf("%+v", l)
	}
}

func TestNamesThatDoNotFit(t *testing.T) {
	_, c := atHalfPastEight(t, nil)
	many := func(n int) []string {
		all := make([]string, n)
		for i := range all {
			all[i] = fmt.Sprintf("pc%d", i)
		}
		return all
	}
	if l := lookFor(t, c, many(100)...); len(l.Items) != 100 {
		t.Errorf("%d items", len(l.Items))
	}
	for name, names := range map[string][]string{"none": {}, "too many": many(101), "blank": {"dc01", " "}, "no letter": {"--"}, "too long": {strings.Repeat("a", 256)}} {
		args, _ := json.Marshal(map[string]any{"names": names})
		_, err := call(t.Context(), c, missing, string(args))
		if wrong := (*sdk.ArgError)(nil); !errors.As(err, &wrong) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A hidden name can't be guessed, and an answer with many names stays short.
func TestLookForHiddenNames(t *testing.T) {
	for _, on := range []bool{false, true} {
		sim, _, cl, _ := start(t, nil)
		cl.SetHideForTest(veeam.DeviceConfig{Hide: on})
		c, err := veeam.New(cl)
		if err != nil {
			t.Fatal(err)
		}
		sim.Objects = []mock.Object{mock.Machine(1, "web 198.51.100.7", 1, nil), mock.Machine(2, "password=Tr0ub4dor-made-up", 1, nil), mock.Machine(3, "", 1, nil), mock.Machine(4, "203.0.113.9", 1, nil)}
		for i := range 8 {
			sim.Objects = append(sim.Objects, mock.Machine(10+i, fmt.Sprintf("app-%d", i), 1, nil))
		}
		for name, want := range map[string]string{"web": "maybe", "Tr0ub4dor-made-up": "not found", "password": "not found", "198.51.100.7": "maybe", "203.0.113.9": "in a backup"} {
			args, _ := json.Marshal(map[string]any{"names": []string{name}})
			got, err := call(guard.WithStandIns(t.Context(), guard.NewStandIns("abc")), c, missing, string(args))
			var l lookup
			if err != nil || json.Unmarshal([]byte(got), &l) != nil || l.Items[0].Result != want || !strings.Contains(l.Notes[len(l.Notes)-2], "that the relay hides: 2.") ||
				on && name == "web" && !strings.Contains(got, "web public-abc-1") || name != "Tr0ub4dor-made-up" && strings.Contains(got, "Tr0ub") {
				t.Errorf("%t, %q: %v, %s", on, name, err, got)
			}
		}
		if i := lookFor(t, c, "app").Items[0]; len(i.Veeam) != 5 || i.More != 3 || i.Veeam[0] != "app-0" {
			t.Errorf("%+v", i)
		}
	}
}

func TestManyNamesAndMachines(t *testing.T) {
	sim, c := atHalfPastEight(t, nil)
	sim.Objects = nil
	for i := range 5000 {
		sim.Objects = append(sim.Objects, mock.Machine(i, fmt.Sprintf("pc-%d.office.example", i), 1, nil))
	}
	var names []string
	for i := range 100 {
		names = append(names, fmt.Sprintf("pc-%d", 4950+i))
	}
	begin := time.Now()
	if l := lookFor(t, c, names...); l.Results["in a backup"] != 50 || l.Results["not found"] != 50 || time.Since(begin) > 20*time.Second {
		t.Errorf("%v in %s", l.Results, time.Since(begin))
	}
}

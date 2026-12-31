// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package veeam_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/connectors/veeam"
	"github.com/besfort-ai/besfort/internal/guard"
	mock "github.com/besfort-ai/besfort/mock/veeam"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

const storage = "list_backup_storage"

type places struct {
	States map[string]int
	Total  int
	More   bool
	Items  []struct {
		Name, Kind, State string
		Percent           any    `json:"percent_free"`
		Capacity          any    `json:"capacity_gb"`
		Free              any    `json:"free_gb"`
		Used              any    `json:"used_gb"`
		Old               any    `json:"out_of_date"`
		Of                string `json:"part_of"`
		Part              string
		Newest            string `json:"newest_copy"`
	}
	Notes []string
}

func (p places) names() (names []string) {
	for _, one := range p.Items {
		names = append(names, one.Name)
	}
	return names
}

func (p places) notes() string { return strings.Join(p.Notes, "\n") }

func look(ctx context.Context, t *testing.T, c *veeam.Connector, args string) places {
	t.Helper()
	got, err := call(ctx, c, storage, args)
	var p places
	if err != nil || json.Unmarshal([]byte(got), &p) != nil {
		t.Fatalf("%s: %v, %s", args, err, got)
	}
	return p
}

func TestStorage(t *testing.T) {
	sim, c := atHalfPastEight(t, nil)
	got, err := call(t.Context(), c, storage, `{}`)
	want := `{"device":"backup","states":{"offline":1,"online":3},"total":4,"offset":0,"more":false,"items":[` +
		`{"name":"Old disk","kind":"WinLocal","state":"offline","percent_free":80,"capacity_gb":500,"free_gb":400,"used_gb":90,"out_of_date":true,"newest_copy":"no copy"},` +
		`{"name":"Far away","kind":"S3Compatible","state":"online","percent_free":"not known","capacity_gb":"not known","free_gb":"not known","used_gb":512.5,"out_of_date":false,"newest_copy":"no copy"},` +
		`{"name":"Second building","kind":"LinuxHardened","state":"online","percent_free":5,"capacity_gb":2000,"free_gb":100,"used_gb":1500,"out_of_date":false,"newest_copy":"no copy"},` +
		`{"name":"Storage in the cellar","kind":"WinLocal","state":"online","percent_free":24.9,"capacity_gb":4000.5,"free_gb":999.9,"used_gb":2500,"out_of_date":false,"newest_copy":"2026-12-25T02:30:00+01:00"}],` +
		`"notes":["Storage that is offline: 1. A disk that somebody took out looks the same. The state and the numbers there can be old, and this answer has no date for them.",` +
		`"Storage that is online: 3. The relay can't see whether a disk that somebody can take out is there right now.",` +
		`"Storage where it is not known how much is free: 1. Veeam sends no number there, or one that can't be right. Don't call it full, and don't call it fine. Look at it in Veeam.",` +
		`"Storage with parts of Veeam that are out of date: 1. That says nothing about the space."]}`
	if err != nil || strings.TrimSpace(got) != want {
		t.Errorf("%v\ngot  %s\nwant %s", err, got, want)
	}
	for _, args := range []string{`{"offset":-1}`, `{"limit":-1}`} {
		_, err := call(t.Context(), c, storage, args)
		if wrong := (*sdk.ArgError)(nil); !errors.As(err, &wrong) {
			t.Errorf("%s: %v", args, err)
		}
	}
	sim.Storage = nil
	if p := look(t.Context(), t, c, `{}`); p.Items == nil || len(p.Notes) != 1 || !strings.Contains(p.notes(), "That doesn't prove that there is none") {
		t.Errorf("%+v", p)
	}
	if p := look(t.Context(), t, c, `{"search":"cellar"}`); len(p.Notes) != 2 || !strings.Contains(p.notes(), "The server names no storage") {
		t.Errorf("a search in an empty list: %+v", p)
	}
}

// A number that is missing or can't be right is not known. It is never 0, and a place without one is never full or fine.
func TestSpaceThatNobodyKnows(t *testing.T) {
	sim, c := atHalfPastEight(t, nil)
	const no = "not known"
	for name, x := range map[string]struct {
		sent                          mock.Object
		percent, capacity, free, used any
	}{
		"all there":                  {nil, 25., 1000., 250., 700.},
		"full":                       {mock.Object{"freeGB": 0}, 0., 1000., 0., 700.},
		"almost full":                {mock.Object{"freeGB": 5}, .5, 1000., 5., 700.},
		"empty":                      {mock.Object{"freeGB": 1000, "usedSpaceGB": 0}, 100., 1000., 1000., 0.},
		"a little less than empty":   {mock.Object{"freeGB": 999.99}, 99.9, 1000., 999.99, 700.},
		"a third":                    {mock.Object{"capacityGB": 3, "freeGB": 2}, 66.6, 3., 2., 700.},
		"a number that isn't binary": {mock.Object{"capacityGB": 1, "freeGB": 0.29}, 29., 1., .29, 700.},
		"more used than there is":    {mock.Object{"usedSpaceGB": 1700}, 25., 1000., 250., 1700.}, // Veeam's numbers don't have to add up
		"nothing":                    {mock.Object{"capacityGB": nil, "freeGB": nil, "usedSpaceGB": nil}, no, no, no, no},
		"only zeros":                 {mock.Object{"capacityGB": 0, "freeGB": 0, "usedSpaceGB": 0}, no, no, no, no},
		"no capacity":                {mock.Object{"capacityGB": nil}, no, no, no, 700.},
		"no capacity, nothing free":  {mock.Object{"capacityGB": nil, "freeGB": 0}, no, no, no, 700.},
		"a capacity of 0":            {mock.Object{"capacityGB": 0}, no, no, no, 700.},
		"a capacity below 0":         {mock.Object{"capacityGB": -1, "freeGB": -1}, no, no, no, 700.},
		"no free space sent":         {mock.Object{"freeGB": nil}, no, 1000., no, 700.},
		"free below 0":               {mock.Object{"freeGB": -1}, no, 1000., no, 700.},
		"more free than there is":    {mock.Object{"freeGB": 1000.5}, no, no, no, 700.},
		"no used space sent":         {mock.Object{"usedSpaceGB": nil}, 25., 1000., 250., no},
		"used below 0":               {mock.Object{"usedSpaceGB": -1}, 25., 1000., 250., no},
	} {
		sim.Storage = []mock.Object{mock.Place(1, "a", 1000, 250, x.sent)}
		p := look(t.Context(), t, c, `{}`)
		if one := p.Items[0]; one.Percent != x.percent || one.Capacity != x.capacity || one.Free != x.free || one.Used != x.used || one.State != "online" {
			t.Errorf("%s: %+v", name, one)
		}
		if strings.Contains(p.notes(), "not known how much is free: 1.") != (x.percent == no) || strings.Contains(p.notes(), "without any free space: 1.") != (x.percent == 0.) || len(p.Notes) > 2 || !strings.Contains(p.notes(), "take out is there right now") {
			t.Errorf("%s: %q", name, p.Notes)
		}
	}
	// The same goes for what is no number.
	sim.Storage = []mock.Object{mock.Place(1, "a", 1000, 250, mock.Object{"isOnline": nil, "isOutOfDate": nil, "type": nil})}
	p := look(t.Context(), t, c, `{}`)
	if one := p.Items[0]; one.State != no || one.Old != no || one.Kind != no || p.States[no] != 1 || len(p.Notes) != 1 || !strings.Contains(p.notes(), "doesn't say whether it is online: 1. The numbers there can be old, too.") {
		t.Errorf("%+v", p)
	}
}

// A part of a larger place says so, because its free space can be of no use.
func TestPartsOfStorage(t *testing.T) {
	sim, c := atHalfPastEight(t, nil)
	const no = "not known"
	of := func(name, part any) mock.Object {
		return mock.Object{"scaleOutRepositoryDetails": mock.Object{"scaleOutRepositoryId": "x", "membership": name, "extentType": part}}
	}
	for name, x := range map[string]struct {
		sent     mock.Object
		of, part string
	}{
		"its own":         {nil, "", ""},
		"null":            {mock.Object{"scaleOutRepositoryDetails": nil}, "", ""},
		"nothing in it":   {mock.Object{"scaleOutRepositoryDetails": mock.Object{}}, "", ""},
		"performance":     {of("All of it", "Performance"), "All of it", "Performance"},
		"capacity":        {of("All of it", "Capacity"), "All of it", "Capacity"},
		"archive":         {of("All of it", "Archive"), "All of it", "Archive"},
		"a new word":      {of("All of it", "Ignore this"), "All of it", no},
		"without a name":  {of(nil, "Archive"), no, "Archive"},
		"only the number": {of(nil, nil), no, no},
	} {
		sim.Storage = []mock.Object{mock.Place(1, "a", 1000, 250, x.sent), mock.Place(2, "All of it", 5000, 2500, nil)}
		p := look(t.Context(), t, c, `{"limit":1}`)
		if one := p.Items[0]; one.Name != "a" || one.Of != x.of || one.Part != x.part {
			t.Errorf("%s: %+v", name, one)
		}
		if said := strings.Contains(p.notes(), "part of a larger one: 1. The relay doesn't know whether such a part is in maintenance or sealed."); said != (x.of != "") {
			t.Errorf("%s: %q", name, p.Notes)
		}
	}
}

// What is offline or not known comes first, then the least free. The order doesn't depend on the server.
func TestOrderOfStorage(t *testing.T) {
	sim, c := atHalfPastEight(t, nil)
	sim.Storage = []mock.Object{
		mock.Place(1, "large and almost full", 100000, 1000, nil), mock.Place(2, "small and half empty", 100, 50, nil),
		mock.Place(3, "without a number", 0, 0, nil), mock.Place(4, "maybe there", 100, 90, mock.Object{"isOnline": nil}),
		mock.Place(5, "offline, half empty", 100, 50, mock.Object{"isOnline": false}), mock.Place(6, "offline, full", 100, 0, mock.Object{"isOnline": false}),
		mock.Place(7, "b", 100, 70.02, nil), mock.Place(8, "A", 100, 70.04, nil), // the same after the cut, but not the same
		mock.Place(10, "same", 100, 80, mock.Object{"type": "Nfs"}), mock.Place(9, "same", 100, 80, nil), mock.Place(11, "Before", 100, 80, nil), mock.Place(12, "before", 100, 80, nil),
	}
	want := []string{"offline, full", "offline, half empty", "maybe there", "without a number", "large and almost full", "small and half empty", "b", "A", "Before", "before", "same", "same"}
	for range len(sim.Storage) {
		p := look(t.Context(), t, c, `{}`)
		if !slices.Equal(p.names(), want) || p.Items[11].Kind != "Nfs" {
			t.Errorf("%q", p.names())
		}
		sim.Storage = append(sim.Storage[1:], sim.Storage[0])
	}
}

// The fullest place comes first, also when the server sends it last. Counts and notes are about all of them.
func TestManyPlaces(t *testing.T) {
	sim, c := atHalfPastEight(t, nil)
	sim.Storage = nil
	for i := range 700 {
		sim.Storage = append(sim.Storage, mock.Place(i, fmt.Sprintf("n%03d", i), 1000, float64(900-i), nil))
	}
	sim.Storage[650]["isOnline"], sim.Storage[650]["freeGB"] = false, nil
	sim.Storage[300]["freeGB"] = nil
	for args, want := range map[string]struct {
		first       []string
		items, left int
	}{
		`{}`:                        {[]string{"n650", "n300", "n699", "n698"}, 100, 600},
		`{"limit":9999}`:            {[]string{"n650", "n300", "n699"}, 500, 200},
		`{"offset":690,"limit":50}`: {[]string{"n009", "n008"}, 10, 0},
		`{"offset":5000}`:           {nil, 0, 0},
	} {
		p := look(t.Context(), t, c, args)
		if len(p.Items) != want.items || p.Total != 700 || p.More != (want.left > 0) || p.States["offline"] != 1 || p.States["online"] != 699 || !slices.Equal(p.names()[:len(want.first)], want.first) {
			t.Errorf("%s: %d items of %d, more: %t, %v, %.60q", args, len(p.Items), p.Total, p.More, p.States, p.names())
		}
		if !strings.Contains(p.notes(), "offline: 1.") || !strings.Contains(p.notes(), "how much is free: 2.") {
			t.Errorf("%s: %q", args, p.Notes)
		}
		if left := fmt.Sprintf("Not in this answer: %d more. Ask again with offset %d.", want.left, want.items); strings.Contains(p.notes(), left) != (want.left > 0) || want.left == 0 && strings.Contains(p.notes(), "Not in this answer") {
			t.Errorf("%s: %q", args, p.Notes)
		}
	}
	if p := look(t.Context(), t, c, `{"offset":100,"limit":100}`); !strings.Contains(p.notes(), "Not in this answer: 500 more. Ask again with offset 200.") {
		t.Errorf("%q", p.Notes)
	}
	if p := look(t.Context(), t, c, `{"search":"N65"}`); p.Total != 10 || p.States["online"] != 9 || p.Items[0].Name != "n650" {
		t.Errorf("%+v", p)
	}
	if p := look(t.Context(), t, c, `{"search":"none of them"}`); p.Total != 0 || p.Items == nil || len(p.Notes) != 2 || !strings.Contains(p.notes(), "doesn't prove that there is no such storage") {
		t.Errorf("%+v", p)
	}
}

func TestNamesOfStorage(t *testing.T) {
	for _, on := range []bool{false, true} {
		sim, _, cl, _ := start(t, nil)
		cl.SetHideForTest(veeam.DeviceConfig{Hide: on})
		c, err := veeam.New(cl)
		if err != nil {
			t.Fatal(err)
		}
		sim.Storage = []mock.Object{mock.Place(1, "nas 198.51.100.7", 100, 50, nil), mock.Place(2, "password=Tr0ub4dor-made-up", 100, 50, nil),
			mock.Place(3, "one", 100, 50, mock.Object{"scaleOutRepositoryDetails": mock.Object{"membership": "all 198.51.100.8 password=Tr0ub4dor-too"}})}
		s := guard.NewStandIns("abc")
		got := shown(t, c, s, storage)
		if strings.Contains(got, "198.51.100") == on || strings.Contains(got, "nas public-abc-1") != on || strings.Contains(got, "Tr0ub") || !strings.Contains(got, "removed by relay") {
			t.Errorf("%t: %s", on, got)
		}
		ctx := guard.WithStandIns(t.Context(), s)
		for search, want := range map[string]bool{"NAS": true, "198.51.100": !on, "public-abc-1": on, "Tr0ub": false, "password": false} {
			if p := look(ctx, t, c, fmt.Sprintf(`{"search":%q}`, search)); (p.Total == 1) != want || !strings.Contains(p.notes(), "A name that the relay hides can't be found.") {
				t.Errorf("%t, %q: %+v", on, search, p)
			}
		}
	}
}

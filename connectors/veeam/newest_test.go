// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package veeam_test

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	mock "github.com/besfort-ai/besfort/mock/veeam"
)

// Each storage has the newest copy that is on it. What the relay can't tell is not known, and never an older time.
func TestNewestCopyOnStorage(t *testing.T) {
	const no, none, bad = "not known", "no copy", "no good copy"
	in := func(n int, at string, fields mock.Object) mock.Object {
		all := mock.Object{"backupId": mock.BackupID(n)}
		for name, value := range fields {
			all[name] = value
		}
		return mock.Copy(n, at, all)
	}
	day := func(n int) string { return fmt.Sprintf("2026-12-%02dT22:00:00+01:00", n) }
	usual := func() []mock.Object {
		return []mock.Object{in(1, day(20), nil), in(2, day(24), nil), in(3, day(22), nil)}
	}
	for name, x := range map[string]struct {
		change func(*mock.Server)
		copies []mock.Object
		a, b   string
		note   string
	}{
		"both":                          {nil, usual(), day(24), day(22), ""},
		"none on one":                   {nil, usual()[:2], day(24), bad, ""},
		"a damaged newest one":          {nil, append(usual(), in(2, "2026-12-25T01:00:00+01:00", mock.Object{mock.Corrupted: true}), in(3, day(23), mock.Object{mock.Incomplete: true})), day(24), day(22), ""},
		"without a zone":                {nil, append(usual(), in(1, "2026-12-24T23:00:00", nil)), no, no, "newest copy is not known: 2."},
		"later than now":                {nil, append(usual(), in(1, day(28), nil)), no, no, "newest copy is not known: 2."},
		"no backup there":               {func(s *mock.Server) { s.Backups = s.Backups[:2] }, usual()[:2], day(24), none, ""},
		"a backup without one":          {func(s *mock.Server) { s.Backups[2]["repositoryId"] = nil }, usual(), day(24), no, "newest copy is not known: 2."},
		"a copy somewhere else":         {func(s *mock.Server) { s.Backups[1]["jobType"] = "HyperVReplica" }, usual(), day(20), day(22), ""},
		"a backup not listed":           {func(s *mock.Server) { s.Backups = s.Backups[1:] }, append(usual(), in(1, day(23), nil)), day(24), no, "newest copy is not known: 2."},
		"the only one there not listed": {func(s *mock.Server) { s.Backups = s.Backups[:2] }, usual(), day(24), no, "newest copy is not known: 2."},
		"a part of a larger one": {func(s *mock.Server) {
			s.Storage[1]["scaleOutRepositoryDetails"] = mock.Object{"scaleOutRepositoryId": "x", "membership": "All of it", "extentType": "Performance"}
		}, usual(), day(24), "", ""},
	} {
		sim, c := atHalfPastEight(t, nil)
		sim.Storage = []mock.Object{mock.Place(1, "a", 1000, 100, nil), mock.Place(2, "b", 1000, 900, nil), mock.Place(3, "other", 1000, 950, nil)}
		sim.Backups = []mock.Object{mock.Backup(1, 1, "a", nil), mock.Backup(2, 1, "a", nil), mock.Backup(3, 2, "b", nil)}
		if x.change != nil {
			x.change(sim)
		}
		sim.Copies = map[string][]mock.Object{}
		for _, one := range x.copies {
			id := fmt.Sprint(one["backupId"])
			sim.Copies[id] = append(sim.Copies[id], one)
		}
		p := look(t.Context(), t, c, `{}`)
		if p.Items[0].Newest != x.a || p.Items[1].Newest != x.b || !strings.Contains(p.notes(), x.note) || (x.note == "") == strings.Contains(p.notes(), "newest copy is not known") {
			t.Errorf("%s: %q %q, want %q %q, %q", name, p.Items[0].Newest, p.Items[1].Newest, x.a, x.b, p.Notes)
		}
	}
}

// Without the two lists, the answer about the space stays, and says what is missing.
func TestStorageWithoutTheCopies(t *testing.T) {
	for _, path := range []string{clock, backups, copies} {
		_, c := atHalfPastEight(t, func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path == path {
				w.WriteHeader(http.StatusForbidden)
			}
			return r.URL.Path == path
		})
		p := look(t.Context(), t, c, `{}`)
		if len(p.Items) != 4 || p.Items[3].Newest != "not known" || p.Items[3].Free != 999.9 || !strings.Contains(p.notes(), "could not read all newest copies: ") {
			t.Errorf("%s: %+v", path, p)
		}
	}
}

// The relay reads the newest 1,000 copies at most. What stands behind them is older than the last of them.
func TestStorageWithAnOldCopy(t *testing.T) {
	asked := 0
	sim, c := atHalfPastEight(t, func(_ http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == copies {
			asked++
		}
		return false
	})
	sim.Storage = []mock.Object{mock.Place(1, "a", 1000, 100, nil), mock.Place(2, "old", 1000, 200, nil), mock.Place(3, "without", 1000, 300, nil)}
	sim.Backups = []mock.Object{mock.Backup(1, 1, "a", nil), mock.Backup(2, 2, "old", nil)}
	begin := time.Date(2026, 12, 24, 22, 0, 0, 0, time.FixedZone("", 3600))
	made := func(n int) string { return begin.Add(time.Duration(n) * -time.Minute).Format(time.RFC3339) }
	for _, x := range []struct {
		newer int
		want  string
		asked int
	}{{10, made(10), 1}, {500, made(500), 3}, {2000, "older than " + made(995), 5}} {
		sim.Copies, asked = map[string][]mock.Object{"old": {mock.Copy(9000, made(x.newer), mock.Object{"backupId": mock.BackupID(2)})}}, 0
		for n := range x.newer {
			sim.Copies["a"] = append(sim.Copies["a"], mock.Copy(x.newer-1-n, made(x.newer-1-n), mock.Object{"backupId": mock.BackupID(1)}))
		}
		p := look(t.Context(), t, c, `{}`)
		if p.Items[0].Newest != made(0) || p.Items[1].Newest != x.want || p.Items[2].Newest != "no copy" || asked != x.asked {
			t.Errorf("%d newer ones: %q %q %q, want %q, %d questions", x.newer, p.Items[0].Newest, p.Items[1].Newest, p.Items[2].Newest, x.want, asked)
		}
	}
}

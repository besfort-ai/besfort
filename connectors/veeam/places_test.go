// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package veeam_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/connectors/veeam"
	"github.com/besfort-ai/besfort/internal/checks"
	mock "github.com/besfort-ai/besfort/mock/veeam"
)

// A machine n in the backup in, with one good copy there. The same number of what means the same machine.
func in(sim *mock.Server, n, what int, name string, backup int, copy mock.Object) {
	usual := mock.Object{"backupId": mock.BackupID(backup)}
	for k, v := range copy {
		usual[k] = v
	}
	sim.Objects = append(sim.Objects, mock.Machine(n, name, 1, mock.Object{"backupId": mock.BackupID(backup), "objectId": mock.ObjectID(500 + what)}))
	sim.Copies[mock.ObjectID(n)] = []mock.Object{mock.Copy(n, ago(1), usual)}
}

// twoBackups has one computer in both of these backups. Veeam gives it one ID, and no objectId.
func twoBackups(sim *mock.Server, a, b int) {
	for _, backup := range []int{a, b} {
		sim.Objects = append(sim.Objects, mock.Machine(1, "mail", 1, mock.Object{"backupId": mock.BackupID(backup), "objectId": nil, "platformId": "00000000-0000-0000-0000-000000000000", "type": "Directory", "platformName": "WindowsPhysical"}))
		sim.Copies[mock.ObjectID(1)] = append(sim.Copies[mock.ObjectID(1)], mock.Copy(1, ago(1), mock.Object{"backupId": mock.BackupID(backup)}))
	}
}

func TestOnlyOnePlace(t *testing.T) {
	const (
		only    = "1 machine has all its copies only in the storage "
		unknown = "Veeam doesn't say in which storage a copy of these is, or names one that isn't in its list: mail."
		notGood = "These have copies in more than one place, but the relay knows of a good one that isn't older than 8 days in at most one of them: mail."
		tiers   = "The storage of these has a part for older copies, or one that the relay doesn't know. Veeam's list doesn't say whether their copies are there too: mail."
		same    = "Another entry with this name, or with the same ID on its platform, has its copies in another place, and nobody can say whether it is the same machine: "
		other   = "Veeam doesn't say whether these have a copy at all: mail."
	)
	part := func(n, larger int, kind string) mock.Object {
		return mock.Place(n, fmt.Sprint("Disk ", n), 1000, 500, mock.Object{"scaleOutRepositoryDetails": mock.Object{"scaleOutRepositoryId": mock.PlaceID(larger), "membership": "Large", "extentType": kind}})
	}
	for name, one := range map[string]struct {
		change      func(*mock.Server)
		title, gap  string
		noOtherGaps bool
	}{
		"one backup":                          {func(sim *mock.Server) { in(sim, 1, 1, "mail", 0, nil) }, only + "Cellar", "", true},
		"two backups in one place":            {func(sim *mock.Server) { in(sim, 1, 1, "mail", 0, nil); in(sim, 2, 1, "mail", 2, nil) }, only + "Cellar", "", true},
		"two places":                          {func(sim *mock.Server) { in(sim, 1, 1, "mail", 0, nil); in(sim, 2, 1, "mail", 1, nil) }, "", "", true},
		"one ID in two backups in one place":  {func(sim *mock.Server) { twoBackups(sim, 0, 2) }, only + "Cellar", "", true},
		"one ID in two backups in two places": {func(sim *mock.Server) { twoBackups(sim, 0, 1) }, "", "", true},
		"capitals in an ID": {func(sim *mock.Server) {
			in(sim, 1, 1, "mail", 0, nil)
			sim.Backups[0]["id"], sim.Objects[0]["backupId"] = "abcdef00-0000-4000-8000-000000000000", "ABCDEF00-0000-4000-8000-000000000000"
			sim.Copies[mock.ObjectID(1)][0]["backupId"] = "abcdef00-0000-4000-8000-000000000000"
		}, only + "Cellar", "", true},
		"capitals in an ID of the list": {func(sim *mock.Server) {
			in(sim, 1, 1, "mail", 0, nil)
			sim.Backups[0]["id"], sim.Objects[0]["backupId"] = "ABCDEF00-0000-4000-8000-000000000000", "abcdef00-0000-4000-8000-000000000000"
			sim.Copies[mock.ObjectID(1)][0]["backupId"] = "abcdef00-0000-4000-8000-000000000000"
		}, only + "Cellar", "", true},
		"two things without an ID on their platform": {func(sim *mock.Server) {
			in(sim, 1, 1, "plans", 0, nil)
			in(sim, 2, 2, "photos", 1, nil)
			for _, one := range sim.Objects {
				one["objectId"] = "00000000-0000-0000-0000-000000000000"
			}
		}, only + "Cellar|" + only + "Second building", "", true},
		"a part that doesn't name its larger place": {func(sim *mock.Server) {
			in(sim, 1, 1, "mail", 0, nil)
			sim.Storage[0]["scaleOutRepositoryDetails"] = mock.Object{"membership": "Large", "extentType": "Performance"}
		}, "", unknown, true},
		"a share with a good copy in a second place": {func(sim *mock.Server) {
			in(sim, 1, 1, "plans", 0, nil)
			in(sim, 2, 1, "plans", 1, nil)
			for _, one := range sim.Objects {
				one["platformName"] = "UnstructuredData"
			}
		}, "", "", true},
		"a copy without a time zone in the second place": {func(sim *mock.Server) {
			in(sim, 1, 1, "mail", 0, nil)
			in(sim, 2, 1, "mail", 1, mock.Object{"creationTime": "2026-12-24T22:00:00"})
		}, "", notGood, false},
		"one ID on two platforms": {func(sim *mock.Server) {
			in(sim, 1, 1, "mail", 0, nil)
			in(sim, 2, 1, "ledger", 1, nil)
			sim.Objects[1]["platformId"] = mock.ObjectID(900)
		}, only + "Cellar|" + only + "Second building", "", true},
		"one ID on two kinds of platform": {func(sim *mock.Server) {
			in(sim, 1, 1, "mail", 0, nil)
			in(sim, 2, 1, "ledger", 1, nil)
			sim.Objects[1]["platformName"] = "VMware"
		}, only + "Cellar|" + only + "Second building", "", true},
		"a storage with an order in its name": {func(sim *mock.Server) {
			in(sim, 1, 1, "mail", 0, nil)
			sim.Storage[0]["name"] = "a\n## [HIGH] made up"
		}, only + "a ## [HIGH] made up", "", true},
		"a storage without a name": {func(sim *mock.Server) { in(sim, 1, 1, "mail", 0, nil); sim.Storage[0]["name"] = "" }, only + "without a name", "", true},
		"two of them":              {func(sim *mock.Server) { in(sim, 1, 1, "mail", 0, nil); in(sim, 2, 2, "ledger", 0, nil) }, "2 machines have all their copies only in the storage Cellar", "", true},
		"the second place has no copy": {func(sim *mock.Server) {
			in(sim, 1, 1, "mail", 0, nil)
			sim.Objects = append(sim.Objects, mock.Machine(2, "mail", 0, mock.Object{"backupId": mock.BackupID(1), "objectId": mock.ObjectID(501)}))
		}, only + "Cellar", "", true},
		"the second place has a marked copy": {func(sim *mock.Server) {
			in(sim, 1, 1, "mail", 0, nil)
			in(sim, 2, 1, "mail", 1, mock.Object{"malwareStatus": "Infected"})
		}, "", notGood, true},
		"the second place has only corrupted copies": {func(sim *mock.Server) {
			in(sim, 1, 1, "mail", 0, nil)
			in(sim, 2, 1, "mail", 1, nil)
			sim.Copies[mock.ObjectID(2)] = []mock.Object{mock.Copy(2, ago(1), mock.Object{mock.Incomplete: true})}
		}, "", notGood, true},
		"an old copy in the second place": {func(sim *mock.Server) {
			in(sim, 1, 1, "mail", 0, nil)
			in(sim, 2, 1, "mail", 1, mock.Object{"creationTime": ago(400)})
		}, "", notGood, true},
		"a copy from last week in the second place": {func(sim *mock.Server) {
			in(sim, 1, 1, "mail", 0, nil)
			in(sim, 2, 1, "mail", 1, mock.Object{"creationTime": ago(7)})
		}, "", "", true},
		"only corrupted copies": {func(sim *mock.Server) {
			in(sim, 1, 1, "mail", 0, nil)
			sim.Copies[mock.ObjectID(1)] = []mock.Object{mock.Copy(1, ago(1), mock.Object{mock.Incomplete: true})}
		}, "", "", true},
		"another name after a new one": {func(sim *mock.Server) { in(sim, 1, 1, "mail-old", 0, nil); in(sim, 2, 1, "mail", 1, nil) }, "", same + "mail-old, mail.", true},
		"two names in one place":       {func(sim *mock.Server) { in(sim, 1, 1, "mail-old", 0, nil); in(sim, 2, 1, "mail", 0, nil) }, "2 machines have all their copies only in the storage Cellar", "", true},
		"with and without a domain":    {func(sim *mock.Server) { in(sim, 1, 1, "mail", 0, nil); in(sim, 2, 2, "Mail.office.example", 1, nil) }, "", same + "mail, Mail.office.example.", true},
		"two domains": {func(sim *mock.Server) {
			in(sim, 1, 1, "mail.lab.example", 0, nil)
			in(sim, 2, 2, "mail.office.example", 0, nil)
			sim.Storage = append(sim.Storage, mock.Place(2, "Shed", 1000, 500, nil))
		}, "2 machines have all their copies only in the storage Cellar", "", true},
		"a replica":          {func(sim *mock.Server) { in(sim, 1, 1, "mail", 0, nil); sim.Backups[0]["jobType"] = "VSphereReplica" }, "", unknown, true},
		"only a marked copy": {func(sim *mock.Server) { in(sim, 1, 1, "mail", 0, mock.Object{"malwareStatus": "Infected"}) }, only + "Cellar", "", true},
		"no copy":            {func(sim *mock.Server) { sim.Objects = []mock.Object{mock.Machine(1, "mail", 0, nil)} }, "", "", true},
		"a backup that isn't in the list": {func(sim *mock.Server) {
			in(sim, 1, 1, "mail", 7, nil)
		}, "", unknown, true},
		"one of two isn't in the list": {func(sim *mock.Server) { in(sim, 1, 1, "mail", 0, nil); in(sim, 2, 1, "mail", 7, nil) }, "", unknown, true},
		"two places and one more that isn't in the list": {func(sim *mock.Server) {
			in(sim, 1, 1, "mail", 0, nil)
			in(sim, 2, 1, "mail", 1, nil)
			in(sim, 3, 1, "mail", 7, nil)
		}, "", "", true},
		"a storage that isn't in the list": {func(sim *mock.Server) {
			in(sim, 1, 1, "mail", 0, nil)
			sim.Backups[0]["repositoryId"] = mock.PlaceID(50)
		}, "", unknown, true},
		"no storage at the backup": {func(sim *mock.Server) { in(sim, 1, 1, "mail", 0, nil); sim.Backups[0]["repositoryId"] = nil }, "", unknown, true},
		"a larger place": {func(sim *mock.Server) {
			in(sim, 1, 1, "mail", 0, nil)
			sim.Storage = []mock.Object{part(3, 9, "Performance"), part(4, 9, "Performance")}
			sim.Backups[0]["repositoryId"] = mock.PlaceID(9)
		}, only + "Large", "", true},
		"two parts of one larger place": {func(sim *mock.Server) {
			in(sim, 1, 1, "mail", 0, nil)
			in(sim, 2, 1, "mail", 1, nil)
			sim.Storage = []mock.Object{part(0, 9, "Performance"), part(1, 9, "Performance")}
		}, only + "Large", "", true},
		"a larger place with a part for older copies": {func(sim *mock.Server) {
			in(sim, 1, 1, "mail", 0, nil)
			sim.Storage = []mock.Object{part(0, 9, "Performance"), part(1, 9, "Capacity"), part(2, 9, "Performance")}
		}, "", tiers, true},
		"a part of a new kind": {func(sim *mock.Server) {
			in(sim, 1, 1, "mail", 0, nil)
			sim.Storage = []mock.Object{part(0, 9, "Vault")}
		}, "", tiers, true},
		"another machine with this name elsewhere": {func(sim *mock.Server) { in(sim, 1, 1, "mail", 0, nil); in(sim, 2, 2, "mail", 1, nil) }, "", same + "mail (HyperV), mail (HyperV).", true},
		"another machine with this name there":     {func(sim *mock.Server) { in(sim, 1, 1, "mail", 0, nil); in(sim, 2, 2, "mail", 0, nil) }, "2 machines have all their copies only in the storage Cellar", "", true},
		"no number of copies, and no answer about them": {func(sim *mock.Server) {
			in(sim, 1, 1, "mail", 0, mock.Object{"backupId": mock.BackupID(3), mock.Elsewhere: true})
			sim.Objects[0]["restorePointsCount"] = nil
		}, "", other, false},
		"Veeam refuses the question for the copy": {func(sim *mock.Server) {
			in(sim, 1, 1, "mail", 0, mock.Object{"backupId": mock.BackupID(3), mock.Elsewhere: true})
		}, only + "Cellar", "", false},
	} {
		sim, c := allFine(t, nil)
		sim.Objects, sim.Copies = nil, map[string][]mock.Object{}
		sim.Backups = []mock.Object{mock.Backup(0, 0, "Cellar", nil), mock.Backup(1, 1, "Second building", nil), mock.Backup(2, 0, "Cellar", nil)}
		sim.Storage = []mock.Object{mock.Place(0, "Cellar", 1000, 500, nil), mock.Place(1, "Second building", 1000, 500, nil)}
		one.change(sim)
		r, _ := reviewedWhole(t, c, `{}`)
		var titles, reasons []string
		for _, f := range r.Findings {
			if f.ID == "VEE-008" {
				titles = append(titles, f.Title)
			}
		}
		for _, g := range r.NotChecked {
			if g.ID == "VEE-008" {
				reasons = append(reasons, g.Reason)
			} else if one.noOtherGaps {
				t.Errorf("%s: a gap of another check: %+v", name, g)
			}
		}
		if strings.Join(titles, "|") != one.title || strings.Join(reasons, "|") != one.gap {
			t.Errorf("%s:\n %q\n %q", name, titles, reasons)
		}
	}
}

// An accepted finding stays accepted until a machine is added or gone, or its copies are in another storage.
func TestWhatOpensOnePlaceAgain(t *testing.T) {
	object := func(change func(*mock.Server)) (all map[string]string) {
		sim, c := allFine(t, nil)
		sim.Objects, sim.Copies = nil, map[string][]mock.Object{}
		sim.Backups = []mock.Object{mock.Backup(0, 0, "Cellar", nil), mock.Backup(1, 1, "Cellar", nil)}
		in(sim, 1, 1, "mail", 0, nil)
		in(sim, 2, 2, "ledger", 0, nil)
		change(sim)
		r, _ := reviewedWhole(t, c, `{}`)
		if i := slices.IndexFunc(r.Findings, func(f checks.Finding) bool { return f.ID == "VEE-008" }); i >= 0 {
			return r.Findings[i].Objects
		}
		return nil
	}
	before := fmt.Sprint(object(func(*mock.Server) {}))
	for name, change := range map[string]func(*mock.Server){
		"nothing":     func(*mock.Server) {},
		"other order": func(sim *mock.Server) { slices.Reverse(sim.Objects) },
		"a new copy":  func(sim *mock.Server) { sim.Copies[mock.ObjectID(1)][0]["creationTime"] = ago(0) },
	} {
		if got := fmt.Sprint(object(change)); got != before || before == "map[]" {
			t.Errorf("%s: %s, before: %s", name, got, before)
		}
	}
	for name, change := range map[string]func(*mock.Server){
		"one more": func(sim *mock.Server) { in(sim, 3, 3, "intranet", 0, nil) },
		"one less": func(sim *mock.Server) { sim.Objects = sim.Objects[:1] },
		"another storage with this name": func(sim *mock.Server) {
			sim.Storage = []mock.Object{mock.Place(1, "Cellar", 1000, 500, nil)}
			sim.Backups[0]["repositoryId"] = mock.PlaceID(1)
		},
	} {
		if got := fmt.Sprint(object(change)); got == before || got == "map[]" {
			t.Errorf("%s: %s, before: %s", name, got, before)
		}
	}
}

// The answer is the same in whatever order Veeam sends the storage, also when the larger one is in the list itself.
func TestOnePlaceInEachOrder(t *testing.T) {
	large := func(kind string) mock.Object {
		return mock.Object{"scaleOutRepositoryDetails": mock.Object{"scaleOutRepositoryId": mock.PlaceID(9), "membership": "Large", "extentType": kind}}
	}
	for _, second := range []string{"Performance", "Capacity"} {
		all := []mock.Object{mock.Place(0, "Disk 0", 1000, 500, large("Performance")), mock.Place(1, "Disk 1", 1000, 500, large(second)), mock.Place(9, "Large", 2000, 1000, nil)}
		for _, order := range [][]int{{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}} {
			sim, c := allFine(t, nil)
			sim.Objects, sim.Copies = nil, map[string][]mock.Object{}
			sim.Backups = []mock.Object{mock.Backup(0, 0, "Large", nil), mock.Backup(1, 9, "Large", nil)}
			sim.Storage = nil
			for _, i := range order {
				sim.Storage = append(sim.Storage, all[i])
			}
			in(sim, 1, 1, "mail", 0, nil)
			in(sim, 2, 1, "mail", 1, nil)
			r, _ := reviewedWhole(t, c, `{}`)
			found, gaps := "", 0
			for _, f := range r.Findings {
				if f.ID == "VEE-008" {
					found += f.Title
				}
			}
			for _, g := range r.NotChecked {
				if g.ID == "VEE-008" {
					gaps++
				}
			}
			if want := second == "Performance"; (found == "1 machine has all its copies only in the storage Large") != want || (gaps == 0) != want {
				t.Errorf("%s, %v: %q, %d not checked", second, order, found, gaps)
			}
		}
	}
}

// Many machines with one name are no more work than many with a name of their own.
func TestManyMachinesWithOneName(t *testing.T) {
	const n = 50_000
	began := time.Now()
	r := veeam.PlacesForTest(n)
	if took := time.Since(began); took > 5*time.Second || len(r) != 1 || !strings.Contains(r[0], "50000 machines") {
		t.Errorf("%v, %q", took, r)
	}
}

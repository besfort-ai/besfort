// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/besfort-ai/besfort/internal/change"
	"github.com/besfort-ai/besfort/internal/mcpserver"
	mock "github.com/besfort-ai/besfort/mock/opnsense"
)

// Many large changes that wait are all in the list, whatever size of an answer the config allows. Those that come first have
// their text, the others stand there in short, and the answer says so.
func TestManyWaitingChangesStayInTheList(t *testing.T) {
	_, r, c := changingFortiGates(t, false)
	ask := changesOn(t, r, c)
	var ids []string
	for i := range 100 {
		// In the answer, each of these signs takes six times as much room.
		fields := fmt.Sprintf(`{"comment":["%03d %s"]}`, i, strings.Repeat("<&>", 300))
		failed, text := ask("ann", "prepare_change", editRule("5", fields), nil)
		var a changeAnswer
		if err := json.Unmarshal([]byte(text), &a); failed || err != nil {
			t.Fatalf("%v %s", err, text)
		}
		ids = append(ids, a.Change)
	}
	for _, kb := range []int{0, 32, 64, 128, 256, 1024, 8, 2} {
		t.Run(fmt.Sprint(kb, " KB"), func(t *testing.T) {
			dir := r.Dir
			ask := changesWith(t, r, mcpserver.Options{CallsPerMinute: 6000, MaxResultBytes: kb << 10}, c)
			r.Dir = dir
			failed, text := ask("ann", "change_status", `{}`, nil)
			var a changeList
			if err := json.Unmarshal([]byte(text), &a); failed || err != nil || strings.Contains(text, `"truncated"`) {
				t.Fatalf("%v %.300s", err, text)
			}
			if most := kb << 10; most > 0 && len(text) > most {
				t.Errorf("%d bytes, and at most %d are possible", len(text), most)
			}
			if kb < 32 && kb != 0 {
				if a.WaitingLeft == 0 || a.WaitingLeft+len(a.Waiting) != 100 || !strings.Contains(a.Next, "waiting_left_out") {
					t.Errorf("%d waiting, %d left out: %s", len(a.Waiting), a.WaitingLeft, a.Next)
				}
				return
			}
			if len(a.Waiting) != 100 || a.WaitingLeft != 0 {
				t.Fatalf("%d waiting, %d left out", len(a.Waiting), a.WaitingLeft)
			}
			whole := 0
			for i, one := range a.Waiting {
				if !slices.Contains(ids, one.Change) {
					t.Errorf("%s is none of them", one.Change)
				}
				switch {
				case one.Text != "" && one.What == "" && whole == i:
					whole++
				case one.Text != "" || one.What != `edit rule "Office to web"`:
					t.Fatalf("number %d, after %d with a text: %+v", i, whole, one)
				}
			}
			if whole == 100 || kb != 32 && whole == 0 {
				t.Errorf("%d have their text", whole)
			}
			if !strings.Contains(a.Next, "Not all texts fit into one answer") {
				t.Errorf("no hint: %s", a.Next)
			}
			t.Logf("%d bytes, %d with their text", len(text), whole)
		})
	}
}

// The list comes from the relay's own files, so it comes also while others keep the device busy. So does a single change that waits.
func TestTheListWhileADeviceIsBusy(t *testing.T) {
	_, r, c := changingFortiGates(t, false)
	failed, text := changesOn(t, r, c)("ann", "prepare_change", editRule("5", `{"logging":["all"]}`), nil)
	var a changeAnswer
	if err := json.Unmarshal([]byte(text), &a); failed || err != nil {
		t.Fatalf("%v %s", err, text)
	}
	dir, now := r.Dir, time.Now()
	synctest.Test(t, func(t *testing.T) {
		ask := changesWith(t, r, mcpserver.Options{}, c)
		r.Dir, r.Now = dir, func() time.Time { return now }
		var refused atomic.Int32
		var all sync.WaitGroup
		for i := range 40 {
			all.Go(func() {
				if failed, text := ask(fmt.Sprint("p", i), "change_options", `{"device":"edge"}`, nil); failed && strings.Contains(text, "for one device") {
					refused.Add(1)
				}
			})
		}
		synctest.Wait()
		if refused.Load() == 0 {
			t.Error("the device is not busy")
		}
		start := time.Now()
		for _, args := range []string{`{}`, `{"change":"` + a.Change + `"}`} {
			if failed, text := ask("ann", "change_status", args, nil); failed || !strings.Contains(text, a.Change) || !strings.Contains(text, change.Prepared) {
				t.Errorf("%s: %s", args, text)
			}
		}
		if waited := time.Since(start); waited > 0 {
			t.Errorf("it waited %s for the device", waited)
		}
		all.Wait()
	})
}

// The list looks at a device again when nobody knows how a change ended. That counts as a call for this device, and while
// the device is busy, the list comes without it.
func TestTheListLooksOnlyWhenTheDeviceHasACallLeft(t *testing.T) {
	fgt, r, c := changingFortiGates(t, false)
	ask := changesOn(t, r, c)
	var ids []string
	for _, who := range []string{"ann", "bob"} {
		failed, text := ask(who, "prepare_change", editRule("5", `{"logging":["all"]}`), nil)
		var a changeAnswer
		if err := json.Unmarshal([]byte(text), &a); failed || err != nil {
			t.Fatalf("%v %s", err, text)
		}
		ids = append(ids, a.Change)
	}
	dir, now := r.Dir, time.Now()
	began := func() { // both changes, and then the relay stopped
		t.Helper()
		for _, id := range ids {
			file := filepath.Join(dir, id+".json")
			raw, err := os.ReadFile(file)
			var s change.State
			if err == nil {
				err = json.Unmarshal(raw, &s)
			}
			if err != nil {
				t.Fatal(err)
			}
			s.Where, s.Why, s.At, s.Sent, s.Ended = change.Started, "", now, now, time.Time{}
			if raw, err = json.Marshal(s); err == nil {
				err = os.WriteFile(file, raw, 0o600)
			}
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	synctest.Test(t, func(t *testing.T) {
		ask := changesWith(t, r, mcpserver.Options{}, c)
		r.Dir, r.Now = dir, func() time.Time { return now.Add(time.Hour) }
		// says asks for the changes, and how often the device was asked for the answer.
		says := func(who int, args, want string) (asked int) {
			t.Helper()
			before, start := fgt.Requests[http.MethodGet], time.Now()
			failed, text := ask([]string{"ann", "bob"}[who], "change_status", args, nil)
			if failed || !strings.Contains(text, ids[who]) || !strings.Contains(text, `"state":"`+want+`"`) {
				t.Errorf("%s: want %s: %s", args, want, text)
			}
			if waited := time.Since(start); waited > 0 {
				t.Errorf("%s: it waited %s for the device", args, waited)
			}
			return fgt.Requests[http.MethodGet] - before
		}
		for i := range 10 { // as many as the device gets at once, from two persons, so that none of them has too many
			began()
			if asked := says(i%2, []string{`{}`, `{"change":"` + ids[i%2] + `"}`}[i/2%2], change.NotDone); asked == 0 {
				t.Fatalf("call %d: the device was not asked", i)
			}
		}
		began()
		for _, args := range []string{`{}`, `{"device":"edge"}`, `{"change":"` + ids[0] + `"}`} {
			if asked := says(0, args, change.Started); asked != 0 {
				t.Errorf("%s: a busy device was asked %d times", args, asked)
			}
		}
		time.Sleep(time.Minute)
		if asked := says(0, `{}`, change.NotDone); asked == 0 {
			t.Error("the device has calls again, and was not asked")
		}
		// A list that is only about another device doesn't look at this one.
		began()
		before := fgt.Requests[http.MethodGet]
		if failed, text := ask("ann", "change_status", `{"device":"other"}`, nil); failed || strings.Contains(text, ids[0]) || fgt.Requests[http.MethodGet] != before {
			t.Errorf("the list of another device, with %d requests: %s", fgt.Requests[http.MethodGet]-before, text)
		}
	})
}

// An OPNsense shows only minutes later whether it does a finished change. Who asks for the change by its number then gets a
// look at the firewall. That counts as a call for it, and while it is busy, the answer comes without the look.
func TestAFinishedChangeIsLookedAtOnlyWhenTheDeviceHasACallLeft(t *testing.T) {
	const rule = "00000000-0000-4000-8000-000000000901"
	fw := &mock.Changeable{Server: mock.New("read-secret", 0), Key: "change-key", Secret: "change-secret", Keeps: true}
	fw.Exact = true
	fw.Answers["firewall/filter/search_rule"] = append(fw.Answers["firewall/filter/search_rule"].([]any),
		mock.Rule(901, "400000", map[string]any{"interface": "wan", "%interface": "WAN", "protocol": "TCP", "destination_net": "192.0.2.10", "destination_port": "3389", "description": "Remote desktop"}))
	fw.Apply()
	var requests atomic.Int32
	fw.Before = func(*http.Request) bool { requests.Add(1); return true }
	r, c := changingOPNsense(t, fw)
	failed, text := changesOn(t, r, c)("ann", "prepare_change", editRule(rule, `{"status":"disable"}`), nil)
	var a changeAnswer
	if err := json.Unmarshal([]byte(text), &a); failed || err != nil {
		t.Fatalf("%v %s", err, text)
	}
	s, err := r.State(a.Change)
	if err == nil {
		s, err = r.Approve(t.Context(), s.ID, s.Hash(), "local:root")
	}
	if err != nil || s.Where != change.Done || s.InUse != "" {
		t.Fatalf("%v %+v", err, s)
	}
	fw.Fresh()
	file := filepath.Join(r.Dir, s.ID+".json")
	done, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	dir, later := r.Dir, s.Sent.Add(time.Minute)
	synctest.Test(t, func(t *testing.T) {
		ask := changesWith(t, r, mcpserver.Options{}, c)
		r.Dir, r.Now = dir, func() time.Time { return later }
		// says asks for the change, and whether the firewall was asked for the answer.
		says := func(args, does string) (asked bool) {
			t.Helper()
			before, start := requests.Load(), time.Now()
			failed, text := ask("ann", "change_status", args, nil)
			if failed || !strings.Contains(text, s.ID) || !strings.Contains(text, `"state":"`+change.Done+`"`) || strings.Contains(text, `"device_does_it":"yes"`) != (does != "") || strings.Contains(text, `"device_does_it"`) != (does != "") {
				t.Errorf("%s: want %q: %s", args, does, text)
			}
			if waited := time.Since(start); waited > 0 {
				t.Errorf("%s: it waited %s for the firewall", args, waited)
			}
			return requests.Load() != before
		}
		number := `{"change":"` + s.ID + `"}`
		if says(number, "") {
			t.Error("the firewall was asked before it can know")
		}
		later = s.Sent.Add(time.Hour)
		if says(`{}`, "") {
			t.Error("the firewall was asked for a list without a change that has no end")
		}
		if !says(number, "yes") {
			t.Error("the firewall was not asked")
		}
		if says(number, "yes") {
			t.Error("the firewall was asked again for what the relay knows")
		}
		// Of the 10 calls that the firewall gets at once, this took one.
		left := 0
		for start := time.Now(); left < 20; left++ {
			if failed, text := ask(fmt.Sprint("p", left), "change_options", `{"device":"edge"}`, nil); failed {
				t.Fatal(text)
			}
			if time.Since(start) > 0 {
				break
			}
		}
		if left != 9 {
			t.Errorf("%d calls are left at once, want 9", left)
		}
		if err := os.WriteFile(file, done, 0o600); err != nil {
			t.Fatal(err)
		}
		if says(number, "") {
			t.Error("a busy firewall was asked")
		}
		if now, err := os.ReadFile(file); err != nil || string(now) != string(done) {
			t.Errorf("the change is not as it was: %v %s", err, now)
		}
		time.Sleep(time.Minute)
		if !says(number, "yes") {
			t.Error("the firewall has calls again, and was not asked")
		}
	})
}

// A mark that the relay puts in place of a name is longer than a short name. The list has room for it, or it would not come at all.
func TestMarksFitIntoTheList(t *testing.T) {
	fgt, r, c := changingFortiGates(t, false)
	fgt.Rules[5]["name"] = "act as"
	ask := changesOn(t, r, c)
	for i := range 100 {
		if failed, text := ask("ann", "prepare_change", editRule("5", fmt.Sprintf(`{"comment":["%d"]}`, i)), nil); failed {
			t.Fatal(text)
		}
	}
	for _, kb := range []int{4, 8, 12, 16, 20, 24, 32} {
		dir := r.Dir
		ask := changesWith(t, r, mcpserver.Options{CallsPerMinute: 6000, MaxResultBytes: kb << 10}, c)
		r.Dir = dir
		failed, text := ask("ann", "change_status", `{}`, nil)
		if failed || strings.Contains(text, `"truncated"`) || !strings.Contains(text, "looked like instructions") {
			t.Errorf("%d KB: %.300s", kb, text)
		}
	}
}

// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package entra_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/internal/guard"
	mock "github.com/besfort-ai/besfort/mock/entra"
)

// Somebody gives a missing permission. The next question has it, without a new start of the relay, and the one before goes on
// as it is. A sign-in that is younger than a minute stays.
func TestPermissionGivenLater(t *testing.T) {
	all := mock.List{"User.Read.All", "GroupMember.Read.All", "RoleManagement.Read.Directory"}
	without := func(name string) (some mock.List) {
		for _, one := range all {
			if one != name {
				some = append(some, one)
			}
		}
		return some
	}
	for _, c := range []struct{ lacks, tool, args, before, after string }{
		{"User.Read.All", usersTool, `{}`, "HTTP 403: the app of the relay lacks a permission", `"Anna Albers"`},
		{"GroupMember.Read.All", groupsTool, `{}`, "If that has just happened, wait a few minutes and ask again. The groups need", `"Board"`},
		{"RoleManagement.Read.Directory", "list_entra_admins", `{}`, "The admin roles need the permission", `"Anna Albers"`},
		// No question is refused here. People come without their names.
		{"User.Read.All", membersTool, `{"group":"Partners"}`, "name_not_readable", `"David Dorn"`},
		{"User.Read.All", "list_entra_admins", `{}`, "name_not_readable", `"Anna Albers"`},
		{"User.Read.All", "get_device_status", `{}`, `"User.Read.All":"missing"`, `"User.Read.All":"yes"`},
	} {
		l := start(t, usual)
		l.Roles = without(c.lacks)
		ask := func(want string, signIns int) {
			t.Helper()
			a, err := l.asks(c.tool, c.args)
			text := a.text
			if err != nil {
				text = err.Error()
			}
			if !strings.Contains(text, want) || l.SignIns() != signIns {
				t.Errorf("%s without %s: %d sign-ins, want %d and %q: %s", c.tool, c.lacks, l.SignIns(), signIns, want, text)
			}
		}
		ask(c.before, 1)
		l.Roles = all
		l.later(59 * time.Second)
		ask(c.before, 1)
		l.later(time.Second)
		ask(c.after, 2)
		l.later(50 * time.Minute)
		ask(c.after, 2) // nothing is missing any more
	}
}

// A permission that is missing for good leads to one sign-in a minute at most, and only when somebody asks.
func TestPermissionMissingForGood(t *testing.T) {
	for _, tool := range []string{usersTool, "get_device_status"} {
		l := start(t, usual)
		l.Roles = mock.List{"GroupMember.Read.All"}
		for range 60 { // ten minutes
			_, _ = l.asks(tool, `{}`)
			l.later(10 * time.Second)
		}
		if n := l.SignIns(); n != 10 {
			t.Errorf("%s: %d sign-ins in ten minutes", tool, n)
		}
		n, device := l.SignIns(), l.connector().Devices()[0]
		for range 10 {
			l.later(time.Minute)
			if _, err := device.Check(t.Context()); err != nil {
				t.Error(err)
			}
		}
		if l.SignIns() != n {
			t.Errorf("%s: the look whether the device answers signed in %d times", tool, l.SignIns()-n)
		}
	}
	// When nobody can read the token, nobody knows that something is missing.
	l := start(t, usual)
	l.Opaque = true
	for range 10 {
		l.must(usersTool, `{}`)
		_, _ = l.ask()
		l.later(time.Minute)
	}
	if l.SignIns() != 1 {
		t.Errorf("%d sign-ins with a token that nobody can read", l.SignIns())
	}
}

// With the permissions from the guide, nothing is missing, so the status needs only one sign-in. One that v0.6.0 named, too,
// makes no difference.
func TestStatusWithAllPermissions(t *testing.T) {
	three := mock.List{"User.Read.All", "GroupMember.Read.All", "RoleManagement.Read.Directory"}
	for _, roles := range []mock.List{three, append(three[:3:3], "ServiceHealth.Read.All")} {
		l := start(t, usual)
		l.Roles = roles
		for range 30 { // five minutes
			l.check("all permissions", "", `"permissions":{"GroupMember.Read.All":"yes","RoleManagement.Read.Directory":"yes","User.Read.All":"yes"}`, "missing")
			l.later(10 * time.Second)
		}
		if l.SignIns() != 1 {
			t.Errorf("%v: %d sign-ins in five minutes", roles, l.SignIns())
		}
	}
}

// The new sign-in names fewer permissions than the kept one. Then the relay keeps the better one, no answer gets worse, and
// the guard still knows its token.
func TestKeepsTheBetterSignIn(t *testing.T) {
	l := start(t, usual)
	before, after := mock.List{"GroupMember.Read.All"}, mock.List{"GroupMember.Read.All", "User.Read.All"}
	l.Roles = before
	_, _ = l.asks(usersTool, `{}`)
	l.Roles = after
	l.later(time.Minute)
	l.must(usersTool, `{}`)
	kept := l.Token()
	for n := range 40 {
		l.Roles = before
		if n%4 == 3 {
			l.Roles = after
		}
		l.check("the better one", "", `"RoleManagement.Read.Directory":"missing","User.Read.All":"yes"`, `"User.Read.All":"missing"`) // so the relay looks again
		if a := l.must(usersTool, `{}`); a.Total != 6 {
			t.Errorf("%d users", a.Total)
		}
		if n == 2 {
			if l.Token() == kept || l.SignIns() < 4 {
				t.Errorf("%d sign-ins, so nothing was tried", l.SignIns())
			}
			text := kept[len(kept)-26:]
			if clean, _ := guard.Line(text); clean == text {
				t.Error("the guard no longer knows the token that the relay uses")
			}
		}
		l.later(time.Minute)
	}
	l.Roles = before
	n := l.SignIns()
	for range 12 { // two minutes
		l.check("each minute", "", `"RoleManagement.Read.Directory":"missing"`, `"User.Read.All":"missing"`)
		l.later(10 * time.Second)
	}
	if n = l.SignIns() - n; n < 1 || n > 2 {
		t.Errorf("%d sign-ins in two minutes", n)
	}
	// Somebody gave one permission and took another one away: that is not less, so it counts at once.
	l.Roles = mock.List{"RoleManagement.Read.Directory", "GroupMember.Read.All"}
	l.later(time.Minute)
	l.check("another one", "", `"RoleManagement.Read.Directory":"yes","User.Read.All":"missing"`, "note")
}

// The new sign-in goes wrong. What worked before still works, and counts from the start when a sign-in works again.
func TestKeepsTheSignInWhenTheNewOneFails(t *testing.T) {
	for what, c := range map[string]struct {
		status, refuse int
		header         map[string]string
		tries          int32 // in the first six minutes
	}{
		"an outage":    {503, 0, nil, 6},
		"wait an hour": {429, 0, map[string]string{"Retry-After": "3600"}, 1},
		"refused":      {0, 700016, nil, 2},
	} {
		l := start(t, usual)
		l.Roles = mock.List{"GroupMember.Read.All"}
		device := l.connector().Devices()[0]
		groups := func(when string) {
			t.Helper()
			if a, err := l.asks(groupsTool, `{}`); err != nil || a.Total != 7 {
				t.Errorf("%s, %s: %d groups, %v", what, when, a.Total, err)
			}
			if _, err := device.Check(t.Context()); err != nil {
				t.Errorf("%s, %s: the look whether it answers: %v", what, when, err)
			}
		}
		_, _ = l.asks(usersTool, `{}`)
		l.Status, l.Refuse, l.Header = c.status, c.refuse, c.header
		before := l.asked.Load()
		for range 36 {
			l.later(10 * time.Second)
			groups("meanwhile")
		}
		if n := l.asked.Load() - before - 36; n != c.tries {
			t.Errorf("%s: %d tries in six minutes, want %d", what, n, c.tries)
		}
		l.Status, l.Refuse, l.Header = 0, 0, nil
		for range 13 { // the old sign-in ends in this time, and a wait of an hour, too
			l.later(6 * time.Minute)
			if what != "wait an hour" {
				groups("well again")
			}
		}
		groups("later")
		l.Roles = mock.List{"GroupMember.Read.All", "User.Read.All"}
		_, _ = l.asks(usersTool, `{}`)
		l.later(time.Minute)
		if a := l.must(usersTool, `{}`); a.Total != 6 {
			t.Errorf("%s: %d users", what, a.Total)
		}
	}
}

// The new sign-in is refused until the old one has ended. That doesn't count for the rule that the relay stops after two.
func TestRefusedUntilTheOldOneEnds(t *testing.T) {
	l := start(t, usual)
	l.Roles = mock.List{"GroupMember.Read.All"}
	_, _ = l.asks(usersTool, `{}`)
	l.Refuse = 700016
	for range 9 {
		l.later(6 * time.Minute)
		l.must(groupsTool, `{}`)
	}
	l.Refuse = 0
	l.later(10 * time.Minute)
	l.must(groupsTool, `{}`)
}

// The new sign-in gets no answer at all. The question waits a few seconds for it and goes on with the old one.
func TestNewSignInHangs(t *testing.T) {
	l := start(t, usual)
	l.Roles = mock.List{"GroupMember.Read.All"}
	_, _ = l.asks(usersTool, `{}`)
	l.spoil = func(_ http.ResponseWriter, r *http.Request) bool {
		if r.Host == mock.SignInHost {
			<-r.Context().Done()
		}
		return r.Host == mock.SignInHost
	}
	l.later(time.Minute)
	began := time.Now()
	l.must(groupsTool, `{}`)
	if d := time.Since(began); d > 15*time.Second {
		t.Errorf("it took %s", d)
	}
}

// With the new permission, the app got one that is too much. Then the old sign-in is not used any more either.
func TestNewSignInWithTooManyRights(t *testing.T) {
	l := start(t, usual)
	l.Roles = mock.List{"GroupMember.Read.All"}
	_, _ = l.asks(usersTool, `{}`)
	l.Roles = mock.List{"GroupMember.Read.All", "User.ReadWrite.All"}
	l.later(time.Minute)
	reads := 0
	l.spoil = func(_ http.ResponseWriter, r *http.Request) bool {
		if r.Host == mock.ReadHost {
			reads++
		}
		return false
	}
	for range 3 {
		_, err := l.asks(groupsTool, `{}`)
		l.fails("too many rights", err, "take away from the app the permissions User.ReadWrite.All")
		l.later(time.Minute)
	}
	if reads != 0 {
		t.Errorf("%d requests with the old sign-in", reads)
	}
}

// Also when an app is in the list of members, the note about missing apps fits.
func TestAppInAGroup(t *testing.T) {
	l := start(t, usual)
	l.ShowApps = true
	a := l.must(membersTool, `{"group":"VPN Users"}`)
	if a.Total != 9 || !strings.Contains(a.text, `"display_name":"Made-up app"`) || !strings.Contains(a.text, `"kind":"app"`) || !strings.Contains(a.notes(), "can leave out apps") || !strings.Contains(a.notes(), "So an app can be a member and be missing here.") {
		t.Error(a.text)
	}
	if a := l.must("list_entra_admins", `{}`); !strings.Contains(a.notes(), "apps can be missing among the members of a group") {
		t.Error(a.text)
	}
}

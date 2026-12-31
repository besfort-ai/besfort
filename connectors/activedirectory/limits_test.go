// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package activedirectory_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/go-ldap/ldap/v3"

	"github.com/besfort-ai/besfort/connectors/activedirectory"
	"github.com/besfort-ai/besfort/mock/directory"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

// The relay reads only so many members that no search finds, over all groups of a call.
func TestMembersThatNoSearchFinds(t *testing.T) {
	t.Parallel()
	l := newLab(t, 3)
	unseen := func(from, to int) (all []string) {
		for i := from; i < to; i++ {
			all = append(all, fmt.Sprintf("CN=p%d,DC=other,DC=lan", i))
		}
		return all
	}
	inner := directory.GroupDN("Inner")
	l.dir.Set(inner, "objectClass", "top", "group")
	l.dir.Set(inner, "sAMAccountName", "Inner")
	l.dir.Set(inner, "member", unseen(20, 30)...)
	outer := directory.GroupDN("Outer")
	l.dir.Set(outer, "objectClass", "top", "group")
	l.dir.Set(outer, "objectCategory", "group")
	l.dir.Set(outer, "sAMAccountName", "Outer")
	l.dir.Set(outer, "member", append(unseen(0, 20), inner)...)
	for most, want := range map[int]error{30: nil, 29: activedirectory.ErrIncomplete} {
		c := l.client(l.pin, password)
		c.LimitUnseen(most)
		page, err := call[members](l, must(activedirectory.New(c)), "get_directory_group_members", `{"group":"Outer","limit":200}`)
		if !errors.Is(err, want) || want != nil && !strings.Contains(err.Error(), "members that no search finds, the most the relay reads") || want == nil && len(page.Items) != 31 {
			t.Errorf("at most %d: %d members, %v", most, len(page.Items), err)
		}
	}
}

// The review reads which groups are in others, and counts that over all groups.
func TestManyGroupsInGroups(t *testing.T) {
	t.Parallel()
	l := newLab(t, 3)
	names := func(c *activedirectory.Client) (string, error) {
		r, err := call[activedirectory.ReviewPage](l, must(activedirectory.New(c)), "review_directory", `{"limit":200}`)
		return fmt.Sprint(r.NotChecked), err
	}
	c := l.client(l.pin, password)
	if gaps, err := names(c); err != nil || strings.Contains(gaps, "members together") {
		t.Fatalf("%s, %v", gaps, err)
	}
	c = l.client(l.pin, password)
	c.LimitInGroups(3)
	if gaps, err := names(c); err != nil || !strings.Contains(gaps, "members together, the most the relay reads") {
		t.Errorf("%s, %v", gaps, err)
	}
}

// A value longer than Active Directory lets it be is refused.
func TestLongValues(t *testing.T) {
	t.Parallel()
	user := directory.UserDN(0)
	for attribute, most := range map[string]int{
		"sAMAccountName": activedirectory.MaxName, "cn": activedirectory.MaxName, "displayName": activedirectory.MaxName,
		"description": activedirectory.MaxValue, "servicePrincipalName": activedirectory.MaxValue,
	} {
		for more, want := range []error{nil, activedirectory.ErrIncomplete} {
			l := newLab(t, 3)
			l.dir.Set(user, attribute, strings.Repeat("a", most+more))
			if _, err := call[accounts](l, l.conn, "list_directory_users", `{}`); !errors.Is(err, want) {
				t.Errorf("%s with %d signs: %v, want %v", attribute, most+more, err, want)
			}
		}
	}
	for _, attribute := range []string{"", "member;range=0-1", "memberOf"} {
		for more, want := range []error{nil, activedirectory.ErrIncomplete} {
			long := strings.Repeat("a", activedirectory.MaxDN+more)
			e := ldap.NewEntry("DC=x", map[string][]string{attribute: {"short", long}})
			if attribute == "" {
				e = ldap.NewEntry(long, nil)
			}
			if err := activedirectory.TooLong(e); !errors.Is(err, want) {
				t.Errorf("%q with a place of %d signs: %v, want %v", attribute, len(long), err, want)
			}
		}
	}
}

// The names of the groups in between stand with each member, so all of them together have a limit.
func TestLongWayToAMember(t *testing.T) {
	t.Parallel()
	for groups, want := range map[int]error{activedirectory.MaxPath / 1000: nil, activedirectory.MaxPath/1000 + 1: activedirectory.ErrIncomplete} {
		l := newLab(t, 3)
		dn := func(i int) string { return directory.GroupDN(fmt.Sprintf("Level %d", i)) }
		for i := range groups + 1 {
			l.dir.Set(dn(i), "objectClass", "top", "group")
			l.dir.Set(dn(i), "objectCategory", "group")
			l.dir.Set(dn(i), "sAMAccountName", fmt.Sprintf("%04d", i)+strings.Repeat("a", 996))
		}
		l.dir.Set(dn(0), "sAMAccountName", "Outer")
		for i := range groups {
			l.dir.Set(dn(i), "member", dn(i+1))
		}
		if _, err := call[members](l, l.conn, "get_directory_group_members", `{"group":"Outer"}`); !errors.Is(err, want) || want != nil && !strings.Contains(err.Error(), "too many groups inside each other") {
			t.Errorf("%d groups inside each other: %v, want %v", groups, err, want)
		}
	}
}

// A call that reads long texts waits for room, also when the objects are few.
func TestRoomForLongTexts(t *testing.T) {
	l := newLab(t, activedirectory.ManyObjects/2)
	for i := range activedirectory.ManyObjects / 2 {
		l.dir.Set(directory.UserDN(i), "description", strings.Repeat("a", activedirectory.MaxValue))
	}
	asked := false
	ctx := sdk.OnRoom(t.Context(), func() error { asked = true; return context.DeadlineExceeded })
	for _, tool := range l.conn.Tools() {
		if tool.Name == "list_directory_users" {
			_, _ = tool.Call(ctx, json.RawMessage(`{}`))
		}
	}
	if !asked {
		t.Error("it did not wait")
	}
}

// A call that reads much waits until the relay has room, and a small one doesn't.
func TestRoomForManyObjects(t *testing.T) {
	t.Parallel()
	for people, want := range map[int]bool{3: false, activedirectory.ManyObjects + 100: true} {
		l := newLab(t, people)
		asked := false
		ctx, stop := context.WithCancel(t.Context())
		ctx = sdk.OnRoom(ctx, func() error { asked = true; stop(); return ctx.Err() })
		var err error
		for _, tool := range l.conn.Tools() {
			if tool.Name == "list_directory_users" {
				_, err = tool.Call(ctx, json.RawMessage(`{}`))
			}
		}
		if asked != want || (err != nil) != want || want && !errors.Is(err, context.Canceled) {
			t.Errorf("%d people: asked for room: %v, %v", people, asked, err)
		}
		stop()
	}
}

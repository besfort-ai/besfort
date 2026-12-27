// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package entra

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/besfort-ai/relay/internal/guard"
	"github.com/besfort-ai/relay/internal/microsoft"
)

// needed are all permissions that the relay has a use for. All of them only read. With any other one but unused, or with an
// admin role, the relay doesn't use the directory.
var needed = []string{"GroupMember.Read.All", "RoleManagement.Read.Directory", "User.Read.All"}

// unused is a permission that v0.6.0 named as one of the relay's. It only reads, so an app that has it still works.
const unused = "ServiceHealth.Read.All"

// noAdminRole stands in the token of an app that has no admin role in the directory. The page of Microsoft's
// guide about the fields describes this one only for people, so an app may have a role that isn't there.
const noAdminRole = "0997a1d0-0d1d-4acb-b408-d5ca73121e90"

// rights is what the relay's app may do, as far as the token says it.
type rights struct {
	has    []string // the permissions
	unread bool     // nobody knows what it may do
	none   bool     // the token names no permission
	admins string   // what the token says about admin roles, in words
}

const (
	noteUnread   = "The relay couldn't see which rights its app has in this directory, because it can't read Microsoft's token. So it doesn't know whether the app may do more than read."
	noteNone     = "Microsoft's token names no permission for the app of the relay in this directory. The app can have one all the same, and then the relay doesn't see it."
	noteNoAdmins = "Microsoft's token doesn't say whether the app of the relay has an admin role in this directory, so the relay doesn't know it."

	adminsUnread  = "Not known, because the relay can't read Microsoft's token."
	adminsMissing = "Not known, because Microsoft's token says nothing about admin roles."
	adminsNone    = "Microsoft's token names none. That doesn't prove that there is none."
)

// lack says that the token names not all of these permissions. When nobody can read it, nobody knows that.
func (r *rights) lack(names ...string) bool {
	return !r.unread && slices.ContainsFunc(names, func(name string) bool { return !slices.Contains(r.has, name) })
}

// lacks is lack for all that an answer to this path can hold. Without User.Read.All, people come without their names.
func lacks(r *rights, path string) bool {
	switch {
	case path == usersPath:
		return r.lack("User.Read.All")
	case path == groupsPath:
		return r.lack("GroupMember.Read.All")
	case strings.HasPrefix(path, groupsPath+"/"):
		return r.lack("GroupMember.Read.All", "User.Read.All")
	case strings.HasPrefix(path, rolesPath):
		return r.lack("RoleManagement.Read.Directory") // for the names, the relay asks the lists of users and groups
	}
	return false
}

// fewer says that one token names a part of the permissions of another one, and nothing else.
func fewer(one, than *rights) bool {
	return !than.unread && one.lack(than.has...) && !than.lack(one.has...)
}

// note stands in every answer about the directory.
func (r *rights) note() string {
	var all []string
	switch {
	case r == nil:
	case r.unread:
		all = append(all, noteUnread)
	default:
		if r.none {
			all = append(all, noteNone)
		}
		if r.admins == adminsMissing {
			all = append(all, noteNoAdmins)
		}
	}
	if len(all) == 0 {
		return ""
	}
	return strings.Join(append(all, "The relay itself only reads."), " ")
}

// readRights looks into the middle part of a token. Microsoft says that only Graph should read it, so this can stop
// working on any day, and the relay goes on without it. Nobody checks the signature, so nothing else is taken from there.
// The error says which rights are too many. What could be read counts for it, also in a token that is odd.
func readRights(ctx context.Context, token string) (*rights, error) {
	claims, odd := microsoft.Claims(ctx, token, "roles", "scp", "wids")
	if claims == nil {
		return &rights{unread: true, admins: adminsUnread}, nil
	}
	list := func(name string) (all []string, there, read bool) {
		read = true
		for _, text := range claims[name] {
			if string(text) == "null" {
				continue
			}
			var some []string
			var words string
			switch there = true; {
			case name == "scp" && json.Unmarshal(text, &words) == nil:
				some = strings.Fields(words)
			case json.Unmarshal(text, &some) != nil || name == "scp":
				read = false
				some = slices.DeleteFunc(some, func(one string) bool { return one == "" })
			}
			all = append(all, some...)
		}
		return all, there, read
	}
	roles, _, read := list("roles")
	scopes, _, readScopes := list("scp") // for what an app may do in the name of a person. This one has none, but a right is a right
	admins, there, readAdmins := list("wids")
	roles = append(roles, scopes...)
	read = read && readScopes
	r := &rights{has: roles, unread: !read || !readAdmins, none: read && len(roles) == 0, admins: adminsNone}
	switch {
	case odd:
		r = &rights{unread: true, admins: adminsUnread}
	case !readAdmins:
		r.admins = adminsUnread
	case !there:
		r.admins = adminsMissing
	}
	var take []string
	revoke := ""
	if tooMany := slices.DeleteFunc(slices.Clone(roles), func(role string) bool { return role == unused || slices.Contains(needed, role) }); len(tooMany) > 0 {
		take = append(take, "the permissions "+shown(tooMany))
		revoke = ` To take away a permission, choose "Revoke admin consent" there and then "Remove permission".`
	}
	if tooHigh := slices.DeleteFunc(admins, func(role string) bool { return strings.EqualFold(role, noAdminRole) }); len(tooHigh) > 0 {
		take = append(take, adminRoles(tooHigh)...)
	}
	if len(take) > 0 {
		return nil, fmt.Errorf("the app of the relay has more rights than the relay needs, so the relay doesn't use this directory. In Microsoft's portal, take away from the app %s. It needs only %s.%s The relay looks again when somebody asks, but not before 5 minutes are over, or when it starts again",
			strings.Join(take, " and "), strings.Join(needed, ", "), revoke)
	}
	return r, nil
}

// adminRoles names the built-in roles with these IDs, and shows the IDs of the others.
func adminRoles(ids []string) (take []string) {
	var named, others []string
	for _, id := range ids {
		if name := builtIn[strings.ToLower(id)]; name == "" {
			others = append(others, id)
		} else if one := name + " (" + strings.ToLower(id) + ")"; !slices.Contains(named, one) {
			named = append(named, one)
		}
	}
	if more := len(named) - mostNames; more > 0 {
		named[mostNames-1] += fmt.Sprintf(" (and %d more)", more)
		named = named[:mostNames]
	}
	if len(named) > 0 {
		take = append(take, "the admin roles "+strings.Join(named, ", "))
	}
	if len(others) > 0 {
		take = append(take, "the admin roles with the IDs "+shown(others))
	}
	return take
}

// mostNames is how many names stand in an error, and nameRE is the form of one that may.
const mostNames = 5

var nameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$`)

// shown lists names from a token. They come from outside, so only what looks like a name is there.
func shown(names []string) string {
	var out []string
	left := 0
	for _, name := range names {
		if len(out) == mostNames || !nameRE.MatchString(name) { // first, because the guard needs long for a long text
			left++
			continue
		}
		if clean, _ := guard.Line(name); clean != name { // it has another text for a secret and for an order to an AI
			left++
			continue
		}
		out = append(out, name)
	}
	text := strings.Join(out, ", ")
	switch {
	case left > 0 && text != "":
		text += fmt.Sprintf(" (and %d more)", left)
	case left > 0:
		text = fmt.Sprintf("(%d, with names that the relay doesn't show)", left)
	}
	return text
}

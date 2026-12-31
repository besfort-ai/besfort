// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package entra

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/besfort-ai/besfort/internal/devicejson"
	"github.com/besfort-ai/besfort/internal/guard"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

// UserArgs filter the users. All filters apply together.
type UserArgs struct {
	PageArgs
	Search   string `json:"search,omitempty" jsonschema:"Only users with this text in the display name or the sign-in name, upper or lower case. A name that the relay hides can't be found."`
	Disabled *bool  `json:"disabled,omitempty" jsonschema:"true: only disabled users. false: only enabled ones."`
	Guests   *bool  `json:"guests,omitempty" jsonschema:"true: only guests. false: only members."`
}

// GroupArgs filter the groups.
type GroupArgs struct {
	PageArgs
	Search string `json:"search,omitempty" jsonschema:"Only groups with this text in the name, upper or lower case. A name that the relay hides can't be found."`
}

// MemberArgs name one group.
type MemberArgs struct {
	PageArgs
	Group string `json:"group" jsonschema:"Name or ID of the group, as list_entra_groups gives it."`
}

// User is an account of the directory. Every text that isn't about its name can be "not known".
type User struct {
	ID         string `json:"id"`
	Name       string `json:"display_name,omitempty"`
	SignInName string `json:"sign_in_name,omitempty"`
	Enabled    string `json:"enabled"`
	Kind       string `json:"kind"`
	Created    string `json:"created"`
	PwdLastSet string `json:"pwd_last_set"`
	FromDomain string `json:"from_domain"`
	Invitation string `json:"invitation,omitempty"` // only of guests
}

// Group is one group, without its members.
type Group struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Kind        string `json:"kind"`
	AdminRoles  string `json:"may_have_admin_roles"`
	ByRule      string `json:"members_by_rule"`
	Hidden      string `json:"members_hidden"`
	FromDomain  string `json:"from_domain"`
}

// Member is somebody or something in a group.
type Member struct {
	ID         string `json:"id"`
	Kind       string `json:"kind"`
	Group      string `json:"name,omitempty"` // of a group
	Name       string `json:"display_name,omitempty"`
	SignInName string `json:"sign_in_name,omitempty"`
	NoName     bool   `json:"name_not_readable,omitempty"`
	Enabled    string `json:"enabled,omitempty"` // of a user, and Guest too
	Guest      string `json:"guest,omitempty"`
	// Through are the groups in between, from the outside to the inside.
	Through []string `json:"through,omitempty"`
}

// account is a user, or a member of a group, as Microsoft sends it.
type account struct {
	ID         string `json:"id"`
	Type       string `json:"@odata.type"` // only of a member
	Name       string `json:"displayName"`
	SignInName string `json:"userPrincipalName"`
	Enabled    *bool  `json:"accountEnabled"`
	Kind       string `json:"userType"`
	Created    string `json:"createdDateTime"`
	PwdLastSet string `json:"lastPasswordChangeDateTime"`
	Invitation string `json:"externalUserState"`
	// FromDomain is null or false when no domain keeps the account up to date. The guide says so.
	FromDomain json.RawMessage `json:"onPremisesSyncEnabled"`
}

func (a account) id() string { return a.ID }

// guest is nil when nobody knows it.
func (a account) guest() *bool {
	guest := a.Kind == "Guest"
	if !guest && a.Kind != "Member" {
		return nil
	}
	return &guest
}

func (a account) user() User {
	u := User{
		ID: a.ID, Name: a.Name, SignInName: a.SignInName, Enabled: yesNo(a.Enabled), Created: date(a.Created), PwdLastSet: date(a.PwdLastSet),
		FromDomain: cmp.Or(map[string]string{"true": "yes", "false": "no", "null": "no"}[string(a.FromDomain)], notKnown),
		Kind:       map[string]string{"yes": "guest", "no": "member"}[yesNo(a.guest())],
	}
	u.Kind = cmp.Or(u.Kind, notKnown)
	if a.Invitation != "" || u.Kind == "guest" {
		u.Invitation = cmp.Or(map[string]string{"Accepted": "accepted", "PendingAcceptance": "not accepted yet"}[a.Invitation], notKnown)
	}
	return u
}

// group is one as Microsoft sends it.
type group struct {
	ID          string   `json:"id"`
	Name        string   `json:"displayName"`
	Description string   `json:"description"`
	Types       []string `json:"groupTypes"` // nil when Microsoft didn't send it
	Security    *bool    `json:"securityEnabled"`
	Mail        *bool    `json:"mailEnabled"`
	AdminRoles  *bool    `json:"isAssignableToRole"`
	Visibility  string   `json:"visibility"`
	// FromDomain is null when the group never came from a domain. The guide says so.
	FromDomain json.RawMessage `json:"onPremisesSyncEnabled"`
}

func (g group) id() string { return g.ID }

func (g group) hides() string {
	return cmp.Or(map[string]string{"HiddenMembership": "yes", "Private": "no", "Public": "no"}[g.Visibility], notKnown)
}

func (g group) shown() Group {
	out := Group{ID: g.ID, Name: g.Name, Description: guard.Description(g.Description), Kind: notKnown, AdminRoles: yesNo(g.AdminRoles), ByRule: notKnown, Hidden: g.hides()}
	if g.Types != nil {
		byRule := slices.Contains(g.Types, "DynamicMembership")
		out.ByRule = yesNo(&byRule)
		switch security, mail := yesNo(g.Security), yesNo(g.Mail); {
		case slices.Contains(g.Types, "Unified"):
			out.Kind = "Microsoft 365"
		case security == "yes" && mail == "yes":
			out.Kind = "security and mail"
		case security == "no" && mail == "no":
			out.Kind = "other"
		case security == "yes" && mail == "no":
			out.Kind = "security"
		case security == "no" && mail == "yes":
			out.Kind = "mail"
		}
	}
	out.FromDomain = cmp.Or(map[string]string{"true": "yes", "false": "not any more", "null": "no"}[string(g.FromDomain)], notKnown)
	return out
}

func (c *Client) users(ctx context.Context, a UserArgs) (*Page[User], error) {
	q := &question{c: c}
	all, err := list[account](ctx, q, usersPath, userFields)
	if err != nil {
		return nil, err
	}
	if a.Search != "" {
		all = slices.DeleteFunc(all, func(u account) bool { return !c.finds(ctx, a.Search, u.Name, u.SignInName) })
	}
	missing := unknown{}
	all = slices.DeleteFunc(all, func(one account) bool {
		u := one.user()
		for field, value := range map[string]string{"display_name": cmp.Or(u.Name, notKnown), "sign_in_name": cmp.Or(u.SignInName, notKnown), "enabled": u.Enabled, "kind": u.Kind, "created": u.Created, "pwd_last_set": u.PwdLastSet, "from_domain": u.FromDomain, "invitation": u.Invitation} {
			missing.look(field, value)
		}
		return a.Disabled != nil && (one.Enabled == nil || *a.Disabled == *one.Enabled) || a.Guests != nil && (one.guest() == nil || *a.Guests != *one.guest())
	})
	notes := missing.note()
	if len(notes) > 0 && (a.Disabled != nil || a.Guests != nil) {
		notes = append(notes, "The filters disabled and guests leave out the accounts where that is not known, and these numbers count them.")
	}
	if len(all) == 0 {
		notes = append(notes, "No user fits. That doesn't prove that there is none: the name can be written in another way, and a new account or a change can take some minutes to show.")
	}
	notes = append(notes, c.aboutSearch(ctx, a.Search, true)...)
	all = sorted(all, func(u account) string { return c.order(ctx, cmp.Or(u.Name, u.SignInName)) })
	users := make([]User, len(all))
	for i, one := range all {
		users[i] = one.user()
	}
	return page(q, users, a.PageArgs, notes), nil
}

// aboutSearch is what an answer to a search says, whatever it found. people: it looked at their names.
func (c *Client) aboutSearch(ctx context.Context, search string, people bool) (notes []string) {
	if search == "" {
		return nil
	}
	notes = append(notes, hiddenName)
	if people && c.hide != nil {
		notes[0] += standIns
	}
	if guard.HideIn(ctx, c.hide).Unknown(search) {
		notes = append(notes, oldStandIn)
	}
	return notes
}

func (c *Client) groups(ctx context.Context, a GroupArgs) (*Page[Group], error) {
	q := &question{c: c}
	all, err := list[group](ctx, q, groupsPath, groupFields)
	if err != nil {
		return nil, err
	}
	if a.Search != "" {
		all = slices.DeleteFunc(all, func(g group) bool {
			name, ok := c.shown(ctx, g.Name)
			return !ok || !c.has(ctx, strings.ToLower(name), strings.ToLower(a.Search))
		})
	}
	missing := unknown{}
	groups := make([]Group, len(all))
	for i, one := range sorted(all, func(g group) string { return c.groupOrder(ctx, g.Name) }) {
		g := one.shown()
		for field, value := range map[string]string{"kind": g.Kind, "may_have_admin_roles": g.AdminRoles, "members_by_rule": g.ByRule, "members_hidden": g.Hidden, "from_domain": g.FromDomain} {
			missing.look(field, value)
		}
		groups[i] = g
	}
	notes := missing.note()
	if len(all) == 0 {
		notes = append(notes, "No group fits. That doesn't prove that there is none: the name can be written in another way, and a new group or a change can take some minutes to show.")
	}
	return page(q, groups, a.PageArgs, append(notes, c.aboutSearch(ctx, a.Search, false)...)), nil
}

func (c *Client) groupOrder(ctx context.Context, name string) string {
	name, _ = c.shown(ctx, name)
	return strings.ToLower(name)
}

// mostGroups is into how many groups the relay looks for one question, on all levels. Each one is a question to Microsoft.
const mostGroups = 200

// appsMissing is for each list of members.
const appsMissing = "This list can leave out apps (service principals). So an app can be a member and be missing here."

// justGiven stands behind a permission that a name needs.
const justGiven = "If somebody has just given the permission, wait a few minutes and ask again."

// membersLate is for each list of members, and for everybody who has a role through a group.
const membersLate = "A change of the last minutes may not show here yet: somebody who was just added can be missing, and somebody who was just taken out can still be here."

func (c *Client) members(ctx context.Context, a MemberArgs) (*Page[Member], error) {
	q := &question{c: c}
	groups, err := list[group](ctx, q, groupsPath, groupFields)
	if err != nil {
		return nil, err
	}
	same := slices.DeleteFunc(slices.Clone(groups), func(g group) bool { return !strings.EqualFold(g.ID, a.Group) })
	if len(same) == 0 {
		same = slices.DeleteFunc(slices.Clone(groups), func(g group) bool {
			name, ok := c.shown(ctx, g.Name)
			return !ok || !strings.EqualFold(name, a.Group)
		})
	}
	if len(same) != 1 {
		// The name itself is not here, because an error is no place for it.
		text := fmt.Sprintf("%d groups have this name. Look them up with list_entra_groups and pass the id of the right one", len(same))
		if len(same) == 0 {
			text = "no group has this name or ID. That doesn't prove that there is none: a new group can take some minutes to show. Look it up with list_entra_groups. " + strings.Join(c.aboutSearch(ctx, a.Group, false), " ")
		}
		return nil, fmt.Errorf("entra %s: %s", c.name, text)
	}
	all, notes, err := q.walk(ctx, same[0], groups)
	if err != nil {
		return nil, err
	}
	top := same[0].shown()
	if len(all) == 0 {
		notes = append([]string{"Microsoft names no member. That doesn't prove that the group is empty."}, notes...)
	}
	if top.Hidden == "yes" {
		notes = append([]string{"This group hides its members, and the relay doesn't ask for the permission to see them. So an empty or a short list proves nothing."}, notes...)
	}
	all = sorted(all, func(m Member) string { return c.memberOrder(ctx, m) })
	out := page(q, all, a.PageArgs, notes)
	out.Group = &top
	return out, nil
}

func (c *Client) memberOrder(ctx context.Context, m Member) string {
	switch {
	case m.NoName:
		return "\U0010FFFF" // behind all names
	case m.Kind == kindGroup:
		return c.groupOrder(ctx, m.Group)
	}
	return c.order(ctx, cmp.Or(m.Name, m.SignInName))
}

const kindGroup = "group"

// kinds are the names of Microsoft for what can be in a group.
var kinds = map[string]string{
	"#microsoft.graph.user": "user", "#microsoft.graph.group": kindGroup, "#microsoft.graph.device": "device",
	"#microsoft.graph.servicePrincipal": "app", "#microsoft.graph.orgContact": "contact",
}

// walk finds everybody in a group through all levels, each member once with its shortest way.
func (q *question) walk(ctx context.Context, top group, groups []group) (all []Member, notes []string, err error) {
	type step struct {
		group   group
		through []string
	}
	known := byID(groups)
	seen, next := map[string]bool{strings.ToLower(top.ID): true}, []step{{group: top}}
	missing, noName, hidden, unsure, odd := unknown{}, map[string]int{}, 0, 0, 0
	for n := 0; len(next) > 0; n++ {
		at := next[0]
		next = next[1:]
		path := groupsPath + "/" + at.group.ID + "/members"
		switch {
		case n == mostGroups:
			return nil, nil, q.incomplete(groupsPath, "this group has more than %d groups inside, the most the relay looks into", mostGroups-1)
		case q.inside.full(at.group.ID):
			return nil, nil, q.incomplete(groupsPath, "the groups with an admin role, with the groups inside, are more than %d, the most the relay looks into. Ask for one role", mostGroups)
		case !guidRE.MatchString(at.group.ID):
			return nil, nil, q.incomplete(groupsPath, "the ID of a group has another form than Microsoft's")
		case at.group.hides() == notKnown:
			unsure++
		case n > 0 && at.group.hides() == "yes":
			hidden++
		}
		found, err := q.membersOf(ctx, at.group.ID, path, known)
		if err != nil {
			return nil, nil, err
		}
		for _, one := range found {
			id := strings.ToLower(one.ID)
			if seen[id] {
				continue
			}
			if len(all) == devicejson.MostEntries {
				return nil, nil, q.incomplete(path, "the group has more than %d members, %s", devicejson.MostEntries, devicejson.TheMost)
			}
			seen[id] = true
			m := Member{ID: one.ID, Kind: cmp.Or(kinds[one.Type], "other"), Name: one.Name, SignInName: one.SignInName, Through: at.through}
			g, isGroup := known[id]
			switch {
			case isGroup || m.Kind == kindGroup:
				g.ID = one.ID
				m.Kind, m.Name, m.SignInName, m.Group = kindGroup, "", "", cmp.Or(one.Name, g.Name)
				next = append(next, step{g, append(slices.Clone(at.through), cmp.Or(m.Group, m.ID))})
			case m.Kind == "user" || one.SignInName != "":
				m.Kind, m.Enabled, m.Guest = "user", yesNo(one.Enabled), yesNo(one.guest())
				missing.look("enabled", m.Enabled)
				missing.look("guest", m.Guest)
			}
			if m.Kind == "other" {
				odd++
			}
			if m.NoName = m.Group+m.Name+m.SignInName == ""; m.NoName {
				noName[m.Kind]++
			}
			all = append(all, m)
		}
	}
	if len(noName) > 0 {
		notes = append(notes, "Members whose names this app may not read: "+counted(noName)+". They have name_not_readable. The names of users need the permission User.Read.All, and the relay doesn't ask for the names of devices, apps and contacts. "+justGiven)
	}
	if odd > 0 {
		notes = append(notes, fmt.Sprintf("Members of a kind that the relay doesn't know: %d. One of them can be a new group, and then the people in it are missing here.", odd))
	}
	if hidden > 0 {
		notes = append(notes, fmt.Sprintf("Groups inside that hide their members: %d. The relay doesn't ask for the permission to see them, so somebody can be missing here.", hidden))
	}
	if unsure > 0 {
		notes = append(notes, fmt.Sprintf("Groups of which Microsoft doesn't say whether they hide their members: %d. If one does, somebody can be missing here.", unsure))
	}
	return all, append(append(notes, missing.note()...), membersLate, appsMissing), nil
}

// byID are the groups by their ID in lower case.
func byID(groups []group) map[string]group {
	known := map[string]group{}
	for _, g := range groups {
		g.Name = named(g.Name)
		known[strings.ToLower(g.ID)] = g
	}
	return known
}

// membersOf reads who is in a group itself. For the admin roles, it asks only once for each group.
func (q *question) membersOf(ctx context.Context, group, path string, known map[string]group) ([]account, error) {
	id := strings.ToLower(group)
	if q.inside != nil && q.inside.read[id] {
		return q.inside.members[id], nil
	}
	found, err := list[account](ctx, q, path, memberFields)
	for i, one := range found {
		found[i].Name, found[i].SignInName = named(one.Name), named(one.SignInName)
	}
	if no := refused(err); q.inside != nil && (err == nil || no != 0) { // whoever is known has a role, also when one group is closed
		q.inside.add(id, found, no, known)
		return found, nil
	}
	return found, err
}

// named is a name as Microsoft sends it, or nothing when nobody can see one there.
func named(name string) string {
	if strings.TrimSpace(guard.Visible(name)) == "" {
		return ""
	}
	return name
}

// counted names how many there are of each kind.
func counted(kinds map[string]int) string {
	var each []string
	for _, kind := range slices.Sorted(maps.Keys(kinds)) {
		each = append(each, plural(kinds[kind], kind))
	}
	return strings.Join(each, ", ")
}

// plural is "1 device" or "2 devices".
func plural(n int, kind string) string {
	if n == 1 || kind == "other" {
		return fmt.Sprintf("%d %s", n, kind)
	}
	return fmt.Sprintf("%d %ss", n, kind)
}

const forEntra = "Works for Microsoft Entra ID. "

// people are the tools about users and groups.
func (c *Connector) people() []*sdk.Tool {
	return []*sdk.Tool{
		sdk.MustTool("list_entra_users", "List Microsoft Entra users",
			forEntra+"Lists the users of the directory behind Microsoft 365, sorted by name, or by ID when the relay hides the names, in pages: total counts all matches, and more says whether another page follows. Use it to find an account, or for who is disabled or a guest. "+
				"kind is member or guest. created is when the account came into this directory. For an account from the office's own domain, that can be long after it was made there, so never call it the age of the account. pwd_last_set is the last change of the password, or when it was first set. from_domain says whether the office's own domain keeps the account up to date now. invitation is there for guests. "+
				"\"not known\" means that the relay got no value or one that it doesn't know, so never read it as no. "+
				"The last sign-in is not here: the relay doesn't ask Microsoft for it. So never say from this list that nobody uses an account. "+
				"When no user is found, that doesn't prove that there is none.",
			sdk.Read, func(ctx context.Context, a UserArgs) (any, error) {
				cl, err := c.ready(ctx, a.PageArgs)
				if err != nil {
					return nil, err
				}
				return cl.users(ctx, a)
			}),
		sdk.MustTool("list_entra_groups", "List Microsoft Entra groups",
			forEntra+"Lists the groups of the directory behind Microsoft 365 with name, description and kind (security, Microsoft 365, mail), sorted by name, in pages. "+
				"may_have_admin_roles: the group can carry admin roles. That doesn't say that it has one. members_by_rule: a rule decides who is in it, and nobody adds members by hand. "+
				"members_hidden: the relay can't see who is in it. from_domain: the group comes from the office's own domain. \"not known\" is not a no. "+
				"Groups of Exchange whose members a rule finds (dynamic distribution groups) are missing. Use get_entra_group_members to see who is in one.",
			sdk.Read, func(ctx context.Context, a GroupArgs) (any, error) {
				cl, err := c.ready(ctx, a.PageArgs)
				if err != nil {
					return nil, err
				}
				return cl.groups(ctx, a)
			}),
		sdk.MustTool("get_entra_group_members", "Members of a Microsoft Entra group",
			forEntra+"Lists everybody in a group, also through other groups, in pages. through names the groups in between; without it the member is in the group itself. Each member appears once. "+
				"With name_not_readable, the app of the relay may not read the name, for example of a device. Always tell the user what stands in notes about members that are missing or hidden. "+
				"A change of the last minutes may not show yet, in both directions. Apps can be missing, and an empty list doesn't prove that nobody is in the group.",
			sdk.Read, func(ctx context.Context, a MemberArgs) (any, error) {
				if strings.TrimSpace(a.Group) == "" {
					return nil, &sdk.ArgError{Err: errors.New("group must not be empty")}
				}
				cl, err := c.ready(ctx, a.PageArgs)
				if err != nil {
					return nil, err
				}
				return cl.members(ctx, a)
			}),
	}
}

// ready checks the arguments before anybody is asked.
func (c *Connector) ready(ctx context.Context, a PageArgs) (*Client, error) {
	if a.Offset < 0 || a.Limit < 0 {
		return nil, &sdk.ArgError{Err: errors.New("offset and limit must not be negative")}
	}
	return c.client(ctx, a.Device)
}

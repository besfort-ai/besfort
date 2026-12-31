// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package entra

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/besfort-ai/besfort/internal/devicejson"
	"github.com/besfort-ai/besfort/internal/microsoft"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

// AdminArgs filter the admin roles. Both filters apply together.
type AdminArgs struct {
	PageArgs
	Role   string `json:"role,omitempty" jsonschema:"Only roles with this text in the name, upper or lower case, or the role_id of one role. A name that the relay hides can't be found."`
	Search string `json:"search,omitempty" jsonschema:"Only people and groups with this text in the display name or the sign-in name, upper or lower case. An app can be here without a name, because the relay has no permission for the names of apps. A search can't find that one, and notes say how many entries have no name. A name that the relay hides can't be found."`
}

// Admin is one role that somebody or something has, or may switch on. Every text about it can be "not known".
type Admin struct {
	Role       string `json:"role"`
	RoleID     string `json:"role_id"`
	Privileged string `json:"privileged"`
	OwnRole    string `json:"own_role"`
	Holds      string `json:"holds"`
	AppliesTo  string `json:"applies_to"`
	Part       string `json:"part,omitempty"` // of the directory, as Microsoft writes it
	Member
	Members string `json:"members,omitempty"` // of a group
}

// The texts for Holds, AppliesTo, and for what an answer has.
const (
	active, eligible = "active", "eligible"
	wholeDirectory   = "the whole directory"
	partOf           = "only a part of the directory"
	inThisList       = "in this list"
	notAllHere       = "not all in this list, because of the search"
)

// role is one as Microsoft sends it.
type role struct {
	ID         string `json:"id"`
	Name       string `json:"displayName"`
	Privileged *bool  `json:"isPrivileged"`
	BuiltIn    *bool  `json:"isBuiltIn"`
}

func (r role) id() string { return r.ID }

// assignment says who has a role, or may switch it on.
type assignment struct {
	ID         string  `json:"id"`
	Principal  string  `json:"principalId"`
	Role       string  `json:"roleDefinitionId"`
	Directory  string  `json:"directoryScopeId"`
	App        string  `json:"appScopeId"`
	MemberType string  `json:"memberType"` // only of one that somebody may switch on
	Who        account `json:"principal"`
	holds      string
}

// id is written in another way, because upper and lower case count in these.
func (a assignment) id() string { return fmt.Sprintf("%x", a.ID) }

// where says for what the role counts. Only what Microsoft's guide names is the whole directory.
func (a assignment) where() (to, part string) {
	ofApp := a.App != "" && a.App != "/"
	unit, isUnit := strings.CutPrefix(a.Directory, "/administrativeUnits/")
	switch {
	case ofApp && (a.Directory == "" || a.Directory == "/"):
		return partOf + ": what one app names", a.App
	case a.Directory == "":
		return notKnown, ""
	case a.Directory == "/":
		return wholeDirectory, ""
	case isUnit && guidRE.MatchString(unit):
		to = "who and what is in one administrative unit"
	case strings.HasPrefix(a.Directory, "/") && guidRE.MatchString(a.Directory[1:]):
		to = "one object, such as an app or a group"
	case !ofApp:
		return partOf, a.Directory
	default:
		to = "something that the relay doesn't know"
	}
	if ofApp { // the guide names only one of the two at a time
		return partOf + ": what one app names, and also " + to, a.App + " and " + a.Directory
	}
	return partOf + ": " + to, a.Directory
}

// indirect reports whether Microsoft doesn't say that this was given directly. Only the list of eligible roles can tell.
func (a assignment) indirect() bool { return a.holds == eligible && a.MemberType != "Direct" }

// order is everything that an answer shows of it, and not the ID, which Microsoft chooses.
func (a assignment) order(known map[string]group) string {
	id := strings.ToLower(cmp.Or(a.Principal, a.Who.ID))
	_, isGroup := known[id]
	return strings.Join([]string{fmt.Sprint(a.indirect(), !isGroup && kinds[a.Who.Type] != kindGroup), strings.ToLower(a.Role), id, a.Directory, a.App, a.holds, a.MemberType, a.Who.Type, a.Who.Name, a.Who.SignInName}, "\x00")
}

// inside is what the relay saw in the groups with a role and the groups inside, by their ID in lower case.
type inside struct {
	read    map[string]bool      // or tried: Microsoft can also refuse
	members map[string][]account // who is in the group itself
	groups  map[string][]string  // the IDs of the groups among them
	refused map[string]bool
	gone    map[string]bool     // the refused ones that this directory doesn't have
	odd     map[string]bool     // somebody or something of an unknown kind is in it, which can be a new group
	outer   map[string][]string // the groups around a group. around fills it
	code    int                 // with which Microsoft refused one, the smallest
	closed  map[string]bool     // the relay can't see who is in it. everybody fills it
	unsure  map[string]bool     // it isn't known whether it hides its members. everybody fills it, too
}

func newInside() *inside {
	return &inside{read: map[string]bool{}, members: map[string][]account{}, groups: map[string][]string{}, refused: map[string]bool{}, gone: map[string]bool{}, odd: map[string]bool{}, closed: map[string]bool{}, unsure: map[string]bool{}}
}

// full reports whether the relay may not look into one more group.
func (i *inside) full(group string) bool {
	return i != nil && len(i.read) >= mostGroups && !i.read[strings.ToLower(group)]
}

func (i *inside) add(id string, found []account, code int, known map[string]group) {
	i.read[id], i.members[id] = true, found
	if code != 0 {
		i.refused[id] = true
	}
	if _, here := known[id]; code == http.StatusNotFound && !here {
		i.gone[id] = true
	} else if code != 0 {
		i.code = min(cmp.Or(i.code, code), code)
	}
	for _, one := range found {
		member := strings.ToLower(one.ID)
		if _, isGroup := known[member]; isGroup || kinds[one.Type] == kindGroup {
			i.groups[id] = append(i.groups[id], member)
		} else if kinds[one.Type] == "" && one.SignInName == "" {
			i.odd[id] = true
		}
	}
}

// incomplete finds the groups in this list with somebody inside, through any number of groups, who doesn't stand in the
// list for the same role, part and way to hold it. bad are the groups that are never complete. Whether the relay looked into
// a group for another role doesn't count here. It looks at each group once for each scope.
func (i *inside) incomplete(ctx context.Context, all []Admin, bad map[string]bool) (at []int, err error) {
	if i.outer == nil { // it comes after the last add
		i.outer = map[string][]string{}
		for id, groups := range i.groups {
			for _, one := range groups {
				i.outer[one] = append(i.outer[one], id)
			}
		}
	}
	here := map[string]map[string][]int{} // where each ID stands, by scope
	for n, one := range all {
		scope, id := one.scope(), strings.ToLower(one.ID)
		if here[scope] == nil {
			here[scope] = map[string][]int{}
		}
		here[scope][id] = append(here[scope][id], n)
	}
	for _, in := range here {
		missing, next := map[string]bool{}, []string{}
		for id := range in {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if bad[id] || slices.ContainsFunc(i.members[id], func(one account) bool { return in[strings.ToLower(one.ID)] == nil }) {
				missing[id] = true
				next = append(next, id)
			}
		}
		for ; len(next) > 0; next = next[1:] {
			for _, id := range i.outer[next[0]] {
				if !missing[id] && in[id] != nil {
					missing[id] = true
					next = append(next, id)
				}
			}
		}
		for id := range missing {
			for _, n := range in[id] {
				if all[n].Kind == kindGroup {
					at = append(at, n)
				}
			}
		}
	}
	return at, nil
}

// scope is the role, for what it counts, and how somebody has it.
func (a Admin) scope() string {
	return strings.ToLower(strings.Join([]string{a.RoleID, a.AppliesTo, a.Part, a.Holds}, "\x00"))
}

// mostMissing is how many roles the relay asks for one by one.
const mostMissing = 20

// withMissing adds the roles that somebody has and that don't stand in the list of roles. It asks for each by its ID. What
// doesn't come stays unknown.
func (q *question) withMissing(ctx context.Context, defined []role, given []assignment) ([]role, error) {
	seen := map[string]bool{}
	for _, one := range defined {
		seen[strings.ToLower(one.ID)] = true
	}
	asked := 0
	for _, one := range given {
		id := strings.ToLower(one.Role)
		if seen[id] || !guidRE.MatchString(id) {
			continue
		}
		if asked++; asked > mostMissing {
			break
		}
		seen[id] = true
		var found role
		path := rolesPath + "roleDefinitions/" + id
		size, _, err := q.c.Get(ctx, path, url.Values{}, maxList, &found)
		if q.read += size; q.read > maxList {
			return nil, q.incomplete(path, "all of it is larger than %d MB, %s", maxList>>20, devicejson.TheMost)
		}
		switch {
		case refused(err) != 0:
		case err != nil:
			return nil, err
		case strings.EqualFold(found.ID, id):
			defined = append(defined, found)
		}
	}
	return defined, nil
}

// roleLists are what the directory has about the admin roles.
type roleLists struct {
	defined  []role
	given    []assignment
	eligible int // how many of them somebody may only switch on
	refused  int // the code with which the list of these was refused, or 0
}

// given reads the three lists about the admin roles, and each role that is missing in the first one.
func (q *question) given(ctx context.Context) (*roleLists, error) {
	defined, err := listWith[role](ctx, q, rolesPath+"roleDefinitions", url.Values{})
	if err != nil {
		return nil, err
	}
	given, err := listWith[assignment](ctx, q, rolesPath+"roleAssignments", url.Values{"$expand": {"principal"}})
	if err != nil {
		return nil, err
	}
	for i := range given {
		given[i].holds = active
	}
	possible, err := listWith[assignment](ctx, q, rolesPath+"roleEligibilityScheduleInstances", url.Values{"$expand": {"principal"}})
	code := refused(err)
	if err != nil && code == 0 {
		return nil, err
	}
	for _, one := range possible {
		one.holds = eligible
		given = append(given, one)
	}
	if defined, err = q.withMissing(ctx, defined, given); err != nil {
		return nil, err
	}

	inList := map[string]bool{}
	for i, r := range defined {
		id := strings.ToLower(r.ID)
		inList[id] = true
		defined[i].Name = cmp.Or(named(r.Name), builtIn[id])
	}
	for _, one := range given { // a role without an entry can still have a name
		if id := strings.ToLower(one.Role); !inList[id] && builtIn[id] != "" {
			inList[id] = true
			defined = append(defined, role{ID: one.Role, Name: builtIn[id]})
		}
	}

	return &roleLists{defined, given, len(possible), code}, nil
}

// byID are the roles by their ID in lower case.
func (l *roleLists) byID() map[string]role {
	roles := map[string]role{}
	for _, r := range l.defined {
		roles[strings.ToLower(r.ID)] = r
	}
	return roles
}

// eligibleNote says what is not known about who may switch on a role.
func (l *roleLists) eligibleNote() string {
	switch {
	case l.refused != 0:
		return fmt.Sprintf("Who may switch on a role for a time (eligible, in Privileged Identity Management) is not known, so never say that nobody can: Microsoft refused that list with HTTP %d. The app of the relay can lack the permission RoleManagement.Read.Directory, or the directory doesn't offer this list.", l.refused)
	case l.eligible == 0:
		return "Microsoft names nobody who may switch on a role for a time (eligible). That is no proof that nobody can."
	}
	return ""
}

func (c *Client) admins(ctx context.Context, a AdminArgs) (*Page[Admin], error) {
	q := &question{c: c, inside: newInside()}
	lists, err := q.given(ctx)
	if err != nil {
		return nil, err
	}
	defined, given, code := lists.defined, lists.given, lists.refused

	roles, fits := lists.byID(), map[string]bool{}
	allShown := true // the name of each role, as it is
	for _, r := range roles {
		name, ok := c.shown(ctx, r.Name)
		allShown = allShown && ok && name != "" && name == r.Name
		fits[strings.ToLower(r.ID)] = ok && c.has(ctx, strings.ToLower(name), strings.ToLower(a.Role))
	}
	noRole := 0
	if a.Role != "" {
		given = slices.DeleteFunc(given, func(one assignment) bool {
			if fits[strings.ToLower(one.Role)] || strings.EqualFold(one.Role, a.Role) {
				return false
			}
			// Who asks with an ID needs no name.
			if roles[strings.ToLower(one.Role)].Name == "" && (one.Role == "" || !guidRE.MatchString(a.Role)) {
				noRole++
			}
			return true
		})
	}
	all, notes, err := q.everybody(ctx, given, roles)
	if err != nil {
		return nil, err
	}
	if note := lists.eligibleNote(); code != 0 {
		notes = append([]string{note}, notes...)
	} else if note != "" {
		notes = append(notes, note)
	}
	if noRole > 0 {
		notes = append(notes, fmt.Sprintf("Left out by the filter role, because the name of their role is not known: %d. Each of them can be one that you look for. Ask without role to see them.", noRole))
	}
	if a.Search != "" {
		notes = append(notes, notSearched(all)...)
		all = slices.DeleteFunc(all, func(one Admin) bool {
			if one.Kind == kindGroup {
				name, ok := c.shown(ctx, one.Group)
				return !ok || !c.has(ctx, strings.ToLower(name), strings.ToLower(a.Search))
			}
			return !c.finds(ctx, a.Search, one.Name, one.SignInName)
		})
		left, err := q.inside.incomplete(ctx, all, nil)
		if err != nil {
			return nil, fmt.Errorf("entra %s: %w", c.name, err)
		}
		for _, at := range left {
			if all[at].Members == inThisList {
				all[at].Members = notAllHere
			}
		}
		if len(left) > 0 {
			notes = append(notes, fmt.Sprintf("Entries of groups whose members are not all here: %d. The search left out the ones whose own name doesn't fit, and they have the role, too. To see them, ask without search, or ask get_entra_group_members for the group.", len(left)))
		}
	}
	var people []*Member
	for i := range all {
		if all[i].Kind == "user" {
			people = append(people, &all[i].Member)
		}
	}
	if err := q.complete(ctx, people); err != nil {
		return nil, err
	}
	notes = append(notes, about(all)...)
	if len(all) == 0 {
		notes = append(notes, "No admin fits. That doesn't prove that there is none: a name can be written in another way, and a change can take some minutes to show.")
	}
	if a.Role != "" && len(given) == 0 && !slices.Contains(slices.Collect(maps.Values(fits)), true) && !slices.ContainsFunc(defined, func(r role) bool { return strings.EqualFold(r.ID, a.Role) }) {
		if allShown && noRole == 0 {
			notes = append(notes, "No admin role of this directory has this text in its name. Leave out role to see the names.")
		} else {
			notes = append(notes, "The relay found no admin role with this text in its name. That doesn't prove that there is none, because it doesn't know or show the whole name of every role. Leave out role to see the names.")
		}
	}
	for _, note := range append(c.aboutSearch(ctx, a.Search, true), c.aboutSearch(ctx, a.Role, false)...) {
		if !slices.ContainsFunc(notes, func(other string) bool { return strings.HasPrefix(other, note) }) {
			notes = append(notes, note)
		}
	}
	all = sorted(all, func(one Admin) string {
		return strings.Join([]string{map[string]string{"yes": "0", notKnown: "1", "no": "2"}[one.Privileged], c.groupOrder(ctx, one.Role), one.RoleID, c.memberOrder(ctx, one.Member), one.ID, strings.Repeat("+", len(one.Through))}, "\x00")
	})
	out := page(q, all, a.PageArgs, notes)
	if out.Eligible = inThisList; code != 0 {
		out.Eligible = notKnown
	}
	return out, nil
}

// complete asks for the users once more when Microsoft didn't say with the roles whether somebody is a guest or switched off.
func (q *question) complete(ctx context.Context, people []*Member) error {
	missing := map[string][]*Member{} // by ID, because somebody can have several roles
	for _, m := range people {
		if m.Guest == notKnown || m.Enabled == notKnown {
			id := strings.ToLower(m.ID)
			missing[id] = append(missing[id], m)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	users, err := list[account](ctx, q, usersPath, userFields)
	if err != nil {
		if refused(err) != 0 || errors.Is(err, microsoft.ErrIncomplete) {
			return nil // what is missing stays "not known", and the answer says how often
		}
		return err
	}
	for _, u := range users {
		for _, m := range missing[strings.ToLower(u.ID)] {
			if m.Guest == notKnown {
				m.Guest = yesNo(u.guest())
			}
			if m.Enabled == notKnown {
				m.Enabled = yesNo(u.Enabled)
			}
		}
	}
	return nil
}

// everybody are all who have one of these roles, also through groups. The notes say whom the relay couldn't find.
func (q *question) everybody(ctx context.Context, given []assignment, roles map[string]role) (all []Admin, notes []string, err error) {
	var groups []group
	people := map[string][]Member{} // by ID
	code := 0                       // with which Microsoft refused the groups
	if slices.ContainsFunc(given, func(a assignment) bool { return a.Who.Type == "" || kinds[a.Who.Type] == kindGroup }) {
		if groups, err = list[group](ctx, q, groupsPath, groupFields); err != nil {
			if code = refused(err); code == 0 {
				return nil, nil, err
			}
		}
	}
	unreadable := code != 0
	known := byID(groups)
	// Microsoft can also name each member of a group that may switch on a role. The relay has most of them already, so
	// these come last. The rest makes the answer the same in whatever order Microsoft names them.
	slices.SortStableFunc(given, func(a, b assignment) int {
		return strings.Compare(a.order(known), b.order(known))
	})
	key := func(a Admin) string { return a.scope() + "\x00" + strings.ToLower(a.ID) }
	there, odd := map[string]bool{}, map[string]bool{} // through a group, and the IDs of an unknown kind
	add := func(a Admin) {
		there[key(a)] = there[key(a)] || len(a.Through) > 0
		if a.Kind == notKnown || a.Kind == "other" {
			odd[strings.ToLower(a.ID)] = true
		}
		all = append(all, a)
	}
	for _, one := range given {
		who := one.Who
		if who.ID != "" && one.Principal != "" && !strings.EqualFold(who.ID, one.Principal) || who.ID+one.Principal == "" {
			return nil, nil, q.incomplete(rolesPath+"roleAssignments", "it doesn't say clearly who has a role")
		}
		who.ID, who.Name, who.SignInName = cmp.Or(one.Principal, who.ID), named(who.Name), named(who.SignInName)
		id := strings.ToLower(who.ID)
		m := Member{ID: who.ID, Kind: cmp.Or(kinds[who.Type], "other"), Name: who.Name, SignInName: who.SignInName}
		g, isGroup := known[id]
		switch {
		case isGroup || m.Kind == kindGroup:
			g.ID = who.ID
			m = Member{ID: who.ID, Kind: kindGroup, Group: cmp.Or(who.Name, g.Name)}
		case m.Kind == "user" || who.SignInName != "":
			m.Kind, m.Enabled, m.Guest = "user", yesNo(who.Enabled), yesNo(who.guest())
		case who.Type == "":
			m.Kind = notKnown
		}
		m.NoName = m.Group+m.Name+m.SignInName == ""
		r := roles[strings.ToLower(one.Role)]
		entry := Admin{Role: cmp.Or(r.Name, notKnown), RoleID: cmp.Or(one.Role, notKnown), Privileged: yesNo(r.Privileged), OwnRole: notKnown, Holds: one.holds, Member: m}
		if r.Privileged == nil && privileged[strings.ToLower(one.Role)] {
			entry.Privileged = "yes"
		}
		if r.BuiltIn != nil {
			own := !*r.BuiltIn
			entry.OwnRole = yesNo(&own)
		}
		entry.AppliesTo, entry.Part = one.where()
		if one.indirect() {
			if there[key(entry)] {
				continue
			}
			entry.Through = []string{notKnown}
		}
		if m.Kind != kindGroup {
			add(entry)
			continue
		}
		if _, seen := people[id]; !seen {
			if people[id] = nil; !unreadable {
				if people[id], _, err = q.walk(ctx, g, groups); err != nil {
					return nil, nil, err
				}
			}
		}
		for _, m := range append([]Member{entry.Member}, people[id]...) {
			next := entry
			next.Member = m
			if m.ID != who.ID {
				next.Through = slices.Concat(entry.Through, []string{cmp.Or(entry.Group, who.ID)}, m.Through)
			}
			add(next)
		}
		if len(all) > devicejson.MostEntries {
			return nil, nil, q.incomplete(rolesPath+"roleAssignments", "the groups with an admin role have more than %d members together, %s. Ask for one role", devicejson.MostEntries, devicejson.TheMost)
		}
	}
	// closed are the groups of which the relay can't see the members, and unsure is how many can be.
	closed, unsure := map[string]bool{}, 0
	for id := range people {
		closed[id] = unreadable
	}
	for id := range q.inside.read {
		if closed[id] = q.inside.refused[id] || known[id].hides() == "yes"; !closed[id] && known[id].hides() == notKnown {
			unsure++
			q.inside.unsure[id] = true
		}
	}
	maps.DeleteFunc(closed, func(_ string, is bool) bool { return !is })
	maps.Copy(q.inside.closed, closed)
	bad := maps.Clone(closed) // the groups with somebody inside who can be missing here
	maps.Copy(bad, q.inside.odd)
	for _, inside := range q.inside.groups {
		for _, id := range inside { // Microsoft called it a group only here, so nobody looked into it
			if !q.inside.read[id] {
				bad[id] = true
			}
		}
	}
	for i, one := range all {
		if one.Kind == kindGroup {
			all[i].Members = inThisList
		}
	}
	missing, err := q.inside.incomplete(ctx, all, bad)
	if err != nil {
		return nil, nil, fmt.Errorf("entra %s: %w", q.c.name, err)
	}
	for _, at := range missing {
		all[at].Members = notKnown
	}
	if len(odd) > 0 {
		notes = append(notes, fmt.Sprintf("Of a kind that the relay doesn't know: %d. One of them can be a new group, and then the people in it have the role, too, and are missing here.", len(odd)))
	}
	if len(people) == 0 {
		return all, notes, nil
	}
	code = cmp.Or(code, q.inside.code)
	gone := len(q.inside.gone)
	if gone > 0 {
		notes = append(notes, fmt.Sprintf("Groups with an admin role that this directory doesn't have: %d (HTTP 404). Such a group can be one of another directory, for example of a partner. Everybody in it can have the role, too, and is missing here. If you have just made the group, wait a few minutes and ask again.", gone))
	}
	if n := len(closed) - gone; n > 0 {
		text := fmt.Sprintf("Groups with an admin role whose members the relay can't see: %d. Everybody in them has the role, too, so people are missing here, and also in each group that has one of them inside. ", n)
		if code != 0 {
			reason := "the app of the relay can lack the permission GroupMember.Read.All, or the directory doesn't offer the list"
			if r := q.c.Seen(); r != nil && !r.unread && !r.lack("GroupMember.Read.All") {
				reason = "the directory may not offer the list"
			}
			text += fmt.Sprintf("Microsoft refused such a list with HTTP %d: %s. The group may also hide its members. If it is new, wait a few minutes and ask again.", code, reason)
		} else {
			text += "These groups hide their members, and the relay doesn't ask for the permission to see them."
		}
		notes = append(notes, text)
	}
	if unsure > 0 {
		notes = append(notes, fmt.Sprintf("Groups of which Microsoft doesn't say whether they hide their members: %d. If one does, somebody can be missing here.", unsure))
	}
	if !unreadable {
		notes = append(notes, "About everybody who has a role through a group: "+membersLate)
	}
	return all, append(notes, "In groups with a role, more can be hidden. Somebody can be allowed to switch on the membership for a time, and the relay doesn't ask for that, because it needs one more permission (PrivilegedEligibilitySchedule.Read.AzureADGroup). And apps can be missing among the members of a group."), nil
}

// notSearched says how many a search can't find, whatever it looks for, because the relay can't read their names.
func notSearched(all []Admin) (notes []string) {
	noName, half := map[string]int{}, 0
	for _, one := range all {
		if one.NoName {
			noName[one.kind()]++
		} else if one.Kind == "user" && (one.Name == "" || one.SignInName == "") {
			half++
		}
	}
	if len(noName) > 0 {
		var each []string
		for _, kind := range slices.Sorted(maps.Keys(noName)) {
			each = append(each, fmt.Sprintf("%s %d", kind, noName[kind]))
		}
		notes = append(notes, "The search can't find entries without a readable name, and these have a role, too: "+strings.Join(each, ", ")+". "+aboutNames(noName)+" Ask without search to see them.")
	}
	if half > 0 {
		notes = append(notes, fmt.Sprintf("Entries of users with only one of the two names: %d. The search looked only in that one.", half))
	}
	return notes
}

// kind is the one for counting.
func (a Admin) kind() string {
	if a.Kind == notKnown {
		return "other"
	}
	return a.Kind
}

// aboutNames says which permission the names of these kinds need.
func aboutNames(kinds map[string]int) string {
	var say []string
	if kinds["user"] > 0 {
		say = append(say, "The names of users need the permission User.Read.All.")
	}
	if kinds[kindGroup] > 0 {
		say = append(say, "The names of groups need the permission GroupMember.Read.All.")
	}
	if len(say) > 0 {
		say = append(say, justGiven)
	}
	if kinds["app"] > 0 {
		say = append(say, "The relay has no permission for the names of apps.")
	}
	if kinds["device"]+kinds["contact"] > 0 {
		say = append(say, "The relay doesn't ask for the names of devices and contacts.")
	}
	if kinds["other"] > 0 {
		say = append(say, "Microsoft doesn't say clearly what the others are.")
	}
	return strings.Join(say, " ")
}

// about says what is not known in these entries, and how many different ones have the roles.
func about(all []Admin) (notes []string) {
	missing, noName, different := unknown{}, map[string]int{}, map[string]string{} // the kind, by ID
	for _, one := range all {
		for field, value := range map[string]string{"role": one.Role, "role_id": one.RoleID, "privileged": one.Privileged, "own_role": one.OwnRole, "applies_to": one.AppliesTo, "kind": one.Kind, "enabled": one.Enabled, "guest": one.Guest} {
			missing.look(field, value)
		}
		if len(one.Through) > 0 && one.Through[0] == notKnown {
			missing.look("through", notKnown)
		}
		if one.Kind == "user" && !one.NoName {
			missing.look("display_name", cmp.Or(one.Name, notKnown))
			missing.look("sign_in_name", cmp.Or(one.SignInName, notKnown))
		}
		id, kind := strings.ToLower(one.ID), one.kind()
		if _, seen := different[id]; !seen && one.NoName {
			noName[kind]++
		}
		different[id] = kind
	}
	count := map[string]int{}
	for _, kind := range different {
		count[kind]++
	}
	if len(all) > 0 {
		notes = append(notes, "total counts roles, not people: who has two roles, or one role in two ways, is there twice. Different ones on all pages: "+counted(count)+".")
	}
	if len(noName) > 0 {
		notes = append(notes, "Without a name here: "+counted(noName)+". They have name_not_readable. "+aboutNames(noName)+" Look up the ID in Microsoft's portal.")
	}
	return append(notes, missing.note()...)
}

// roles is the tool about admin roles.
func (c *Connector) roles() []*sdk.Tool {
	return []*sdk.Tool{
		sdk.MustTool("list_entra_admins", "List Microsoft Entra admins",
			forEntra+"Lists who has an admin role in the directory behind Microsoft 365: people, groups and apps, and everybody in a group with a role. In pages, the privileged roles first. One item is one role of one of them, so the same person can be there several times. "+
				"privileged: Microsoft calls the role privileged, which means powerful. own_role: somebody in this directory made the role. "+
				"holds is active (has the role now, for good or only for a time: this list doesn't tell which) or eligible (doesn't have it now, but may switch it on for a time). When eligible at the top is \"not known\", never say that nobody is eligible. "+
				"applies_to: with \"only a part of the directory\" the role counts only there, so never call this an admin of the whole directory. part is the ID of that part. "+
				"through names the groups in between; without it the role was given directly. members of a group is \"in this list\" only when everybody in it is here, on this page or another. Only its apps can be missing then. With \"not known\", the group gives the role to people who are missing here. With a search, members are left out when their own name doesn't fit. For people with a role through a group, a change of the last minutes may not show yet, in both directions. "+
				"\"not known\" is never a no. Always tell the user what stands in notes. "+
				"Not here: rights in Azure and roles that exist only inside a service such as Exchange, apps that are powerful through their permissions without a role, and perhaps the staff of a Microsoft partner who looks after the directory.",
			sdk.Read, func(ctx context.Context, a AdminArgs) (any, error) {
				cl, err := c.ready(ctx, a.PageArgs)
				if err != nil {
					return nil, err
				}
				return cl.admins(ctx, a)
			}),
	}
}

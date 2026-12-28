// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package entra

import (
	"encoding/base64"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// ID is the made-up ID of a user, a group or something else in the directory.
func ID(n int) string { return fmt.Sprintf("1d000000-0000-4000-8000-%012d", n) }

// GlobalAdmin is the ID of the role Global Administrator, by which the relay finds it.
const GlobalAdmin = "62e90394-69f5-4237-9190-012177145e10"

// SameIDs gives the made-up Global Administrator, number 301, the ID by which the relay finds the role.
func (s *Server) SameIDs() {
	for field, lists := range map[string][][]Object{"id": {s.Definitions}, "roleDefinitionId": {s.Assignments, s.Eligible}} {
		for _, list := range lists {
			for _, one := range list {
				if one[field] == ID(301) {
					one[field] = GlobalAdmin
				}
			}
		}
	}
}

// The types of what can be in a group, by the permission that shows more than its ID.
var types = map[string]string{
	"#microsoft.graph.user": "User.Read.All", "#microsoft.graph.group": "GroupMember.Read.All", "#microsoft.graph.device": "Device.Read.All",
	"#microsoft.graph.servicePrincipal": "Application.Read.All", "#microsoft.graph.orgContact": "OrgContact.Read.All",
}

// User is a member of the directory who is enabled and comes from no domain. Each change is a field and its value.
func User(n int, name string, changes ...any) Object {
	return change(Object{
		"@odata.type": "#microsoft.graph.user", "id": ID(n), "displayName": name, "userPrincipalName": strings.ToLower(strings.ReplaceAll(name, " ", ".")) + "@example.com",
		"accountEnabled": true, "userType": "Member", "createdDateTime": "2024-03-01T08:00:00Z", "lastPasswordChangeDateTime": "2026-05-04T09:30:00Z",
		"onPremisesSyncEnabled": nil, "externalUserState": nil,
		"mobilePhone": "+49 555 0100", "jobTitle": "Made-up title", "otherMails": List{"home@example.net"}, // nobody should ask for these
	}, changes)
}

// Group is a security group with members that somebody added.
func Group(n int, name string, changes ...any) Object {
	return change(Object{
		"@odata.type": "#microsoft.graph.group", "id": ID(n), "displayName": name, "description": nil, "groupTypes": List{}, "securityEnabled": true, "mailEnabled": false,
		"isAssignableToRole": false, "visibility": "Private", "onPremisesSyncEnabled": nil,
	}, changes)
}

// Other is something else that can be in a group: a device, a servicePrincipal or an orgContact.
func Other(n int, kind, name string) Object {
	return Object{"@odata.type": "#microsoft.graph." + kind, "id": ID(n), "displayName": name}
}

// Role is an admin role that Microsoft made and calls privileged.
func Role(n int, name string, changes ...any) Object {
	return change(Object{
		"id": ID(n), "displayName": name, "isBuiltIn": true, "isEnabled": true, "isPrivileged": true, "templateId": ID(n), "version": "1",
		"rolePermissions": List{Object{"allowedResourceActions": List{"made.up/everything/read"}, "condition": nil}},
	}, changes)
}

// Assignment gives a role to somebody, for the whole directory. In a list of Eligible, that one may switch it on.
func Assignment(n, who, role int, changes ...any) Object {
	return change(Object{"id": fmt.Sprintf("Made-Up_%d-1", n), "principalId": ID(who), "roleDefinitionId": ID(role), "directoryScopeId": "/", "appScopeId": nil, "memberType": "Direct"}, changes)
}

func change(o Object, changes []any) Object {
	for i := 0; i < len(changes); i += 2 {
		o[changes[i].(string)] = changes[i+1]
	}
	return o
}

// fill makes a small directory.
func (s *Server) fill() {
	s.Users = []Object{
		User(3, "Clara Celik"),
		User(1, "Anna Albers", "onPremisesSyncEnabled", true),
		User(2, "Björn Brandt", "userPrincipalName", "bjoern.brandt@example.com", "accountEnabled", false, "onPremisesSyncEnabled", true),
		User(4, "David Dorn", "userPrincipalName", "david_partner.example#EXT#@example.com", "userType", "Guest", "externalUserState", "Accepted", "lastPasswordChangeDateTime", nil),
		User(5, "Eva Ebert", "userPrincipalName", "eva_partner.example#EXT#@example.com", "userType", "Guest", "externalUserState", "PendingAcceptance", "lastPasswordChangeDateTime", nil),
		User(6, "Farid Frings", "userType", nil, "createdDateTime", nil),
	}
	s.Groups = []Object{
		Group(102, "VPN Users", "description", "May connect from outside", "onPremisesSyncEnabled", true),
		Group(101, "All Staff", "groupTypes", List{"Unified"}, "mailEnabled", true, "visibility", "Public"),
		Group(103, "Office Admins", "isAssignableToRole", true),
		Group(104, "Night Shift", "onPremisesSyncEnabled", false, "isAssignableToRole", nil, "visibility", nil), // as in the example of Microsoft's guide
		Group(105, "Board", "groupTypes", List{"Unified"}, "mailEnabled", true, "securityEnabled", false, "visibility", "HiddenMembership"),
		Group(106, "Partners", "groupTypes", List{"DynamicMembership"}),
		Group(107, "Newsletter", "securityEnabled", false, "mailEnabled", true, "visibility", nil),
	}
	s.Others = []Object{Other(201, "device", "LAPTOP-07"), Other(202, "device", "LAPTOP-08"), Other(203, "servicePrincipal", "Made-up app"), Other(204, "orgContact", "Greta Groß")}
	s.Members = map[string][]string{
		ID(101): {ID(1), ID(2), ID(3)},
		ID(102): {ID(1), ID(103), ID(201), ID(202), ID(203), ID(204)},
		ID(103): {ID(2), ID(104), ID(1)},
		ID(104): {ID(3), ID(102)}, // a circle
		ID(105): {ID(1)},
		ID(106): {ID(4), ID(5)},
	}
	s.Definitions = []Object{
		Role(301, "Global Administrator"), Role(302, "Helpdesk Administrator"), Role(303, "Reports Reader", "isPrivileged", false), Role(304, "Printer Helper", "isBuiltIn", false, "isPrivileged", nil),
	}
	s.Assignments = []Object{
		Assignment(1, 1, 301), Assignment(2, 1, 303), Assignment(3, 103, 302), Assignment(4, 203, 303),
		Assignment(5, 3, 302, "directoryScopeId", "/administrativeUnits/"+ID(401)), Assignment(6, 4, 304, "directoryScopeId", "/"+ID(402)),
	}
	s.Eligible = []Object{Assignment(7, 2, 301)}
}

var membersOf = regexp.MustCompile(`^/v1\.0/groups/([0-9a-f-]{36})/members$`)

// graph answers a question about users, groups, members and admin roles. eventual: it came with the header of that name. By Microsoft's
// guide, the list of members takes a query only with it and with $count.
func (s *Server) graph(u *url.URL, eventual bool) (int, Object) {
	no := func(code int, text string) (int, Object) {
		return code, Object{"error": Object{"message": "Made up: " + text}}
	}
	may := func(permission string) bool {
		roles, _ := s.may.(List)
		return slices.Contains(roles, any(permission))
	}
	var rows []Object
	needs, members := "GroupMember.Read.All", membersOf.FindStringSubmatch(u.Path)
	about, admins := strings.CutPrefix(u.Path, "/v1.0/roleManagement/directory/")
	if id, one := strings.CutPrefix(about, "roleDefinitions/"); one && admins {
		switch at := slices.IndexFunc(slices.Concat(s.Definitions, s.Unlisted), func(r Object) bool { return r["id"] == id }); {
		case u.RawQuery != "":
			return no(http.StatusBadRequest, "wrong query")
		case !may("RoleManagement.Read.Directory"):
			return no(http.StatusForbidden, "not allowed")
		case at < 0:
			return no(http.StatusNotFound, "no such role")
		default:
			return http.StatusOK, slices.Concat(s.Definitions, s.Unlisted)[at]
		}
	}
	switch {
	case admins:
		needs = "RoleManagement.Read.Directory"
		var there bool
		if rows, there = map[string][]Object{"roleDefinitions": s.Definitions, "roleAssignments": s.Assignments, "roleEligibilityScheduleInstances": s.Eligible}[about]; !there {
			return no(http.StatusNotFound, "not there")
		}
	case u.Path == "/v1.0/users":
		needs, rows = "User.Read.All", s.Users
	case u.Path == "/v1.0/groups":
		rows = s.Groups
	case members != nil:
		if !slices.ContainsFunc(s.Groups, func(g Object) bool { return g["id"] == members[1] }) {
			return no(http.StatusNotFound, "no such group")
		}
		rows = s.in(members[1], may)
	default:
		return no(http.StatusNotFound, "not there")
	}
	q := u.Query()
	counts := q.Get("$count") == "true"
	if q.Has("$count") != counts || (members != nil) != (counts && eventual) {
		return no(http.StatusBadRequest, "wrong query or header")
	}
	q.Del("$count")
	top, err := strconv.Atoi(q.Get("$top"))
	if admins {
		top = 500 // the guide names no number
		fields := map[bool]int{true: 0, false: 1}[about == "roleDefinitions"]
		if q.Has("$skiptoken") {
			fields++
		}
		if len(q) != fields || about != "roleDefinitions" && q.Get("$expand") != "principal" {
			return no(http.StatusBadRequest, "wrong query")
		}
	} else if err != nil || top < 1 || top > 999 || !q.Has("$select") || len(q) > 3 || len(q) == 3 && !q.Has("$skiptoken") {
		return no(http.StatusBadRequest, "wrong query")
	}
	if !may(needs) {
		return no(http.StatusForbidden, "not allowed")
	}
	if about == "roleEligibilityScheduleInstances" && s.NoLicense != 0 {
		return no(s.NoLicense, "no license")
	}
	if s.PageSize > 0 {
		top = min(top, s.PageSize)
	}
	from := 0
	if token := q.Get("$skiptoken"); token != "" {
		for from = top; from < len(rows) && s.place(u.Path, from) != token; from += top {
		}
		if from >= len(rows) {
			return no(http.StatusBadRequest, "no such page")
		}
	}
	page := List{}
	for _, row := range rows[min(from, len(rows)):min(from+top, len(rows))] {
		out := Object{}
		if admins {
			out = maps.Clone(row)
			if _, there := out["principal"]; !there && about != "roleDefinitions" {
				out["principal"] = s.seen(row["principalId"], may)
			}
			if about == "roleAssignments" {
				delete(out, "memberType") // the guide names it only for the others
			}
			page = append(page, out)
			continue
		}
		for _, field := range strings.Split(q.Get("$select"), ",") {
			if v, there := row[field]; there {
				out[field] = v
			}
		}
		if members != nil {
			out["@odata.type"] = row["@odata.type"]
		}
		page = append(page, out)
	}
	answer := Object{"@odata.context": "https://" + ReadHost + "/v1.0/$metadata#made-up", "value": page}
	again := ""
	if counts {
		again = "$count=true&"
		if from == 0 {
			answer["@odata.count"] = len(rows)
		}
	}
	if from+top < len(rows) {
		link := "?" + again + "$select=" + q.Get("$select") + "&$top=" + q.Get("$top") + "&"
		if admins {
			link = map[bool]string{true: "?", false: "?$expand=principal&"}[about == "roleDefinitions"]
		}
		answer["@odata.nextLink"] = "https://" + ReadHost + u.Path + link + "$skiptoken=" + s.place(u.Path, from+top)
	}
	return http.StatusOK, answer
}

// place is the text that says where a page begins.
func (s *Server) place(path string, from int) string {
	return "p~" + base64.RawURLEncoding.EncodeToString(fmt.Appendf(nil, "%d %s", from, path))
}

// limited is all of it when the app may read this type, and otherwise only the ID and the type.
func limited(o Object, may func(string) bool) Object {
	if kind, _ := o["@odata.type"].(string); !may(types[kind]) {
		return Object{"@odata.type": o["@odata.type"], "id": o["id"], "displayName": nil, "userPrincipalName": nil, "accountEnabled": nil, "userType": nil}
	}
	return o
}

// seen is who has a role, as the app sees it. The guide doesn't say what comes for an ID that isn't there any more.
func (s *Server) seen(id any, may func(string) bool) any {
	for _, all := range [][]Object{s.Users, s.Groups, s.Others} {
		for _, o := range all {
			if o["id"] == id {
				return limited(o, may)
			}
		}
	}
	return nil
}

// in are the members of a group. Of what the app may not read, the mock gives only the ID and the type, and it shows apps
// only with ShowApps.
func (s *Server) in(group string, may func(string) bool) []Object {
	rows := []Object{}
	for _, g := range s.Groups {
		if g["id"] == group && g["visibility"] == "HiddenMembership" { // the guide doesn't say what comes instead
			return rows
		}
	}
	member := map[any]bool{}
	for _, id := range s.Members[group] {
		member[id] = true
	}
	for _, all := range [][]Object{s.Users, s.Groups, s.Others} {
		for _, o := range all {
			kind, _ := o["@odata.type"].(string)
			switch {
			case !member[o["id"]] || kind == "#microsoft.graph.servicePrincipal" && !s.ShowApps:
			case kind == "#microsoft.graph.servicePrincipal":
				rows = append(rows, o)
			default:
				rows = append(rows, limited(o, may))
			}
		}
	}
	return rows
}

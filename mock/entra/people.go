// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package entra

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// ID is the made-up ID of a user in the directory.
func ID(n int) string { return fmt.Sprintf("1d000000-0000-4000-8000-%012d", n) }

// User is a member of the directory who is enabled and comes from no domain. Each change is a field and its value.
func User(n int, name string, changes ...any) Object {
	return change(Object{
		"@odata.type": "#microsoft.graph.user", "id": ID(n), "displayName": name, "userPrincipalName": strings.ToLower(strings.ReplaceAll(name, " ", ".")) + "@example.com",
		"accountEnabled": true, "userType": "Member", "createdDateTime": "2024-03-01T08:00:00Z", "lastPasswordChangeDateTime": "2026-05-04T09:30:00Z",
		"onPremisesSyncEnabled": nil, "externalUserState": nil,
		"mobilePhone": "+49 555 0100", "jobTitle": "Made-up title", "otherMails": List{"home@example.net"}, // nobody should ask for these
	}, changes)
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
}

// graph answers a question about users.
func (s *Server) graph(u *url.URL) (int, Object) {
	no := func(code int, text string) (int, Object) {
		return code, Object{"error": Object{"message": "Made up: " + text}}
	}
	if u.Path != "/v1.0/users" {
		return no(http.StatusNotFound, "not there")
	}
	rows, q := s.Users, u.Query()
	top, err := strconv.Atoi(q.Get("$top"))
	if err != nil || top < 1 || top > 999 || !q.Has("$select") || len(q) > 3 || len(q) == 3 && !q.Has("$skiptoken") {
		return no(http.StatusBadRequest, "wrong query")
	}
	if roles, _ := s.Roles.(List); !slices.Contains(roles, any("User.Read.All")) {
		return no(http.StatusForbidden, "not allowed")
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
		for _, field := range strings.Split(q.Get("$select"), ",") {
			if v, there := row[field]; there {
				out[field] = v
			}
		}
		page = append(page, out)
	}
	answer := Object{"@odata.context": "https://" + ReadHost + "/v1.0/$metadata#made-up", "value": page}
	if from+top < len(rows) {
		answer["@odata.nextLink"] = "https://" + ReadHost + u.Path + "?$select=" + q.Get("$select") + "&$top=" + q.Get("$top") + "&$skiptoken=" + s.place(u.Path, from+top)
	}
	return http.StatusOK, answer
}

// place is the text that says where a page begins.
func (s *Server) place(path string, from int) string {
	return "p~" + base64.RawURLEncoding.EncodeToString(fmt.Appendf(nil, "%d %s", from, path))
}

// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package azure is a small simulation of two lists of Azure Resource Manager for tests, behind the sign-in of mock/entra. It follows
// Microsoft's public guide. All names and answers are made up, and nobody has compared them with the real service.
package azure

import (
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/besfort-ai/relay/mock/entra"
)

const (
	// ReadHost is the name under which the lists answer.
	ReadHost = "management.azure.com"
	// ObjectID is the ID of the app's own entry in the directory, and Group the one of a group that the app is in.
	ObjectID = "0b1ec700-0000-4000-8000-00000000000a"
	Group    = "960a0000-0000-4000-8000-00000000000b"

	// The IDs of roles that Microsoft made.
	Reader      = "acdd72a7-3385-48ef-bd42-f606fba81ae7"
	Owner       = "8e3af657-a8ff-443c-a75c-2fe8c4bcb635"
	Contributor = "b24988ac-6180-42a0-ab88-20f7382dd24c"
)

// Server answers like Microsoft does for one app.
type Server struct {
	*entra.Server
	Subscriptions []entra.Object
	Assignments   map[string][]entra.Object // the roles, by the ID of a subscription. They can be from above it, too
	Refused       map[string]int            // the code of the answer to a question about the roles, by the ID of a subscription
	PageSize      int                       // the most entries in a page
	NoFilter      bool                      // leaves the filter out of the address of the next page
}

// ID is the made-up ID of a subscription.
func ID(n int) string { return fmt.Sprintf("5b000000-0000-4000-8000-%012d", n) }

// New builds one subscription in which the app with this certificate has the role Reader.
func New(certificate *x509.Certificate) *Server {
	s := &Server{Server: entra.New(certificate), PageSize: 1000, Refused: map[string]int{}}
	s.Host, s.Resource, s.ObjectID, s.Roles, s.Wids, s.Read = ReadHost, "https://"+ReadHost+"/", ObjectID, nil, nil, s.read
	s.Subscriptions = []entra.Object{Subscription(1, "Production")}
	s.Assignments = map[string][]entra.Object{ID(1): {Assignment(1, 1, Reader)}}
	return s
}

// Subscription is one that is enabled, in the directory of the app. Each change is a field and its value.
func Subscription(n int, name string, changes ...any) entra.Object {
	return change(entra.Object{
		"id": "/subscriptions/" + ID(n), "subscriptionId": ID(n), "displayName": name, "state": "Enabled", "tenantId": entra.Directory, "authorizationSource": "RoleBased",
		"managedByTenants": entra.List{}, "subscriptionPolicies": entra.Object{"locationPlacementId": "Public_2014-09-01", "quotaId": "Made-up_2014-09-01", "spendingLimit": "Off"},
	}, changes)
}

// Assignment gives the app a role in all of a subscription. Each change is a field of its properties and the value.
func Assignment(n, subscription int, role string, changes ...any) entra.Object {
	scope, name := "/subscriptions/"+ID(subscription), fmt.Sprintf("a5000000-0000-4000-8000-%012d", n)
	return entra.Object{
		"id": scope + "/providers/Microsoft.Authorization/roleAssignments/" + name, "name": name, "type": "Microsoft.Authorization/roleAssignments",
		"properties": change(entra.Object{
			"roleDefinitionId": scope + "/providers/Microsoft.Authorization/roleDefinitions/" + role, "principalId": ObjectID, "principalType": "ServicePrincipal", "scope": scope,
			"condition": nil, "conditionVersion": nil, "createdOn": "2026-01-15T21:08:45.4904312Z", "description": "Made-up description",
		}, changes),
	}
}

func change(o entra.Object, changes []any) entra.Object {
	for i := 0; i < len(changes); i += 2 {
		o[changes[i].(string)] = changes[i+1]
	}
	return o
}

var (
	rolesOf  = regexp.MustCompile(`^/subscriptions/([0-9a-f-]{36})/providers/Microsoft\.Authorization/roleAssignments$`)
	filterRE = regexp.MustCompile(`^(?:principalId eq '([0-9a-f-]{36})'|assignedTo\('([0-9a-f-]{36})'\))$`)
)

// read answers a question about the subscriptions, or about the roles in one.
func (s *Server) read(u *url.URL) (int, entra.Object) {
	no := func(code int, text string) (int, entra.Object) {
		return code, entra.Object{"error": entra.Object{"code": "MadeUp", "message": "Made up: " + text}}
	}
	q, rows, fields := u.Query(), s.Subscriptions, 1
	version, filter, roles := "2022-12-01", "", rolesOf.FindStringSubmatch(u.Path)
	switch {
	case roles != nil:
		if s.Refused[roles[1]] != 0 {
			return no(s.Refused[roles[1]], "not now")
		}
		if !slices.ContainsFunc(s.Subscriptions, func(o entra.Object) bool { return o["subscriptionId"] == roles[1] }) {
			return no(http.StatusNotFound, "no such subscription")
		}
		version, filter, fields = "2022-04-01", q.Get("$filter"), 2
		who := filterRE.FindStringSubmatch(filter)
		if who == nil {
			return no(http.StatusBadRequest, "wrong filter")
		}
		rows = slices.DeleteFunc(slices.Clone(s.Assignments[roles[1]]), func(o entra.Object) bool {
			p, _ := o["properties"].(entra.Object)
			return p["principalId"] != who[1]+who[2] && (who[1] != "" || who[2] != ObjectID || p["principalId"] != Group)
		})
	case u.Path != "/subscriptions":
		return no(http.StatusNotFound, "not there")
	}
	if q.Has("$skiptoken") {
		fields++
	}
	if len(q) != fields || !slices.Equal(q["api-version"], []string{version}) {
		return no(http.StatusBadRequest, "wrong query")
	}
	from := 0
	if token := q.Get("$skiptoken"); token != "" {
		for from = s.PageSize; from < len(rows) && place(u.Path+filter, from) != token; from += s.PageSize {
		}
		if from >= len(rows) {
			return no(http.StatusBadRequest, "no such page")
		}
	}
	to := min(from+s.PageSize, len(rows))
	answer := entra.Object{"value": append([]entra.Object{}, rows[from:to]...)}
	if to < len(rows) {
		link := "https://" + ReadHost + u.Path + "?api-version=" + version + "&%24skiptoken=" + url.QueryEscape(place(u.Path+filter, to))
		if filter != "" && !s.NoFilter {
			link += "&%24filter=" + strings.ReplaceAll(url.QueryEscape(filter), "+", "%20")
		}
		answer["nextLink"] = link
	}
	return http.StatusOK, answer
}

// place is the text that says where a page begins.
func place(list string, from int) string {
	return base64.StdEncoding.EncodeToString(fmt.Appendf(nil, "%d %s", from, list))
}

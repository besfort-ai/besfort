// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package azure

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/besfort-ai/relay/internal/microsoft"
)

const reader = "acdd72a7-3385-48ef-bd42-f606fba81ae7"

// onlyRead are the roles that can only read. With any other one, the relay doesn't use the subscription.
var onlyRead = []string{reader}

// roleNames are the names of a few roles that Microsoft made. The relay shows every other one by its ID.
var roleNames = map[string]string{
	reader:                                 "Reader",
	"8e3af657-a8ff-443c-a75c-2fe8c4bcb635": "Owner",
	"b24988ac-6180-42a0-ab88-20f7382dd24c": "Contributor",
	"18d7d88d-d35e-4fb5-a5c3-7773c20a72d9": "User Access Administrator",
	"43d0d8ad-25c7-4714-9337-8ba259a9fe05": "Monitoring Reader",
}

const (
	noteUnseen = "The relay may not see all rights of its app. It looks only at the roles that Azure's own list of role assignments names. Microsoft's guide says that this list has the roles somebody gets through a group, but describes that only for users, not for apps. The list has no role that a service provider gave with Azure Lighthouse. " +
		"There are more rights that the relay doesn't look at, for example those given inside a service, such as the access policies of a Key Vault, admin roles in the directory, and permissions for other services such as Microsoft Graph. The relay itself only reads."
	noteNoID = "The relay can't find out from Microsoft's token which object ID its app has in the directory. So it can't ask which roles the app has, and uses no subscription."
)

// rights is what the token says about the relay's app: only who it is. Its roles are in a list of each subscription.
type rights struct {
	app string // the object ID in small letters. Empty when the token doesn't say it in a clear way
}

var idRE = regexp.MustCompile(`^` + guid + `$`)

// readRights takes the object ID out of the middle part of a token. Nobody checks the signature, and the form can change
// on any day. Without the ID the sign-in counts all the same, but the relay uses no subscription.
func readRights(ctx context.Context, token string) (*rights, error) {
	claims, odd := microsoft.Claims(ctx, token, "oid")
	var id string
	if odd || len(claims["oid"]) != 1 || json.Unmarshal(claims["oid"][0], &id) != nil || !idRE.MatchString(id) {
		return &rights{}, nil
	}
	return &rights{app: strings.ToLower(id)}, nil
}

// note stands in the answer about the subscriptions.
func (r *rights) note() string {
	switch {
	case r == nil:
		return ""
	case r.app == "":
		return noteNoID
	}
	return noteUnseen
}

// assignment gives a role to somebody, for a scope.
type assignment struct {
	ID         string `json:"id"`
	Properties struct {
		Role      string `json:"roleDefinitionId"`
		Who       string `json:"principalId"`
		Kind      string `json:"principalType"`
		Scope     string `json:"scope"`
		Condition string `json:"condition"`
	} `json:"properties"`
}

func (a assignment) id() string { return a.ID }

var (
	roleRE  = regexp.MustCompile(`(?i)^(?:/subscriptions/` + guid + `)?/providers/Microsoft\.Authorization/roleDefinitions/(` + guid + `)$`)
	aboveRE = regexp.MustCompile(`(?i)^/(?:providers/Microsoft\.Management/managementGroups/[^/]+)?$`)
)

// role is one that the app has in a subscription.
type role struct {
	id    string // in small letters
	where string // in words
	whole bool   // it is good for all of the subscription
}

// role reads an assignment. ok: all that counts is there, it is about this subscription, and about the app or a group.
func (a assignment) role(app, subscription string, groups bool) (r role, ok bool) {
	p, all := a.Properties, "/subscriptions/"+subscription
	found := roleRE.FindStringSubmatch(p.Role)
	if found == nil {
		return r, false
	}
	r.id = strings.ToLower(found[1])
	switch scope := strings.ToLower(p.Scope); {
	case aboveRE.MatchString(scope):
		r.where, r.whole = "from above the subscription", true
	case scope == all:
		r.where, r.whole = "for the subscription", true
	case strings.HasPrefix(scope, all+"/"):
		r.where = "for a part of the subscription"
	default:
		return r, false
	}
	r.whole = r.whole && p.Condition == "" // a condition takes something away
	if strings.EqualFold(p.Who, app) {
		return r, true
	}
	r.where += ", through a group"
	return r, groups && idRE.MatchString(p.Who) && (p.Kind == "Group" || p.Kind == "ForeignGroup")
}

// roles reads which roles the app has in a subscription, by two questions. By Microsoft's guide, the answer to the first
// one has the roles of the app itself in the subscription, above it and below it. The second one has the same ones, and those
// of its groups. When it lacks one of the first, it isn't whole, and a role of a group can be missing, too.
func (q *question) roles(ctx context.Context, app, subscription string) ([]role, error) {
	path, missing, all := subscriptionsPath+"/"+subscription+rolesPath, map[string]bool{}, []role{}
	for n, filter := range []string{"principalId eq '" + app + "'", "assignedTo('" + app + "')"} {
		some, token, err := list[assignment](ctx, q, path, url.Values{filterField: {filter}, versionField: {rolesVersion}}, mostRoles)
		switch {
		case err != nil:
			return nil, err
		case token.app != app: // a new token came in the middle
			return nil, q.incomplete(path, "the token no longer says which app this is")
		}
		for _, one := range some {
			r, ok := one.role(app, subscription, n == 1)
			if !ok {
				return nil, q.incomplete(path, "the relay doesn't understand an entry")
			}
			all = append(all, r) // also a second time: under the same ID can stand another role
			if id := strings.ToLower(one.ID); n == 0 {
				missing[id] = true
			} else {
				delete(missing, id)
			}
		}
	}
	if len(missing) > 0 {
		return nil, q.incomplete(path, "the list with the roles of groups lacks a role that the app has itself. "+changed)
	}
	return all, nil
}

// mostNames is how many roles stand in a reason.
const mostNames = 5

// judge says why the relay doesn't use a subscription in which its app has these roles. The reason is empty when it does,
// and then the note says what the relay may not see there.
func judge(all []role) (reason, note string) {
	if len(all) == 0 {
		return "Microsoft lists the subscription, but names no role that the app of the relay has there. So the app may have rights there that the relay can't see, or the list is a bit old. First look in Azure's portal which rights the app has there, also through groups, and take them away. Then give it the role Reader in the subscription.", ""
	}
	var names []string
	whole := false
	for _, r := range all {
		whole = whole || r.whole
		if slices.Contains(onlyRead, r.id) {
			continue
		}
		name := roleNames[r.id]
		if name == "" {
			name = "the role with the ID " + r.id
		}
		if name += " (" + r.where + ")"; !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	if len(names) > 0 {
		slices.Sort(names)
		more := ""
		if left := len(names) - mostNames; left > 0 {
			names, more = names[:mostNames], fmt.Sprintf(" (and %d more)", left)
		}
		return "The app of the relay has roles there that the relay doesn't know as ones that only read: " + strings.Join(names, ", ") + more + ". Take them away in Azure's portal. The relay needs only the role Reader.", ""
	}
	if !whole {
		return "", "The app of the relay has the role Reader only for a part of this subscription, or with a condition. The relay doesn't see the rest."
	}
	return "", ""
}

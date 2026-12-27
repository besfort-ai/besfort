// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package entra_test

import (
	"errors"
	"net/http"
	"testing"

	"github.com/besfort-ai/relay/connectors/entra"
	mock "github.com/besfort-ai/relay/mock/entra"
)

const (
	rolesAt = "roleManagement/directory/"
	expand  = "%24expand=principal"
)

func TestAddressesOfTheAdmins(t *testing.T) {
	l := start(t, usual)
	header := ""
	send := func(method, address string) error {
		req := must(http.NewRequest(method, readAt+address, nil))
		req.Header = http.Header{"Accept": {"application/json"}, "Authorization": {"Bearer made-up"}}
		if header != "" {
			req.Header.Set("ConsistencyLevel", header)
		}
		return l.cl.SendForTest(req)
	}
	given, possible := rolesAt+"roleAssignments", rolesAt+"roleEligibilityScheduleInstances"
	right := []string{rolesAt + "roleDefinitions", rolesAt + "roleDefinitions?%24skiptoken=a~%3D"}
	for _, path := range []string{given, possible} {
		right = append(right, path+"?"+expand, path+"?"+expand+"&%24skiptoken=a~%3D")
	}
	for _, address := range right {
		if err := send("GET", address); err != nil {
			t.Errorf("%s: %v", address, err)
		}
		if err := send("POST", address); !errors.Is(err, entra.ErrNotReadOnly) {
			t.Errorf("POST %s: %v", address, err)
		}
		// Microsoft's guide names this header only for lists of members and other objects, and says that it doesn't go with $expand.
		for _, header = range []string{"eventual", "session"} {
			if err := send("GET", address); !errors.Is(err, entra.ErrNotReadOnly) {
				t.Errorf("%s with the header %q: %v", address, header, err)
			}
		}
		header = ""
	}
	arrived := l.asked.Load()
	for _, address := range []string{
		rolesAt, rolesAt + "roleDefinitions?", rolesAt + "roleDefinitions?" + expand, rolesAt + "roleDefinitions?&%24skiptoken=a", rolesAt + "roleDefinitions?%24skiptoken=", rolesAt + "roleDefinitions?%24skiptoken=a%26b", rolesAt + "roleDefinitions/" + mock.ID(301),
		rolesAt + "roleDefinitions?%24filter=x", given, given + "?", given + "?%24expand=principal%2CroleDefinition", given + "?%24filter=x&" + expand, given + "?" + expand + "&%24top=999", given + "?" + expand + "&", given + "?" + expand + "&%24skiptoken=a&%24skiptoken=b", given + "/x?" + expand,
		possible, possible + "?%24expand=roleDefinition", rolesAt + "roleDefinitions?%24count=true", given + "?%24count=true&" + expand, possible + "?%24count=true&" + expand, rolesAt + "roleAssignmentScheduleRequests?" + expand, rolesAt + "roleEligibilityScheduleRequests?" + expand, "roleManagement/entitlementManagement/roleAssignments?" + expand, "x" + given + "?" + expand, "x" + rolesAt + "roleDefinitions", "rolemanagement/directory/roleAssignments?" + expand,
	} {
		if err := send("GET", address); !errors.Is(err, entra.ErrNotReadOnly) {
			t.Errorf("%s: %v", address, err)
		}
	}
	if arrived != 6 || l.asked.Load() != arrived {
		t.Errorf("%d requests arrived, then %d", arrived, l.asked.Load())
	}
}

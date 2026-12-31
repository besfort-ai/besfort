// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"testing"

	"github.com/besfort-ai/besfort/connectors/fortigate"
	fortichange "github.com/besfort-ai/besfort/internal/change/fortigate"
)

// The half that changes and the half that reads mean the same lists. With another address, a change of an address would be
// looked at as if nothing had changed.
func TestBothHalvesNameTheSameLists(t *testing.T) {
	for object, path := range map[string]string{"rule": fortigate.PathPolicies, "address": fortigate.PathAddresses, "address_group": fortigate.PathAddrGroups, "service": fortigate.PathServices, "service_group": fortigate.PathServiceGroups} {
		if got := fortichange.Path(object); got != path {
			t.Errorf("%s: %q, want %q", object, got, path)
		}
	}
}

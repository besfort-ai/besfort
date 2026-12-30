// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate_test

import (
	"slices"
	"testing"
)

func TestObjectNames(t *testing.T) {
	t.Parallel()
	_, ts, pin := newLab(t)
	c := newClient(t, ts.URL, pin, token)
	for kind, some := range map[string][]string{
		"interface": {"port2", "Inside"},
		"address":   {"Tor-Exit-1", "Tor-Exit-Nodes"},
		"service":   {"HTTPS", "Web Access"},
		"schedule":  {"Migration"},
	} {
		names, err := c.ObjectNames(t.Context(), kind)
		if err != nil {
			t.Errorf("%s: %v", kind, err)
		}
		for _, name := range some {
			if !slices.Contains(names, name) {
				t.Errorf("%s: %s is missing in %q", kind, name, names)
			}
		}
		if slices.Contains(names, "") {
			t.Errorf("%s: a name that nobody sent is in %q", kind, names)
		}
	}
	if _, err := c.ObjectNames(t.Context(), "admin"); err == nil {
		t.Error("it answers for a kind that it doesn't know")
	}
	ts.Close()
	for _, kind := range []string{"interface", "address", "service", "schedule"} {
		if names, err := c.ObjectNames(t.Context(), kind); err == nil {
			t.Errorf("%s: without an answer it has %q", kind, names)
		}
	}
}

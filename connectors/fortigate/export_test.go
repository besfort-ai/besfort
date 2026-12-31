// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"time"

	"github.com/besfort-ai/besfort/pkg/sdk"
)

// TransportForTest exposes the client's transport.
func TransportForTest(c *Client) http.RoundTripper { return c.http.Transport }

// SetNowForTest sets the connector's clock.
func SetNowForTest(c *Connector, now func() time.Time) { c.now = now }

// SetClientNowForTest sets the client's clock.
func SetClientNowForTest(c *Client, now func() time.Time) { c.now = now }

// ReviewIn is Review for a caller who can stop it.
var ReviewIn = review

// LimitForTest makes the review stop after so many names in groups.
func LimitForTest(in ReviewInput, steps int) ReviewInput {
	in.maxSteps = steps
	return in
}

// LookInsideForTest looks into the lists of the policies and returns how many names it went through.
// Limit is the most names, and zero means the usual limit.
func LookInsideForTest(ctx context.Context, policies []Policy, objects map[string]AddressObject, limit int) int {
	b := newAddressBook(objects, false, limit)
	for _, p := range policies {
		p.lookInside(ctx, b, newAddressBook(nil, true, 0))
	}
	return b.steps
}

// SupportDates is the table of Fortinet's dates.
var SupportDates = supportDates

// ObjectsForTest is what a finding is about, with a fingerprint of what its check looked at.
func ObjectsForTest(in ReviewInput, f Finding) map[string]string {
	return ObjectsForTestIn(context.Background(), in, f)
}

// ObjectsForTestIn is the same in a call that can be over.
func ObjectsForTestIn(ctx context.Context, in ReviewInput, f Finding) map[string]string {
	return in.objects(ctx, sdk.Fingerprint(sdk.WithFingerprint(context.Background(), []byte("one"))))(f)
}

// LargeGroupForTest is a group with this many members.
func LargeGroupForTest(name string, members int) map[string]AddressObject {
	out, group := map[string]AddressObject{}, AddressObject{}
	for i := range members {
		n := fmt.Sprintf("%s %d", name, i)
		out[n], group.members = AddressObject{exact: []string{n}}, append(group.members, n)
	}
	out[name] = group
	return out
}

// FieldsForTest are the fields that the relay reads, for each part of a backup.
func FieldsForTest() map[string][]string {
	out := map[string][]string{}
	for part, p := range backupParts {
		out[part] = append(append(slices.Sorted(maps.Keys(p.fields)), p.lists...), backupValues[part]...)
	}
	return out
}

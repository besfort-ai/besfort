// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package connectortest

import (
	"regexp"
	"testing"
)

// raw is what a person can't use: the words of Go about a connection, the address of a request, and a status
// number without a word about it.
var raw = regexp.MustCompile(`dial tcp|(Get|Post|Put|Delete|Head) "|HTTP [0-9]{3}($|[^:0-9]|:\s*$|:[^ ])`)

// Plain fails when the text of an error holds one of these.
func Plain(t testing.TB, text string) {
	t.Helper()
	if found := raw.FindString(text); found != "" {
		t.Errorf("%q in: %s", found, text)
	}
}

// Statuses are the answers without success that a device or a proxy in front of it can give.
var Statuses = []int{201, 204, 301, 302, 307, 400, 401, 403, 404, 405, 408, 409, 424, 429, 500, 501, 502, 503, 504, 599}

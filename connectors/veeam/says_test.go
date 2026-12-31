// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package veeam_test

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/internal/connectortest"
)

func TestEveryAnswerSaysWhatToDo(t *testing.T) {
	const asIs = "check that url is the address"
	says := map[int]string{
		301: "check the port in url", 302: "check the port in url", 307: "check the port in url", 400: "The relay needs", 404: "check the port in url",
		429: "try again in a few minutes", 500: "try again", 501: "try again", 502: "try again", 503: "try again", 504: "try again", 599: "try again",
	}
	for _, q := range []struct {
		path, tool string
		own        map[int]string // what is only said here
	}{
		{signIn, "get_device_status", map[int]string{400: "check the ID and the secret", 401: "check the ID and the secret", 403: "check the ID and the secret"}},
		{clock, "get_device_status", map[int]string{401: "Look at the application", 403: "look at what is between"}},
		{objects, machines, map[int]string{401: "Look at the application", 403: "needs the role Backup Viewer"}},
		{copies, machines, map[int]string{401: "Look at the application", 403: "needs the role Backup Viewer", 404: "ask again"}},
	} {
		// A new server each time, because after a refused sign-in the relay pauses.
		ask := func(status int, want string) {
			t.Helper()
			_, c, _, _ := start(t, func(w http.ResponseWriter, r *http.Request) bool {
				if r.URL.Path != q.path {
					return false
				}
				if status == 0 {
					panic(http.ErrAbortHandler)
				}
				w.WriteHeader(status)
				_, _ = io.WriteString(w, "zebra")
				return true
			})
			said, err := call(t.Context(), c, q.tool, `{}`)
			if err != nil {
				said = err.Error()
			} else if q.path != copies { // there, each machine has its own reason
				t.Errorf("%s, %d: no error", q.path, status)
			}
			connectortest.Plain(t, said)
			if !strings.Contains(said, want) || strings.Contains(said, "zebra") {
				t.Errorf("%s, %d: %s, want %q", q.path, status, said, want)
			}
		}
		for _, status := range connectortest.Statuses {
			want := asIs
			if says[status] != "" {
				want = says[status]
			}
			if q.own[status] != "" {
				want = q.own[status]
			}
			ask(status, want)
		}
		ask(0, "try again")
	}
}

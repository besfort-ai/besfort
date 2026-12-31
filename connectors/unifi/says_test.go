// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package unifi_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/internal/connectortest"
)

func TestEveryAnswerSaysWhatToDo(t *testing.T) {
	status, broken := 0, false
	_, c, _, _ := start(t, func(w http.ResponseWriter, _ *http.Request) {
		if broken {
			panic(http.ErrAbortHandler)
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte("zebra"))
	})
	ask := func(want string) {
		t.Helper()
		_, err := call(t, c, "list_vlans", `{}`)
		if err == nil {
			t.Fatalf("%d: no error", status)
		}
		connectortest.Plain(t, err.Error())
		if !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "zebra") {
			t.Errorf("%d: %v, want %q", status, err, want)
		}
	}
	says := map[int]string{
		401: "make a new key", 403: "make a new key", 404: "update", 429: "try again in a few minutes",
		301: "check that url", 302: "check that url", 500: "try again in a minute", 503: "try again in a minute",
	}
	for _, status = range connectortest.Statuses {
		ask(says[status])
	}
	status, broken = 0, true
	ask("try again")
}

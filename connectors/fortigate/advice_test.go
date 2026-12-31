// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate_test

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/connectors/fortigate"
	"github.com/besfort-ai/besfort/internal/connectortest"
)

func TestEveryAnswerSaysWhatToDo(t *testing.T) {
	t.Parallel()
	status, broken := 0, false
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if broken {
			panic(http.ErrAbortHandler)
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, "zebra")
	}))
	ts.Config.ErrorLog = log.New(io.Discard, "", 0)
	ts.StartTLS()
	defer ts.Close()
	pin := sha256.Sum256(ts.Certificate().Raw)
	// A new client each time, because after a refused key the relay pauses.
	ask := func(want string) {
		t.Helper()
		c, err := fortigate.NewClient(fortigate.DeviceConfig{Name: "edge", URL: ts.URL, Token: "made-up", PinSHA256: hex.EncodeToString(pin[:])})
		if err != nil {
			t.Fatal(err)
		}
		_, err = c.Policies(t.Context())
		if err == nil {
			t.Fatalf("%d: no error", status)
		}
		connectortest.Plain(t, err.Error())
		if !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "zebra") {
			t.Errorf("%d: %v, want %q", status, err, want)
		}
	}
	says := map[int]string{
		400: "check vdom", 401: "token refused", 403: "permission denied", 404: "update", 424: "check vdom", 429: "wait a few minutes",
		301: "check that the address", 302: "check that the address", 500: "try again in a minute", 503: "try again in a minute",
	}
	for _, status = range connectortest.Statuses {
		ask(says[status])
	}
	status, broken = 0, true
	ask("try again")
}

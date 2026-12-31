// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense_test

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/connectors/opnsense"
	"github.com/besfort-ai/besfort/internal/connectortest"
)

func TestEveryAnswerSaysWhatToDo(t *testing.T) {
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
	cl, err := opnsense.NewClient(opnsense.DeviceConfig{Name: "edge", URL: ts.URL, Key: "key", Secret: "made-up", PinSHA256: hex.EncodeToString(pin[:])})
	if err != nil {
		t.Fatal(err)
	}
	c, err := opnsense.New(cl)
	if err != nil {
		t.Fatal(err)
	}
	ask := func(want string) {
		t.Helper()
		_, err := c.Devices()[0].Check(t.Context())
		if err == nil {
			t.Fatalf("%d: no error", status)
		}
		connectortest.Plain(t, err.Error())
		if !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "zebra") {
			t.Errorf("%d: %v, want %q", status, err, want)
		}
	}
	says := map[int]string{
		401: "make a new API key", 403: "needs the right", 404: "update", 429: "try again in a few minutes",
		301: "check that url", 302: "check that url", 500: "try again in a minute", 503: "try again in a minute",
	}
	for _, status = range connectortest.Statuses {
		ask(says[status])
	}
	status, broken = 0, true
	ask("try again")
}

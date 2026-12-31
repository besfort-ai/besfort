// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package apidevices_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/connectors/apidevices"
	"github.com/besfort-ai/besfort/internal/connectortest"
)

func TestEveryAnswerSaysWhatToDo(t *testing.T) {
	says := map[int]string{
		401: "look at the key", 403: "look at the key", 404: "doesn't know this path", 429: "Don't ask it again now", 503: "Don't ask it again now",
		301: "doesn't follow it", 302: "doesn't follow it", 500: "try again later", 502: "try again later", 400: "documentation", 405: "documentation",
	}
	for _, status := range connectortest.Statuses {
		d := start(t, apidevices.DeviceConfig{}, func(w http.ResponseWriter, _ *http.Request) bool {
			w.WriteHeader(status)
			_, _ = w.Write([]byte("zebra"))
			return true
		})
		_, err := d.client.Get(t.Context(), "/api/v1/status")
		if err == nil {
			t.Fatalf("%d: no error", status)
		}
		connectortest.Plain(t, err.Error())
		if !strings.Contains(err.Error(), says[status]) || strings.Contains(err.Error(), "zebra") {
			t.Errorf("%d: %v, want %q", status, err, says[status])
		}
	}
	d := start(t, apidevices.DeviceConfig{}, func(http.ResponseWriter, *http.Request) bool { panic(http.ErrAbortHandler) })
	if _, err := d.client.Get(t.Context(), "/api/v1/status"); err == nil || !strings.Contains(err.Error(), "try again") {
		t.Errorf("it broke off: %v", err)
	} else {
		connectortest.Plain(t, err.Error())
	}
}

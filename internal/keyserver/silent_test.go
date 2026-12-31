// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package keyserver

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/internal/devicetls/silent"
)

// The key server is not too slow when the name server says nothing.
func TestSilentNameServer(t *testing.T) {
	silent.NameServer(t)
	s, err := New("OpenBao", "openbao", "https://bao.example.lan", "", "", 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Ask(t.Context(), http.MethodGet, "/", nil, nil, nil, nil); err == nil || !strings.Contains(err.Error(), "could not say where bao.example.lan is") {
		t.Error(err)
	}
}

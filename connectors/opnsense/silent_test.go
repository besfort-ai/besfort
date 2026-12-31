// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense_test

import (
	"strings"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/connectors/opnsense"
	"github.com/besfort-ai/besfort/internal/devicetls/silent"
)

// The device is not too slow when the name server says nothing.
func TestSilentNameServer(t *testing.T) {
	silent.NameServer(t)
	c, err := opnsense.NewClient(opnsense.DeviceConfig{Name: "a", URL: "https://fw.example.lan", Key: "k", Secret: "s", Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	con, err := opnsense.New(c)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := con.Devices()[0].Check(t.Context()); err == nil || !strings.Contains(err.Error(), "could not say where fw.example.lan is") {
		t.Error(err)
	}
}

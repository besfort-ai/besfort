// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: Apache-2.0

package mcpserver_test

import (
	"log/slog"
	"testing"

	"github.com/besfort-ai/besfort/internal/mcpserver"
	"github.com/besfort-ai/besfort/pkg/link"
)

// An AI needn't know the maker's name to see what a device is.
func TestTheListSaysWhatADeviceIs(t *testing.T) {
	devices := owner{{Name: "office", Type: "OPNsense", Kind: "firewall"}}
	tools, err := mcpserver.NewTools(mcpserver.Options{Audit: &memAudit{}, Logger: slog.New(slog.DiscardHandler)}, devices)
	if err != nil {
		t.Fatal(err)
	}
	res := tools.RunLink(t.Context(), link.Call{Tool: "list_devices"})
	const want = `[{"kind":"firewall","name":"office","type":"OPNsense"}]`
	if res.Failed || len(res.Texts) != 1 || res.Texts[0] != want {
		t.Errorf("%+v", res)
	}
}

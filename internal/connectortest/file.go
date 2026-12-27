// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package connectortest

import (
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

// CAFile writes certificates into a file that the relay takes as ca_file on every system.
func CAFile(t *testing.T, certs ...[]byte) string {
	t.Helper()
	var all []byte
	for _, der := range certs {
		all = append(all, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	path := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(path, all, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := closeFile(t, path); err != nil {
		t.Fatal(err)
	}
	return path
}

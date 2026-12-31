// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package config

import (
	"path/filepath"

	"github.com/besfort-ai/besfort/internal/secrets"
)

// windowsPath is in ProgramData for the service and Administrators, and in the person's own
// folder for everybody else. Without a folder it is the current one, as on other systems.
func windowsPath() string {
	dir, err := secrets.Folder()
	if err != nil {
		dir = "."
	}
	return filepath.Join(dir, "config.json")
}

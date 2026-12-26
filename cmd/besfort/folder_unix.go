// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

//go:build !windows

package main

import (
	"fmt"
	"os"
	"path/filepath"
)

// closedFolder makes sure that not everybody on this computer gets to a socket in this folder.
func closedFolder(path string) error {
	dir := filepath.Dir(path)
	info, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if info.Mode().Perm()&0o007 != 0 {
		return fmt.Errorf("everybody on this computer can open the folder %s, and so ask this relay. Take that right away, for example with chmod 750", dir)
	}
	return nil
}

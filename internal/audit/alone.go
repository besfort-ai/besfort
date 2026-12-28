// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package audit

import "os"

// Alone runs do while no other relay program holds the lock on this file.
func Alone(f *os.File, do func() error) error {
	if err := lock(f); err != nil {
		return err
	}
	defer unlock(f)
	return do()
}

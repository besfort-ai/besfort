//go:build windows

// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package change

import "errors"

// syncDir does nothing: Windows can't do this for a folder.
func syncDir(string) error { return nil }

// small is not there on Windows: the relay only reads there.
func small(string, int64) ([]byte, error) { return nil, errors.ErrUnsupported }

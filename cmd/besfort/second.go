// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"github.com/besfort-ai/besfort/internal/change"
	"github.com/besfort-ai/besfort/internal/change/second"
)

// With "signatures": 2 in changes.json, two people have to sign a change.
func init() { change.Extra = second.Addition() }

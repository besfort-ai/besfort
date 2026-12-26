// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

//go:build !race

package fortigate_test

// every is one here: a test with thousands of files takes all of them. See every_race_test.go.
const every = 1

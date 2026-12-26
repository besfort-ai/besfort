// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

//go:build race

package fortigate_test

// every is more than one here, because the race detector makes a test many times slower. A test with thousands of files then
// takes one out of so many, always the same ones. The run without it takes all.
const every = 13

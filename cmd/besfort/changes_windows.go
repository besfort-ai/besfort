//go:build windows

// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import "errors"

// onlyForAdmins refuses every change: on Windows, the relay only reads.
func onlyForAdmins(string) error { return errors.New("changes don't work on Windows") }

func checkRights(string) error { return errors.New("changes don't work on Windows") }

func putInPlace(string, string, []byte) error { return errors.New("changes don't work on Windows") }

func checkFiles(string, ...string) error { return errors.New("changes don't work on Windows") }
func asAdmin() error                     { return errors.New("changes don't work on Windows") }
func asOwner(string, func() error) error { return errors.New("changes don't work on Windows") }

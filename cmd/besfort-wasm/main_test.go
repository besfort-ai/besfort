// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

//go:build !js

package main_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// The browser build is compiled as a release is and then asked from Node.js, as a page would ask it.
func TestBrowserBuild(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node.js is not installed")
	}
	wasm := filepath.Join(t.TempDir(), "besfort-check.wasm")
	build := exec.Command("go", "build", "-trimpath", "-ldflags=-s -w", "-o", wasm, ".")
	build.Env = append(os.Environ(), "GOOS=js", "GOARCH=wasm")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	root, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		t.Fatal(err)
	}
	support := filepath.Join(string(root[:len(root)-1]), "lib", "wasm", "wasm_exec.js")
	if out, err := exec.Command(node, "testdata/smoke.mjs", support, wasm, "testdata/sample-7.4.conf").CombinedOutput(); err != nil {
		t.Fatalf("smoke test: %v\n%s", err, out)
	}
}

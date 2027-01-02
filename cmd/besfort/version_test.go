// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestShownVersion(t *testing.T) {
	for version, want := range map[string]string{
		"v0.3.1": "v0.3.1", "v10.20.30": "v10.20.30",
		"commit 3a11bb5c0827":                  "commit 3a11bb5c0827, not a release",
		"commit 3a11bb5c0827 with changes":     "commit 3a11bb5c0827 with changes, not a release",
		"v0.3.2-0.20261226120000-3a11bb5c0827": "v0.3.2-0.20261226120000-3a11bb5c0827, not a release",
		"v0.3.1+dirty":                         "v0.3.1+dirty, not a release",
		"unknown":                              "unknown, not a release",
	} {
		if got := shownVersion(version); got != want {
			t.Errorf("%s: %s, want %s", version, got, want)
		}
	}
}

// The version stands where somebody looks who asks for help or passes a report on.
func TestVersionIsEasyToSee(t *testing.T) {
	want := "besfort " + shownVersion(version)
	cfg := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(cfg, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, errOut, _ := runCLI(t, "--config", cfg, "check"); !strings.HasPrefix(out, want+"\n") {
		t.Errorf("check: %s %s", out, errOut)
	}
	// Somebody whose config is wrong needs help most.
	if out, _, code := runCLI(t, "--config", cfg+"x", "check"); code == 0 || out != want+"\n" {
		t.Errorf("check without a config: %d %s", code, out)
	}
	if _, errOut, _ := runCLI(t, "--help"); !strings.Contains(errOut, "\nVersion: "+shownVersion(version)+"\n") || strings.Contains(errOut, "%!") {
		t.Errorf("help: %s", errOut)
	}
}

// The first page names the newest release, and the link leads to the same one.
func TestReadmeNamesTheRelease(t *testing.T) { newestRelease(t) }

func newestRelease(t *testing.T) string {
	t.Helper()
	text, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	line := regexp.MustCompile(`(?m)^The newest release is \[(v[0-9.]+)\]\(https://github\.com/besfort-ai/besfort/releases/tag/(v[0-9.]+)\), released on [0-9]{1,2} [A-Z][a-z]+ 20[0-9]{2}\.`)
	m := line.FindStringSubmatch(string(text))
	if m == nil || m[1] != m[2] || !releaseRE.MatchString(m[1]) {
		t.Fatalf("the README should name the newest release with its link and its date: %q", m)
	}
	return m[1]
}

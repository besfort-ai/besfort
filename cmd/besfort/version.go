// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"cmp"
	"regexp"
	"runtime/debug"
)

// number is the number of a release. scripts/release.sh and Formula/besfort.rb set it when they build one.
var number string

// version is what the relay says about itself, also to the server and in the audit file.
var version = cmp.Or(number, builtFrom(debug.ReadBuildInfo()))

var releaseRE = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+$`)

// shownVersion is a version for a person. It says so when the program is no release.
func shownVersion(version string) string {
	if releaseRE.MatchString(version) {
		return version
	}
	return version + ", not a release"
}

// builtFrom names the source of a program without a number, as far as Go wrote it down.
func builtFrom(info *debug.BuildInfo, ok bool) string {
	if !ok {
		return "unknown"
	}
	commit, changed := "", ""
	for _, s := range info.Settings {
		switch {
		case s.Key == "vcs.revision":
			commit = s.Value[:min(12, len(s.Value))]
		case s.Key == "vcs.modified" && s.Value == "true":
			changed = " with changes"
		}
	}
	if commit != "" {
		return "commit " + commit + changed
	}
	// "go install" with a version leaves no commit, but the version of the module.
	if v := info.Main.Version; v != "" && v != "(devel)" {
		return v
	}
	return "unknown"
}

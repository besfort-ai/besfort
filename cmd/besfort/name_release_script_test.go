// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// scripts/name-release.sh on a small repository with a made-up release.
func TestNameReleaseScript(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the script runs on the Linux runner of the release")
	}
	before := map[string]string{
		"README.md":       "# Besfort\n\nThe newest release is [v0.1.0](https://github.com/besfort-ai/besfort/releases/tag/v0.1.0), released on 1 May 2026. `besfort --version` shows yours.\n",
		"docs/start.md":   "For example `besfort-v0.1.0-windows-amd64.zip`.\n\nThe newest\nrelease, v0.1.0, doesn't have. Such a part begins with **Not in v0.1.0**.\n\nIn v0.1.0 and older it was so.\n",
		"CONTRIBUTING.md": "`git show v0.1.0:docs/checks.md` shows them.\n",
		"docs/checks.md":  "# Checks\n\n### FGT-001: One\n\n### VEE-002: Two\n",
		"cmd/besfort/testdata/released-checks.txt": "v0.1.0\nFGT-001\n",
	}
	script, err := os.ReadFile("../../scripts/name-release.sh")
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	write := func(path, text string) {
		t.Helper()
		full := filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for path, text := range before {
		write(path, text)
	}
	write("scripts/name-release.sh", string(script))
	git := func(args ...string) {
		t.Helper()
		args = append([]string{"-C", root, "-c", "user.name=t", "-c", "user.email=t@example.com",
			"-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false"}, args...)
		if out, err := exec.CommandContext(t.Context(), "git", args...).CombinedOutput(); err != nil {
			t.Fatalf("git: %v\n%s", err, out)
		}
	}
	git("init", "-q")
	git("add", ".")
	git("commit", "-qm", "release")
	git("tag", "v0.2.0")
	// A check that came after the release doesn't count for it.
	write("docs/checks.md", before["docs/checks.md"]+"\n### AD-003: Later\n")

	run := func(args ...string) (string, error) {
		out, err := exec.CommandContext(t.Context(), "bash",
			append([]string{filepath.Join(root, "scripts/name-release.sh")}, args...)...).CombinedOutput()
		return string(out), err
	}
	read := func(path string) string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(root, path))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}

	for _, args := range [][]string{{"0.2.0", "2026-06-03"}, {"v0.3.0", "2026-06-03"}, {"v0.2.0", "June"}} {
		if out, err := run(args...); err == nil || !strings.Contains(out, "Nothing changed") {
			t.Errorf("%q should be refused: %v\n%s", args, err, out)
		}
		if read("README.md") != before["README.md"] {
			t.Fatalf("%q changed the README", args)
		}
	}

	if out, err := run("v0.2.0", "2026-06-03"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for path, want := range map[string]string{
		"README.md":       "# Besfort\n\nThe newest release is [v0.2.0](https://github.com/besfort-ai/besfort/releases/tag/v0.2.0), released on 3 June 2026. `besfort --version` shows yours.\n",
		"docs/start.md":   "For example `besfort-v0.2.0-windows-amd64.zip`.\n\nThe newest\nrelease, v0.2.0, doesn't have. Such a part begins with **Not in v0.2.0**.\n\nIn v0.1.0 and older it was so.\n",
		"CONTRIBUTING.md": "`git show v0.2.0:docs/checks.md` shows them.\n",
		"cmd/besfort/testdata/released-checks.txt": "v0.2.0\nFGT-001\nVEE-002\n",
	} {
		if got := read(path); got != want {
			t.Errorf("%s:\n%s\nwant:\n%s", path, got, want)
		}
	}
}

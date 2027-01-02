// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"crypto/sha256"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

// scripts/homebrew-scoop.sh against a made-up release: curl and git are stand-ins that read from a folder.
func TestHomebrewScoopScript(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a script for a shell of Linux or macOS")
	}
	const commit, tagObject = "1111111111111111111111111111111111111111", "2222222222222222222222222222222222222222"
	const number = "v9.8.7"
	amd, arm := "besfort-"+number+"-windows-amd64.zip", "besfort-"+number+"-windows-arm64.zip"
	sum := func(s string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(s))) }
	good := map[string]string{
		amd:          "amd64 program",
		arm:          "arm64 program",
		"SHA256SUMS": sum("amd64 program") + "  " + amd + "\n" + sum("arm64 program") + "  " + arm + "\n",
		"tags":       tagObject + "\trefs/tags/" + number + "\n" + commit + "\trefs/tags/" + number + "^{}\n",
	}
	text, err := os.ReadFile("../../bucket/besfort.json")
	if err != nil {
		t.Fatal(err)
	}
	manifest := string(text)
	hashFirst := regexp.MustCompile(`(?m)^( +"url": .*\n)( +"hash": .*\n)`).ReplaceAllString(manifest, "$2$1")
	for _, c := range []struct {
		name, argument string
		change         map[string]string // "" takes a file away
		says           string            // "" when the script has to succeed
	}{
		{name: "annotated tag", argument: number},
		{name: "plain tag", argument: number, change: map[string]string{"tags": commit + "\trefs/tags/" + number + "\n"}},
		{name: "no version", argument: "9.8.7", says: "must look like"},
		{name: "not published", argument: number, change: map[string]string{"SHA256SUMS": ""}, says: "not published"},
		{name: "zip missing", argument: number, change: map[string]string{arm: ""}, says: "could not be downloaded"},
		{name: "other zip", argument: number, change: map[string]string{amd: "another program"}, says: "is not the file"},
		{name: "no sum", argument: number, change: map[string]string{"SHA256SUMS": sum("amd64 program") + "  " + amd + "\n"}, says: "exactly one SHA-256"},
		{name: "two sums", argument: number, change: map[string]string{"SHA256SUMS": good["SHA256SUMS"] + good["SHA256SUMS"]}, says: "exactly one SHA-256"},
		{name: "no tag", argument: number, change: map[string]string{"tags": ""}, says: "has no tag"},
		{name: "other formula", argument: number, change: map[string]string{"formula": "class Besfort < Formula\nend\n"}, says: "does not have the lines"},
		{name: "other zip name in the manifest", argument: number, change: map[string]string{"manifest": strings.Replace(manifest, "-windows-arm64.zip", "-win-arm64.zip", 1)}, says: "does not have the lines"},
		{name: "one zip twice in the manifest", argument: number, change: map[string]string{"manifest": strings.Replace(manifest, "-windows-arm64.zip", "-windows-amd64.zip", 1)}, says: "does not have the lines"},
		{name: "sum before its zip in the manifest", argument: number, change: map[string]string{"manifest": hashFirst}, says: "does not have the lines"},
	} {
		t.Run(c.name, func(t *testing.T) {
			root := t.TempDir()
			write := func(path, text string, mode os.FileMode) {
				path = filepath.Join(root, path)
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(text), mode); err != nil {
					t.Fatal(err)
				}
			}
			before := map[string]string{}
			for _, path := range []string{"scripts/homebrew-scoop.sh", "Formula/besfort.rb", "bucket/besfort.json", "README.md"} {
				b, err := os.ReadFile("../../" + path)
				if err != nil {
					t.Fatal(err)
				}
				before[path] = string(b)
			}
			if f := c.change["formula"]; f != "" {
				before["Formula/besfort.rb"] = f
			}
			if m := c.change["manifest"]; m != "" {
				before["bucket/besfort.json"] = m
			}
			for path, text := range before {
				write(path, text, 0o644)
			}
			for name, text := range good {
				if other, ok := c.change[name]; ok {
					text = other
				}
				if text != "" {
					write("release/"+name, text, 0o644)
				}
			}
			// Called as curl ... -o FILE ADDRESS and as git ls-remote REPOSITORY NAMES.
			write("bin/curl", `#!/bin/sh
while [ $# -gt 1 ]; do [ "$1" != -o ] || out=$2; shift; done
case $1 in `+releaseFiles+number+`/*) cp "$RELEASE/${1##*/}" "$out" 2>/dev/null ;; *) exit 22 ;; esac
`, 0o755)
			write("bin/git", "#!/bin/sh\ncat \"$RELEASE/tags\" 2>/dev/null || true\n", 0o755)

			cmd := exec.CommandContext(t.Context(), "bash", filepath.Join(root, "scripts/homebrew-scoop.sh"), c.argument)
			cmd.Env = append(os.Environ(), "PATH="+filepath.Join(root, "bin")+":"+os.Getenv("PATH"), "RELEASE="+filepath.Join(root, "release"))
			out, err := cmd.CombinedOutput()
			if c.says != "" {
				if err == nil || !strings.Contains(string(out), c.says) {
					t.Fatalf("want an error with %q: %v %s", c.says, err, out)
				}
				for path, text := range before {
					if b, _ := os.ReadFile(filepath.Join(root, path)); string(b) != text {
						t.Errorf("%s changed although the script refused", path)
					}
				}
				return
			}
			if err != nil {
				t.Fatalf("%v %s", err, out)
			}
			written, revision, zips := packages(t, root)
			got := map[string]string{}
			for _, zip := range zips {
				got[zip.URL] = zip.Hash
			}
			want := map[string]string{releaseFiles + number + "/" + amd: sum("amd64 program"), releaseFiles + number + "/" + arm: sum("arm64 program")}
			if written != number || revision != commit || !maps.Equal(got, want) {
				t.Errorf("written: %s %s %v", written, revision, got)
			}
		})
	}
}

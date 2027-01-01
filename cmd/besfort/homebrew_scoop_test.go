// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

const releaseFiles = "https://github.com/besfort-ai/besfort/releases/download/"

type scoopZip struct {
	URL        string `json:"url"`
	Hash       string `json:"hash"`
	ExtractDir string `json:"extract_dir"`
}

// packages reads Formula/besfort.rb and bucket/besfort.json below root. It fails unless both name the same release
// and have sums and a commit in the right form.
func packages(t *testing.T, root string) (number, commit string, zips []scoopZip) {
	t.Helper()
	formula, err := os.ReadFile(filepath.Join(root, "Formula/besfort.rb"))
	if err != nil {
		t.Fatal(err)
	}
	source := regexp.MustCompile(`(?m)^  url "https://github\.com/besfort-ai/besfort\.git",\n +tag: +"(v[0-9.]+)",\n +revision: +"([0-9a-f]{40})"$`)
	m := source.FindStringSubmatch(string(formula))
	if m == nil || !releaseRE.MatchString(m[1]) {
		t.Fatalf("the formula should build from a release tag, pinned to its commit: %q", m)
	}
	number, commit = m[1], m[2]

	text, err := os.ReadFile(filepath.Join(root, "bucket/besfort.json"))
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		Version      string              `json:"version"`
		Architecture map[string]scoopZip `json:"architecture"`
	}
	if err := json.Unmarshal(text, &manifest); err != nil {
		t.Fatal(err)
	}
	if "v"+manifest.Version != number {
		t.Errorf("the manifest is for %q, the formula for %s", manifest.Version, number)
	}
	if len(manifest.Architecture) != 2 {
		t.Errorf("the manifest should have the two zips for Windows, not %d", len(manifest.Architecture))
	}
	for scoop, arch := range map[string]string{"64bit": "amd64", "arm64": "arm64"} {
		zip := manifest.Architecture[scoop]
		folder := "besfort-" + number + "-windows-" + arch
		if zip.URL != releaseFiles+number+"/"+folder+".zip" || zip.ExtractDir != folder {
			t.Errorf("%s: %q in folder %q, want %s of %s", scoop, zip.URL, zip.ExtractDir, folder, number)
		}
		if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(zip.Hash) {
			t.Errorf("%s: %q is not a SHA-256", scoop, zip.Hash)
		}
		zips = append(zips, zip)
	}
	return number, commit, zips
}

// Homebrew and Scoop can be behind the newest release that the README names, but never ahead of it.
func TestHomebrewAndScoopNameOneRelease(t *testing.T) {
	number, _, _ := packages(t, "../..")
	if newest := newestRelease(t); slices.Compare(releaseParts(t, number), releaseParts(t, newest)) > 0 {
		t.Errorf("Homebrew and Scoop install %s, but the README names %s as the newest release", number, newest)
	}
}

// releaseParts gives the three numbers of a release, so that v0.10.0 comes after v0.9.2.
func releaseParts(t *testing.T, number string) []int {
	t.Helper()
	parts := make([]int, 3)
	if _, err := fmt.Sscanf(number, "v%d.%d.%d", &parts[0], &parts[1], &parts[2]); err != nil {
		t.Fatalf("%s: %v", number, err)
	}
	return parts
}

// The files of a draft have no public address, so this passes only for a published release.
func TestHomebrewAndScoopFilesArePublished(t *testing.T) {
	if testing.Short() {
		t.Skip("asks github.com")
	}
	number, commit, zips := packages(t, "../..")
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	fetch := func(address string) []byte {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		body, err := io.ReadAll(res.Body)
		if err != nil || res.StatusCode != http.StatusOK {
			t.Fatalf("%s: %s %v", address, res.Status, err)
		}
		return body
	}
	sums := "\n" + string(fetch(releaseFiles+number+"/SHA256SUMS"))
	for _, zip := range zips {
		name := zip.URL[strings.LastIndex(zip.URL, "/")+1:]
		if !strings.Contains(sums, "\n"+zip.Hash+"  "+name+"\n") {
			t.Errorf("SHA256SUMS of %s does not have %s for %s", number, zip.Hash, name)
		}
		if got := fmt.Sprintf("%x", sha256.Sum256(fetch(zip.URL))); got != zip.Hash {
			t.Errorf("%s has the SHA-256 %s, not %s", name, got, zip.Hash)
		}
	}

	// An annotated tag has a second line, which ends in ^{}, with its commit.
	out, err := exec.CommandContext(ctx, "git", "ls-remote", "https://github.com/besfort-ai/besfort",
		"refs/tags/"+number, "refs/tags/"+number+"^{}").Output()
	if err != nil {
		t.Fatal(err)
	}
	tagged := ""
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if object, ref, ok := strings.Cut(line, "\t"); ok && (tagged == "" || strings.HasSuffix(ref, "^{}")) {
			tagged = object
		}
	}
	if tagged != commit {
		t.Errorf("the tag %s is at %q, the formula names %s", number, tagged, commit)
	}
}

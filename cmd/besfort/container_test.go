// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"os"
	"strings"
	"testing"
)

// A registry shows what an image is from its labels. By the source, GitHub's registry links the image to this repository.
func TestImageSaysWhereItIsFrom(t *testing.T) {
	for _, file := range []string{"container/Dockerfile", "Dockerfile"} {
		text, err := os.ReadFile("../../" + file)
		if err != nil {
			t.Fatal(err)
		}
		for _, label := range []string{
			`org.opencontainers.image.source="https://github.com/besfort-ai/besfort"`,
			`org.opencontainers.image.description="`,
			`org.opencontainers.image.licenses="MIT AND Apache-2.0"`,
		} {
			if !strings.Contains(string(text), label) {
				t.Errorf("%s has no label %s", file, label)
			}
		}
	}
}

// The image that is built from the source has the same base, user and notices as the one of a release, and starts
// without a config.
func TestImageFromSource(t *testing.T) {
	release, err := os.ReadFile("../../container/Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	source, err := os.ReadFile("../../Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(release), "\n") {
		if (strings.HasPrefix(line, "FROM ") || strings.HasPrefix(line, "USER ")) && !strings.Contains(string(source), line+"\n") {
			t.Errorf("Dockerfile has no line %s", line)
		}
	}
	for _, want := range []string{
		"LICENSE NOTICE THIRD_PARTY_NOTICES /usr/share/doc/besfort-relay/\n",
		`org.opencontainers.image.title="`,
		`ENTRYPOINT ["/usr/local/bin/besfort"]`,
		`CMD ["mcp", "--catalog"]`,
	} {
		if !strings.Contains(string(source), want) {
			t.Errorf("Dockerfile has no %s", want)
		}
	}
}

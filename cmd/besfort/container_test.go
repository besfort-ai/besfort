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
	text, err := os.ReadFile("../../container/Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	for _, label := range []string{
		`org.opencontainers.image.source="https://github.com/besfort-ai/besfort"`,
		`org.opencontainers.image.description="`,
		`org.opencontainers.image.licenses="MIT AND Apache-2.0"`,
	} {
		if !strings.Contains(string(text), label) {
			t.Errorf("container/Dockerfile has no label %s", label)
		}
	}
}

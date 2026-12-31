// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	_ "embed"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	packageName = "besfort-relay"
	homepage    = "https://github.com/besfort-ai/besfort"
	summary     = "Lets AI assistants ask about firewalls and other devices"
	description = `The Besfort relay runs on a computer in your network and lets an AI assistant
read your firewalls and other devices. The relay changes nothing by default.
If you turn it on, it can make changes, one at a time, after you approve each one.
What it can change: https://github.com/besfort-ai/besfort/blob/main/docs/change-rules.md

This package brings the program besfort and a systemd service, which stays off
until you connect the relay to a Besfort server.`
	docs = "/usr/share/doc/" + packageName
)

// What the package runs on the computer. Both kinds of packages use the same two scripts.
var (
	//go:embed after-install.sh
	afterInstall string
	//go:embed before-remove.sh
	beforeRemove string
)

// entry is one file or folder of a package.
type entry struct {
	path   string
	folder bool
	mode   int64
	data   []byte
}

// one is what goes into the packages for one kind of processor.
type one struct {
	version string // 0.1.0
	arch    string // amd64
	entries []entry
	at      time.Time
}

var folderName = regexp.MustCompile(`^besfort-v(\d+\.\d+\.\d+)-linux-(amd64|arm64)$`)

// packages makes FOLDER.deb and FOLDER.rpm.
func packages(folder string, at time.Time) error {
	m := folderName.FindStringSubmatch(filepath.Base(folder))
	if m == nil {
		return fmt.Errorf("%s: want a folder like besfort-v0.1.0-linux-amd64", filepath.Base(folder))
	}
	p := one{version: m[1], arch: m[2], at: at}
	root, err := os.OpenRoot(folder)
	if err != nil {
		return err
	}
	defer root.Close()
	for _, f := range []struct {
		from, to string
		mode     int64
	}{ // sorted by place, because rpm looks for a file by halving the list
		{"besfort", "/usr/bin/besfort", 0o755},
		{"besfort.service", "/usr/lib/systemd/system/besfort.service", 0o644},
		{"", docs, 0o755},
		{"LICENSE", docs + "/LICENSE", 0o644},
		{"NOTICE", docs + "/NOTICE", 0o644},
		{"THIRD_PARTY_NOTICES", docs + "/THIRD_PARTY_NOTICES", 0o644},
	} {
		e := entry{path: f.to, folder: f.from == "", mode: f.mode}
		if !e.folder {
			if e.data, err = root.ReadFile(f.from); err != nil {
				return err
			}
		}
		if f.from == "besfort.service" {
			// /usr/local is for what people copy there themselves.
			const theirs, ours = "ExecStart=/usr/local/bin/besfort ", "ExecStart=/usr/bin/besfort "
			if bytes.Count(e.data, []byte(theirs)) != 1 {
				return fmt.Errorf("besfort.service: %q is not there once", strings.TrimSpace(theirs))
			}
			e.data = bytes.Replace(e.data, []byte(theirs), []byte(ours), 1)
		}
		p.entries = append(p.entries, e)
	}
	for end, build := range map[string]func(one) ([]byte, error){".deb": deb, ".rpm": rpm} {
		b, err := build(p)
		if err != nil {
			return fmt.Errorf("%s: %w", end, err)
		}
		if err := os.WriteFile(folder+end, b, 0o644); err != nil { //nolint:gosec // everybody may read a release
			return err
		}
	}
	return nil
}

// size is how much room the files take, in bytes.
func (p one) size() int {
	var n int
	for _, e := range p.entries {
		n += len(e.data)
	}
	return n
}

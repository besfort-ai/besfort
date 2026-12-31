// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/config"
)

// Without changes.json, the relay has no tool that prepares a change, looks for no second key and approves nothing.
func TestChangesAreOff(t *testing.T) {
	folder := t.TempDir()
	path := filepath.Join(folder, "config.json")
	record := filepath.ToSlash(filepath.Join(folder, "audit.jsonl"))
	if err := os.WriteFile(path, []byte(`{"audit_file": "`+record+`",
		"fortigate": [{"name": "fw1", "url": "https://192.0.2.1", "vdom": "root", "credential": "env:NO_SUCH_KEY"}],
		"opnsense": [{"name": "fw2", "url": "https://192.0.2.2", "user": "k", "credential": "env:NO_SUCH_KEY"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := setUp(t.Context(), path, cfg)
	if err != nil {
		t.Fatal(err)
	}
	log, err := audit.Open(cfg.AuditFile)
	if err != nil {
		t.Fatal(err)
	}
	with, err := changeTools(t.Context(), path, cfg, log, slog.New(slog.DiscardHandler), loaded.all())
	if err != nil || !reflect.DeepEqual(with, loaded.all()) {
		t.Errorf("not the same connectors as before: %v", err)
	}
	for _, c := range with {
		for _, tool := range c.Tools() {
			if strings.Contains(tool.Name, "change") || strings.Contains(tool.Name, "approve") {
				t.Errorf("%s is there", tool.Name)
			}
		}
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"approve"}, {"approve", "X"}, {"approve", "--back", "X"}, {"approver", "add"}} {
		if out, errOut, code := runCLI(t, append([]string{"--config", path}, args...)...); code != 1 || !strings.Contains(errOut, "changes are off on this relay") {
			t.Errorf("%v: %d %s %s", args, code, out, errOut)
		}
	}
	if _, err := os.Stat(changesDir(cfg)); !os.IsNotExist(err) {
		t.Errorf("there is a folder for changes: %v", err)
	}
}

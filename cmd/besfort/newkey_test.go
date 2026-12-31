// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/besfort-ai/besfort/mock/fortios"
)

// A new key in the order of docs/fortigate-setup.md: a second admin, store its key, check, start the
// relay again, delete the old admin. The FortiGate never sees a key that it refuses.
func TestNewKeyWithoutARefusedOne(t *testing.T) {
	const before, after = "old-admin-key", "new-admin-key"
	admins := map[string]http.Handler{}
	for _, key := range []string{before, after} {
		m, err := fortios.New(key)
		if err != nil {
			t.Fatal(err)
		}
		admins["Bearer "+key] = m
	}
	var deleted atomic.Bool
	var refused, withOld, withNew atomic.Int32
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		who := r.Header.Get("Authorization")
		admin := admins[who]
		if admin == nil || deleted.Load() && who == "Bearer "+before {
			refused.Add(1)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if who == "Bearer "+before {
			withOld.Add(1)
		} else {
			withNew.Add(1)
		}
		admin.ServeHTTP(w, r)
	}))
	t.Cleanup(ts.Close)
	cfg := writeConfig(t, ts, "fw1")
	text, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg, []byte(strings.ReplaceAll(string(text), "env:BESFORT_LAB_TOKEN", "file:fw1")), 0o600); err != nil {
		t.Fatal(err)
	}
	keys := t.TempDir()
	t.Setenv("BESFORT_SECRETS", keys)
	store := func(key string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(keys, "fw1"), []byte(key), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	start := func() *mcp.ClientSession {
		t.Helper()
		cmd := exec.Command(os.Args[0], "--config", cfg, "mcp")
		cmd.Env = append(os.Environ(), "BESFORT_RELAY_RUN_MAIN=1")
		cs, err := mcp.NewClient(&mcp.Implementation{Name: "key-test", Version: "1"}, nil).Connect(t.Context(), &mcp.CommandTransport{Command: cmd}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return cs
	}
	ask := func(cs *mcp.ClientSession) {
		t.Helper()
		if res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "get_device_status"}); err != nil || res.IsError {
			t.Errorf("a question: %v %+v", err, res)
		}
	}

	store(before)
	relay := start()
	ask(relay)
	store(after)
	old := withOld.Load()
	if ask(relay); withOld.Load() == old || withNew.Load() != 0 {
		t.Error("the relay that runs doesn't go on with the old key")
	}
	if out, errOut, code := runCLI(t, "--config", cfg, "check"); code != 0 || withNew.Load() == 0 {
		t.Errorf("the check doesn't take the new key: %d %s%s", code, out, errOut)
	}
	if err := relay.Close(); err != nil {
		t.Error(err)
	}
	relay = start()
	defer relay.Close()
	ask(relay)
	deleted.Store(true)
	ask(relay)
	if n := refused.Load(); n != 0 {
		t.Errorf("the FortiGate refused %d questions", n)
	}
}

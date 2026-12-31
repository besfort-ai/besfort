// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/config"
)

// Each AI client starts a relay of its own. They share the config and the record, each has its own limit,
// and one that is killed in the middle of a call leaves a record that the other can go on with.
func TestTwoClientsWithOneConfig(t *testing.T) {
	const most = 10 // at once, of the 60 calls in a minute
	path := labConfig(t)
	clients := map[string]int{"one": most, "two": most, "killed": 3}
	var all sync.WaitGroup
	for name, calls := range clients {
		cmd := exec.Command(os.Args[0], "--config", path, "mcp")
		cmd.Env = append(os.Environ(), "BESFORT_RELAY_RUN_MAIN=1")
		cs, err := mcp.NewClient(&mcp.Implementation{Name: name, Version: "1"}, nil).Connect(t.Context(), &mcp.CommandTransport{Command: cmd}, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer cs.Close()
		all.Go(func() {
			for range calls {
				res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "get_device_status"})
				if err != nil || res.IsError {
					t.Errorf("%s: %v %+v", name, err, res)
				}
			}
			if name != "killed" {
				return
			}
			gone := make(chan struct{})
			go func() {
				defer close(gone)
				_, _ = cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "review_firewall"})
			}()
			if err := cmd.Process.Kill(); err != nil {
				t.Error(err)
			}
			<-gone
		})
	}
	all.Wait()
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := audit.VerifyFile(cfg.AuditFile); err != nil {
		t.Errorf("the record isn't whole: %v", err)
	}
	b, err := os.ReadFile(cfg.AuditFile)
	if err != nil {
		t.Fatal(err)
	}
	asked := map[string]int{}
	for line := range strings.Lines(string(b)) {
		var e audit.Event
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatal(err)
		}
		if e.Tool == "get_device_status" && e.Outcome == audit.OK {
			asked[strings.Fields(e.Client)[0]]++
		}
	}
	for name, calls := range clients {
		if asked[name] != calls {
			t.Errorf("%d calls of %q in the record, want %d", asked[name], name, calls)
		}
	}
}

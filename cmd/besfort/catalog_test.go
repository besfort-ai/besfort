// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/besfort-ai/besfort/pkg/sdk"
)

// catalogClient starts the test binary as "besfort ARGS" in an empty home folder and connects to it.
func catalogClient(t *testing.T, home string, args ...string) *mcp.ClientSession {
	t.Helper()
	cmd := exec.Command(os.Args[0], args...)
	cmd.Dir = home
	cmd.Env = append(os.Environ(), "BESFORT_RELAY_RUN_MAIN=1", "BESFORT_CONFIG=", "HOME="+home, "XDG_CONFIG_HOME="+home, "AppData="+home)
	var said strings.Builder
	cmd.Stderr = &said
	session, err := mcp.NewClient(&mcp.Implementation{Name: "catalog", Version: "1"}, nil).Connect(t.Context(), &mcp.CommandTransport{Command: cmd}, nil)
	if err != nil {
		t.Fatalf("%v: %s", err, said.String())
	}
	t.Cleanup(func() { _ = session.Close() })
	return session
}

// With --catalog a client sees the tools that read, without a config, a device or a file.
func TestCatalogShowsToolsAndWritesNothing(t *testing.T) {
	home := t.TempDir()
	session := catalogClient(t, home, "mcp", "--catalog")
	if got := session.InitializeResult().Instructions; !strings.Contains(got, "No device is configured on this relay") || strings.Contains(got, "there are no tools") || strings.Contains(got, "written to an audit log on the relay") {
		t.Errorf("instructions: %s", got)
	}
	listed, err := session.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tool := range listed.Tools {
		names = append(names, tool.Name)
		if tool.Description == "" || tool.InputSchema == nil {
			t.Errorf("tool %s has no description or no schema", tool.Name)
		}
	}
	// Each of these comes from another connector, or from the relay itself.
	for _, want := range []string{
		"list_devices", "list_end_dates", "get_device_status", "list_firewall_rules", "review_firewall", "review_switch",
		"review_directory", "review_wifi", "review_backups", "review_entra", "read_api_path", "list_public_addresses",
	} {
		if !slices.Contains(names, want) {
			t.Errorf("tool %s is missing", want)
		}
	}
	if slices.Contains(names, "prepare_change") {
		t.Error("catalog mode offers changes")
	}
	for _, call := range []*mcp.CallToolParams{
		{Name: "list_devices"},
		{Name: "list_end_dates"},
		{Name: "list_firewall_rules", Arguments: map[string]any{"device": "fw1"}},
	} {
		res, err := session.CallTool(t.Context(), call)
		if err != nil {
			t.Fatal(err)
		}
		text := res.Content[0].(*mcp.TextContent).Text
		if want := "No device is configured on this relay. Add a device with besfort init and restart besfort mcp."; !res.IsError || len(res.Content) != 1 || text != want {
			t.Errorf("%s: error %v, %s", call.Name, res.IsError, text)
		}
	}
	if err := session.Close(); err != nil {
		t.Fatal(err)
	}
	err = filepath.WalkDir(home, func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			t.Errorf("a file was written: %s", path)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

// The catalog has the same tools as a relay with a device of every kind.
func TestCatalogHasTheToolsOfEveryConnector(t *testing.T) {
	kinds := reflect.TypeFor[devices]()
	have := len(catalogConnectors())
	want := 0
	for i := range kinds.NumField() {
		if kinds.Field(i).Type.Implements(reflect.TypeFor[sdk.Connector]()) {
			want++
		}
	}
	if have != want {
		t.Errorf("catalog mode has %d connectors, the relay has %d", have, want)
	}
}

func TestWithoutCatalogAMissingConfigStays(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "config.json")
	var out, errs strings.Builder
	if code := run([]string{"--config", missing, "mcp"}, strings.NewReader(""), &out, &errs); code != 1 || !strings.Contains(errs.String(), "besfort init") {
		t.Errorf("exit %d: %s", code, errs.String())
	}
}

func TestCatalogGoesWithNothingElse(t *testing.T) {
	for _, args := range [][]string{{"--catalog", "--socket", "a"}, {"--catalog", "--listen", "a"}, {"--catalog", "--log"}, {"--catalog=false"}} {
		var errs strings.Builder
		if _, err := mcpArgs(args, &errs); err == nil {
			t.Errorf("%v was taken", args)
		}
	}
}

// BESFORT_CONFIG names the config file when --config doesn't.
func TestConfigFromTheEnvironment(t *testing.T) {
	dir := t.TempDir()
	env, flagged := filepath.Join(dir, "env.json"), filepath.Join(dir, "flag.json")
	t.Setenv("BESFORT_CONFIG", env)
	for _, c := range []struct {
		args []string
		want string
	}{{[]string{"init"}, env}, {[]string{"--config", flagged, "init"}, flagged}} {
		var out, errs strings.Builder
		if code := run(c.args, strings.NewReader(""), &out, &errs); code != 0 {
			t.Fatalf("exit %d: %s", code, errs.String())
		}
		if _, err := os.Stat(c.want); err != nil {
			t.Error(err)
		}
	}
}

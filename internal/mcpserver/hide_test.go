// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: Apache-2.0

package mcpserver_test

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/internal/mcpserver"
	"github.com/besfort-ai/besfort/pkg/link"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

// office has two devices. One of them keeps its users and addresses in the relay.
type office struct{}

type which struct {
	Device string `json:"device"`
	Fail   bool   `json:"fail,omitempty"`
	Quiet  bool   `json:"quiet,omitempty"` // only a comment is hidden
	Marked bool   `json:"marked,omitempty"`
}

// marked is too large with its fingerprints.
type marked struct {
	Who     string `json:"who"`
	Comment string `json:"comment,omitempty"`
	Objects string `json:"objects,omitempty"`
}

func (m marked) WithoutObjects() any { m.Objects = ""; return m }

func (office) Name() string { return "office" }

func (office) Devices() []sdk.Device {
	check := answers("", errors.New("dial 198.51.100.7:443: refused"))
	return []sdk.Device{
		{Name: "closed", VDOM: "net-198-51-100-7", Address: "198.51.100.7:443", URL: "https://198.51.100.7", Check: check, Hide: &sdk.Hide{Users: []string{"who"}, Comments: []string{"comment"}}},
		{Name: "open", Address: "198.51.100.7:443", URL: "https://198.51.100.7", Check: check},
	}
}

func (office) Tools() []*sdk.Tool {
	return []*sdk.Tool{sdk.MustTool("read_it", "Read", "Reads it.", sdk.Read, func(ctx context.Context, in which) (any, error) {
		sdk.Asks(ctx, in.Device)
		if in.Fail {
			return nil, errors.New("dial 198.51.100.7:443: refused")
		}
		if in.Quiet {
			return map[string]any{"comment": "Ben", "is": "LAN"}, nil
		}
		if in.Marked {
			return marked{Who: "Anna", Comment: "Ben", Objects: strings.Repeat("a b ", 5000)}, nil
		}
		return map[string]any{"who": "Anna", "comment": "Ben", "at": "198.51.100.7", "mail": "anna@example.com"}, nil
	})}
}

func TestOneDeviceHides(t *testing.T) {
	log := &memAudit{}
	tools, err := mcpserver.NewTools(mcpserver.Options{Audit: log}, office{})
	if err != nil {
		t.Fatal(err)
	}
	run := regexp.MustCompile(`-[a-z2-7]{3}-`)
	ask := func(tool, args string) string {
		return run.ReplaceAllString(strings.Join(tools.RunLink(t.Context(), link.Call{Tool: tool, Args: []byte(args)}).Texts, "\n"), "-RUN-")
	}
	notice := ""
	for _, x := range []struct{ tool, args, want string }{
		{"read_it", `{"device":"closed"}`, `{"at":"public-RUN-1","mail":"mail-RUN-1","who":"user-RUN-1"}`},
		{"read_it", `{"device":"open"}`, `{"at":"198.51.100.7","comment":"Ben","mail":"anna@example.com","who":"Anna"}`},
		{"read_it", `{"device":"closed","quiet":true}`, `{"is":"LAN"}`},
		{"read_it", `{"device":"open","quiet":true}`, `{"comment":"Ben","is":"LAN"}`},
		{"read_it", `{"device":"closed","fail":true}`, `dial public-RUN-1:443: refused`},
		{"read_it", `{"device":"open","fail":true}`, `dial 198.51.100.7:443: refused`},
		{"list_devices", `{}`, `[{"name":"closed","type":"","url":"https://public-RUN-1","vdom":"net-public-RUN-1"},{"name":"open","type":"","url":"https://198.51.100.7"}]`},
	} {
		got, after, noticed := strings.Cut(ask(x.tool, x.args), "\n")
		if got != x.want {
			t.Errorf("%s %s\n got %s\nwant %s", x.tool, x.args, got, x.want)
		}
		if want := strings.HasPrefix(got, "{") && strings.Contains(x.args, "closed") || x.tool == "list_devices"; noticed != want || want && !strings.Contains(after, "hidden_notice") {
			t.Errorf("%s %s: the notice %q", x.tool, x.args, after)
		}
		notice += after
	}
	small, err := mcpserver.NewTools(mcpserver.Options{Audit: log, FindingKey: []byte("secret"), MaxResultBytes: 10_000}, office{})
	if err != nil {
		t.Fatal(err)
	}
	without := strings.Join(small.RunLink(t.Context(), link.Call{Tool: "read_it", Args: []byte(`{"device":"closed","marked":true}`), Objects: true}).Texts, "\n")
	if got, _, _ := strings.Cut(run.ReplaceAllString(without, "-RUN-"), "\n"); got != `{"who":"user-RUN-1"}` {
		t.Errorf("a result without its fingerprints: %s", got[:min(len(got), 200)])
	}
	if e := log.last(t, 8); e.Error != "" {
		t.Errorf("the last one didn't fail: %+v", e)
	}
	for i, want := range map[int]string{4: "public-", 5: "198.51.100.7"} {
		if e := log.events[i]; !strings.Contains(e.Error, want) {
			t.Errorf("audit line %d: %s, want %s", i, e.Error, want)
		}
	}
	devices := tools.Devices(t.Context())
	for i, want := range []string{"public-RUN-1:443", "198.51.100.7:443"} {
		if d := devices[i]; run.ReplaceAllString(d.Address, "-RUN-") != want || !strings.Contains(run.ReplaceAllString(d.Problem, "-RUN-"), want) {
			t.Errorf("the server gets %+v, want %s", d, want)
		}
	}
	// Two starts can get the same three letters or digits, once in about 24,000 times. Two of these four practically never do.
	here, same := tools.Devices(t.Context())[0].Address, 0
	for range 4 {
		other, err := mcpserver.NewTools(mcpserver.Options{Audit: log}, office{})
		if err != nil {
			t.Fatal(err)
		}
		if other.Devices(t.Context())[0].Address == here {
			same++
		}
	}
	if same >= 2 {
		t.Errorf("after a restart, %s is still the same", here)
	}
}

// remote has a device with a long name in its address.
type remote struct{ office }

func (remote) Devices() []sdk.Device {
	return []sdk.Device{{Name: "closed", Address: strings.Repeat("a", 110) + "-198.51.100.77:443", Check: answers("", nil), Hide: &sdk.Hide{}}}
}

// A long address is cut only after the public one in it is hidden. A piece of it would not be recognized.
func TestHideBeforeTheCut(t *testing.T) {
	tools, err := mcpserver.NewTools(mcpserver.Options{Audit: &memAudit{}}, remote{})
	if err != nil {
		t.Fatal(err)
	}
	if got := tools.Devices(t.Context())[0].Address; strings.Contains(got, "198") || !strings.HasPrefix(got, "aaa") {
		t.Errorf("the server gets %s", got)
	}
}

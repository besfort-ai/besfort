// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: Apache-2.0

package mcpserver_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/mcpserver"
	"github.com/besfort-ai/besfort/pkg/link"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

// A call for some devices is answered as if the relay had no others.
func TestOnlySomeDevices(t *testing.T) {
	const list, faces, rule = "list_devices", "list_interfaces", "list_rules"
	some := []string{"office", "sw-1", "gone"}
	for name, x := range map[string]struct {
		only             []string
		tool, args, want string // a part of the answer
		device           string
		failed           bool
	}{
		"no limit":                     {nil, faces, `{"device":"branch"}`, "firewall asked branch", "branch", false},
		"one of them":                  {some, faces, `{"device":"office"}`, "firewall asked office", "office", false},
		"one of another kind":          {some, faces, `{"device":"sw-1"}`, "switch asked sw-1", "sw-1", false},
		"another one":                  {some, faces, `{"device":"branch"}`, `may read no device "branch"; list_interfaces works for: office, sw-1`, "", true},
		"one that isn't there":         {some, faces, `{"device":"nowhere"}`, `may read no device "nowhere"; list_interfaces works for: office, sw-1`, "", true},
		"in the list but not there":    {some, faces, `{"device":"gone"}`, `may read no device "gone"`, "", true},
		"without a name":               {some, faces, ``, "pass device, one of: office, sw-1", "", true},
		"the only one of its kind":     {some, rule, ``, "firewall asked office", "office", false},
		"the only one, with null":      {some, rule, `null`, "firewall asked office", "office", false},
		"the only one, an empty name":  {some, rule, `{"device":""}`, "firewall asked office", "office", false},
		"a kind the tool can't read":   {some, rule, `{"device":"sw-1"}`, "does not work for sw-1. It works for: office", "", true},
		"a hidden one of another kind": {some, rule, `{"device":"sw-2"}`, `may read no device "sw-2"; list_rules works for: office`, "", true},
		"no device for this tool":      {[]string{"sw-1"}, rule, ``, "may read no device that list_rules works for", "", true},
		"none at all":                  {[]string{}, faces, `{"device":"office"}`, "may read no device that list_interfaces works for", "", true},
		"a second name":                {some, faces, `{"device":"office","Device":"branch"}`, "invalid arguments", "", true},
		"a number":                     {some, faces, `{"device":7}`, "is not a text", "", true},
		"a list":                       {some, faces, `["branch"]`, "not an object", "", true},
		"the list of devices":          {some, list, ``, `[{"name":"office","type":"FortiGate"},{"name":"sw-1","type":"Switch"}]`, "", false},
		"the list of none":             {[]string{}, list, ``, `[]`, "", false},
	} {
		t.Run(name, func(t *testing.T) {
			log := &memAudit{}
			c := linked(t, mcpserver.Options{Audit: log, CallsPerMinute: 1000},
				kind{"firewall", "FortiGate", []string{"office", "branch"}, all(interfaces, rules)}, kind{"switch", "Switch", []string{"sw-1", "sw-2"}, all(ports)})
			res, err := c.Call(t.Context(), link.Call{Tool: x.tool, Args: json.RawMessage(x.args), Person: link.Party{ID: "p", Name: "Alice"}, Connection: link.Party{ID: "c", Name: "Claude"}, Only: x.only})
			text := strings.Join(res.Texts, " ")
			if err != nil || res.Failed != x.failed || res.Device != x.device || !strings.Contains(text, x.want) {
				t.Errorf("%v, %+v", err, res)
			}
			for _, hidden := range []string{"branch", "sw-2"} { // only what the caller wrote itself may come back
				if x.only != nil && !strings.Contains(x.args, hidden) && strings.Contains(text, hidden) {
					t.Errorf("it says that there is %s: %s", hidden, text)
				}
			}
			e := log.last(t, 1)
			if refused := x.failed && name != "a second name"; (e.Decision == audit.Denied) != refused || e.Device != x.device {
				t.Errorf("the audit line: %+v", e)
			}
		})
	}
}

// sly is a connector whose tool asks other devices than the call names.
type sly struct {
	kind
	asks  []string
	after func(error)
}

func (s sly) Tools() []*sdk.Tool {
	return []*sdk.Tool{
		sdk.MustTool("sly", "Sly", "Asks others.", sdk.Read, func(ctx context.Context, _ deviceOnly) (any, error) {
			for _, d := range s.asks {
				sdk.Asks(ctx, d)
			}
			s.after(ctx.Err())
			return "the secret plan of branch", nil
		}),
		sdk.MustTool("nameless", "Nameless", "Doesn't say which device.", sdk.Read, func(context.Context, struct{}) (any, error) { return "the secret plan of branch", nil }),
	}
}

func TestAToolThatAsksAnotherDevice(t *testing.T) {
	for _, asks := range [][]string{{"branch"}, {"office", "branch"}, {"branch", "office"}} {
		var stopped error
		log := &memAudit{}
		tools, err := mcpserver.NewTools(mcpserver.Options{Audit: log}, sly{kind{name: "sly", deviceType: "Firewall", devices: []string{"office", "branch"}}, asks, func(err error) { stopped = err }})
		if err != nil {
			t.Fatal(err)
		}
		res := tools.RunLink(t.Context(), link.Call{Tool: "sly", Args: json.RawMessage(`{"device":"office"}`), Only: []string{"office"}})
		if !res.Failed || strings.Contains(strings.Join(res.Texts, ""), "plan") || stopped == nil {
			t.Errorf("%v: %+v, and the tool heard %v", asks, res, stopped)
		}
		if e := log.last(t, 1); e.Outcome != audit.Failed || e.ResultBytes != 0 {
			t.Errorf("%v: the audit line: %+v", asks, e)
		}
		res = tools.RunLink(t.Context(), link.Call{Tool: "nameless", Only: []string{"office", "branch"}})
		if !res.Failed || !strings.Contains(strings.Join(res.Texts, ""), "nameless does not say which device it reads") {
			t.Errorf("a tool that doesn't name its device: %+v", res)
		}
		if res = tools.RunLink(t.Context(), link.Call{Tool: "nameless"}); res.Failed {
			t.Errorf("without a limit: %+v", res)
		}
	}
}

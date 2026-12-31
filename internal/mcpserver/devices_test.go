// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: Apache-2.0

package mcpserver_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/crash"
	"github.com/besfort-ai/besfort/internal/mcpserver"
	"github.com/besfort-ai/besfort/pkg/link"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

// checked is a connector whose devices are what the test says.
type checked struct {
	listConnector
	devices []sdk.Device
}

func (c *checked) Devices() []sdk.Device { return c.devices }

func (c *checked) set(name string, check func(context.Context) (string, error)) {
	c.devices = append(c.devices, sdk.Device{Name: name, Type: "FortiGate", Address: "ENC c2VjcmV0c2VjcmV0c2VjcmV0", Check: check, Note: note})
}

// note is what the connector of the tests says about a version.
func note(version string) string {
	switch version {
	case "":
		return "it names no version"
	case "v8.0.2":
		return "v8.0.2 is untested"
	case "long":
		return strings.Repeat("ö", 2000)
	case "secret":
		return "note ENC c2VjcmV0c2VjcmV0c2VjcmV0"
	case "crash":
		panic("hunter2")
	}
	return ""
}

func answers(version string, err error) func(context.Context) (string, error) {
	return func(ctx context.Context) (string, error) {
		if ctx.Err() != nil { // asked too late
			return "", ctx.Err()
		}
		return version, err
	}
}

func hangs(ctx context.Context) (string, error) {
	<-ctx.Done()
	return "", ctx.Err()
}

func crashes(context.Context) (string, error) { panic("hunter2") }

func newChecked(t *testing.T, log io.Writer) (*checked, *mcpserver.Tools) {
	c := &checked{}
	tools, err := mcpserver.NewTools(mcpserver.Options{Audit: &memAudit{}, Logger: slog.New(slog.NewTextHandler(log, nil))}, c)
	if err != nil {
		t.Fatal(err)
	}
	return c, tools
}

func TestDevicesAndSinceWhen(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var log strings.Builder
		c, tools := newChecked(t, &log)
		start := time.Now().UTC()
		away := answers("", errors.New("no answer"))
		for i, step := range []struct {
			name      string
			check     func(context.Context) (string, error)
			reachable bool
			since     time.Duration
			version   string
			problem   string
			note      string
		}{
			{"fw", away, false, 0, "", "no answer", ""}, // it never named a version
			{"fw", answers("v8.0.1", nil), true, 1 * time.Minute, "v8.0.1", "", ""},
			{"fw", answers("v8.0.2", nil), true, 1 * time.Minute, "v8.0.2", "", "v8.0.2 is untested"},
			{"fw", away, false, 3 * time.Minute, "v8.0.2", "no answer", "v8.0.2 is untested"}, // the last version stays, and so does its note
			{"fw", crashes, false, 3 * time.Minute, "v8.0.2", "the check crashed", "v8.0.2 is untested"},
			{"fw", answers("", errors.New("wrong ENC c2VjcmV0c2VjcmV0c2VjcmV0")), false, 3 * time.Minute, "v8.0.2", "removed by relay: secret", "v8.0.2 is untested"},
			{"fw", answers("", errors.New(strings.Repeat("ä", 2000))), false, 3 * time.Minute, "v8.0.2", "ää…", "v8.0.2 is untested"},
			{"fw", answers("", nil), true, 7 * time.Minute, "v8.0.2", "", "it names no version"}, // nobody knows whether it is still the last one
			{"fw", answers("ENC c2VjcmV0c2VjcmV0c2VjcmV0", nil), true, 7 * time.Minute, "[removed by relay: secret]", "", ""},
			{"fw", answers("long", nil), true, 7 * time.Minute, "long", "", "öö…"},
			{"fw", answers("secret", nil), true, 7 * time.Minute, "secret", "", "removed by relay: secret"},
			{"fw", answers("crash", nil), true, 7 * time.Minute, "crash", "", ""},
			{"fw", answers(strings.Repeat("v", 1000), nil), true, 7 * time.Minute, strings.Repeat("v", 120) + "…", "", ""},
			{"fw", answers(strings.Repeat("v", 1001), nil), false, 13 * time.Minute, strings.Repeat("v", 120) + "…", "far too long", ""}, // like one that doesn't answer
			{"other", answers("v8\u202e", nil), true, 14 * time.Minute, "v8", "", ""},
		} {
			c.devices = nil
			c.set(step.name, step.check)
			got := tools.Devices(t.Context())
			if len(got) != 1 || got[0].Name != step.name || got[0].Reachable != step.reachable || got[0].Version != step.version || !got[0].Since.Equal(start.Add(step.since)) || strings.Contains(got[0].Address+got[0].Problem+got[0].Note, "c2Vj") ||
				!strings.Contains(got[0].Problem, step.problem) || step.problem == "" && got[0].Problem != "" || len([]rune(got[0].Problem)) > link.MaxDeviceText ||
				!strings.Contains(got[0].Note, step.note) || step.note == "" && got[0].Note != "" || len([]rune(got[0].Note)) > link.MaxDeviceText {
				t.Errorf("step %d: %+v", i, got)
			}
			time.Sleep(time.Minute)
		}
		if l := log.String(); !strings.Contains(l, "device=list/fw") || strings.Count(l, "string at mcpserver/devices_test.go:") != 2 || strings.Contains(l, "hunter2") {
			t.Errorf("log: %s", l)
		}
	})
}

// A connector can catch a crash beside its caller. The place of it is for the log only.
func TestCrashBesideTheCheck(t *testing.T) {
	var log strings.Builder
	c, tools := newChecked(t, &log)
	c.set("fw", answers("", fmt.Errorf("fortigate fw: %w", &crash.Error{Place: "string at some/file.go:7"})))
	if got := tools.Devices(t.Context()); len(got) != 1 || got[0].Reachable || got[0].Problem != "fortigate fw: the check crashed" {
		t.Errorf("%+v", got)
	}
	if l := log.String(); !strings.Contains(l, `device=list/fw panic="string at some/file.go:7"`) {
		t.Errorf("log: %s", l)
	}
}

// A connector can leave the check out. That is no crash: on some computers, Windows ends a Go program that calls
// a function which isn't there, before the program can catch it.
func TestDeviceWithoutACheck(t *testing.T) {
	var log strings.Builder
	c, tools := newChecked(t, &log)
	c.set("fw", nil)
	if got := tools.Devices(t.Context()); len(got) != 1 || got[0].Reachable || got[0].Problem != "the relay has no check for this device" || strings.Contains(log.String(), "crashed") {
		t.Errorf("%+v, log: %s", got, log.String())
	}
}

// Many devices that hang do not make a healthy one look away, wherever it waits.
func TestDevicesThatHang(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, tools := newChecked(t, io.Discard)
		for i := range 160 {
			c.set(fmt.Sprint("hangs-", i), hangs)
			if i%7 == 0 {
				c.set("healthy", answers("v8", nil))
			}
		}
		start := time.Now()
		got := tools.Devices(t.Context())
		if len(got) != len(c.devices) {
			t.Errorf("%d of %d devices", len(got), len(c.devices))
		}
		for i, d := range got {
			if d.Reachable != (d.Name == "healthy") {
				t.Errorf("device %d: %+v", i, d)
			}
		}
		if took := time.Since(start); took > time.Minute {
			t.Errorf("it took %s", took)
		}
	})
}

// A connection that ends during a check says nothing about the devices.
func TestACheckThatIsCutOff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, tools := newChecked(t, io.Discard)
		c.set("fw", answers("v8", nil))
		first := tools.Devices(t.Context())
		time.Sleep(time.Minute)
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		c.devices[0].Check = hangs
		if got := tools.Devices(ctx); got != nil {
			t.Errorf("cut off: %+v", got)
		}
		c.devices[0].Check = answers("v8", nil)
		if got := tools.Devices(t.Context()); !got[0].Since.Equal(first[0].Since) {
			t.Errorf("it was never away, but the list says since %s", got[0].Since)
		}
	})
}

// A server learns the devices over a real connection, and nothing but these fields.
func TestTheServerKnowsTheDevices(t *testing.T) {
	c := linked(t, mcpserver.Options{Audit: &memAudit{}}, labConnector(t))
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if list, at := c.Devices(); !at.IsZero() {
			if len(list) != 1 || list[0].Name != "lab" || list[0].Type != "FortiGate" || !list[0].Reachable || !strings.HasPrefix(list[0].Version, "v") || !strings.HasPrefix(list[0].Address, "127.0.0.1:") ||
				list[0].Problem != "" || !strings.Contains(list[0].Note, "tested on 7.4.14") { // the simulated FortiGate has another version
				t.Errorf("%+v", list)
			}
			return
		}
	}
	t.Error("the server knows no devices")
}

// The address of a device stays readable when its name sounds like a secret.
func TestAddressLikeASecret(t *testing.T) {
	c, tools := newChecked(t, io.Discard)
	addresses := []string{"vault-secrets:8443", "fw-brennerpass:443", "password:8443", "secrets.example.com", "192.0.2.1:8443", "[2001:db8::1]:443", "fw1/?password=hunter2"}
	for i, a := range addresses {
		c.devices = append(c.devices, sdk.Device{Name: fmt.Sprint("fw", i), Type: "FortiGate", Address: a, Check: answers("v7.4.14", nil)})
	}
	for i, d := range tools.Devices(t.Context()) {
		if last := i == len(addresses)-1; last && strings.Contains(d.Address, "hunter2") || !last && d.Address != addresses[i] {
			t.Errorf("%s becomes %s", addresses[i], d.Address)
		}
	}
}

// owner is a connector that only has devices.
type owner []sdk.Device

func (owner) Name() string            { return "owner" }
func (owner) Tools() []*sdk.Tool      { return nil }
func (o owner) Devices() []sdk.Device { return o }

// withoutDevices is a connector for devices that has none configured.
type withoutDevices struct{ listConnector }

func (withoutDevices) Devices() []sdk.Device { return nil }

// The list names the devices of every connector, and asks none of them.
func TestListOfAllDevices(t *testing.T) {
	never := func(context.Context) (string, error) { t.Error("a device was asked"); return "", nil }
	firewalls := owner{
		{Name: "office", Type: "FortiGate", Address: "192.0.2.1", URL: "https://192.0.2.1", VDOM: "root", Check: never},
		{Name: "vault-secrets", Type: "FortiGate", Address: "vault-secrets:8443", URL: "https://vault-secrets:8443", Check: never},
	}
	directory := owner{{Name: "head office", Type: "Active Directory", URL: "ldaps://dc.example.com", Check: never}}
	log := &memAudit{}
	tools, err := mcpserver.NewTools(mcpserver.Options{Audit: log}, firewalls, listConnector{"no devices"}, directory)
	if err != nil {
		t.Fatal(err)
	}
	res := tools.RunLink(t.Context(), link.Call{Tool: "list_devices"})
	const want = `[{"name":"office","type":"FortiGate","url":"https://192.0.2.1","vdom":"root"},{"name":"vault-secrets","type":"FortiGate","url":"https://vault-secrets:8443"},{"name":"head office","type":"Active Directory","url":"ldaps://dc.example.com"}]`
	if res.Failed || len(res.Texts) != 1 || res.Texts[0] != want {
		t.Errorf("%+v", res)
	}
	if e := log.last(t, 1); e.Tool != "list_devices" || e.Device != "" || e.Outcome != audit.OK {
		t.Errorf("audit line: %+v", e)
	}
	none, err := mcpserver.NewTools(mcpserver.Options{Audit: log}, listConnector{"no devices"})
	if err != nil {
		t.Fatal(err)
	}
	for tools, want := range map[*mcpserver.Tools]string{tools: "list_devices", none: "list_read"} {
		if offered, err := tools.Link(); err != nil || offered[0].Name != want {
			t.Errorf("%v, the first tool of %+v is not %s", err, offered, want)
		}
	}
	empty, err := mcpserver.NewTools(mcpserver.Options{Audit: log}, withoutDevices{listConnector{"nothing"}})
	if err != nil {
		t.Fatal(err)
	}
	if offered, err := empty.Link(); err != nil || len(offered) > 0 {
		t.Errorf("%v, without a device there are the tools %+v", err, offered)
	}
}

// What an AI client reads first names only tools that are there.
func TestInstructionsFitTheTools(t *testing.T) {
	const review, none = "call review_firewall", "No device is configured"
	for name, x := range map[string]struct {
		connector    sdk.Connector
		review, none bool
	}{"a firewall": {labConnector(t), true, false}, "other tools": {listConnector{"x"}, false, false}, "no device": {withoutDevices{listConnector{"x"}}, false, true}} {
		says := connect(t, mcpserver.Options{Audit: &memAudit{}}, x.connector).InitializeResult().Instructions
		if !strings.Contains(says, "cannot change anything. ") || strings.Contains(says, review) != x.review || strings.Contains(says, none) != x.none {
			t.Errorf("%s: %s", name, says)
		}
	}
	// For the whole office, it names the tools that are there. One alone needs no such sentence.
	const whole = "For a question about the whole office, such as what to fix first, use all of these, each for every device that has it: "
	for want, connectors := range map[string][]sdk.Connector{
		whole + "review_firewall, list_vpn_tunnels.":                {labConnector(t)},
		whole + "review_switch, list_backup_runs.":                  {named{"list_backup_runs"}, named{"review_switch"}},
		whole + "review_firewall, review_switch, list_vpn_tunnels.": {named{"review_switch"}, labConnector(t)},
		"": {named{"review_switch"}},
	} {
		says := connect(t, mcpserver.Options{Audit: &memAudit{}}, connectors...).InitializeResult().Instructions
		if want == "" && strings.Contains(says, "whole office") || !strings.HasSuffix(says, want) {
			t.Errorf("want %q: %s", want, says)
		}
	}
}

// A call that nobody waits for any more gives its turn to the next one.
func TestACallGivenUpWhileItWaits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		log := &memAudit{}
		tools, err := mcpserver.NewTools(mcpserver.Options{Audit: log, CallsPerMinute: 12}, listConnector{"x"}) // two at once
		if err != nil {
			t.Fatal(err)
		}
		run := func(ctx context.Context) link.Result { return tools.RunLink(ctx, link.Call{Tool: "list_read"}) }
		run(t.Context())
		run(t.Context())
		start := time.Now()
		ctx, cancel := context.WithCancel(t.Context())
		time.AfterFunc(2*time.Second, cancel)
		if res := run(ctx); !res.Failed || time.Since(start).Round(time.Millisecond) != 2*time.Second {
			t.Errorf("given up: %+v after %s", res, time.Since(start))
		}
		if e := log.last(t, 3); e.Decision != audit.Denied || e.Outcome != audit.Canceled || e.Reason != "canceled before its turn came" {
			t.Errorf("audit line: %+v", e)
		}
		if res := run(t.Context()); res.Failed || time.Since(start).Round(time.Millisecond) != 5*time.Second {
			t.Errorf("the next one: %+v after %s", res, time.Since(start))
		}
		tools.Flush()
	})
}

// Refused calls take nothing from the others, also when very many come at the same moment. After the calls that wait, the
// next one runs.
func TestRefusedCallsTakeNoTurns(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tools, err := mcpserver.NewTools(mcpserver.Options{Audit: &memAudit{}, CallsPerMinute: 60}, listConnector{"x"}) // ten at once
		if err != nil {
			t.Fatal(err)
		}
		run := func() link.Result { return tools.RunLink(t.Context(), link.Call{Tool: "list_read"}) }
		var first, more sync.WaitGroup
		for range 20 {
			first.Go(func() { run() })
		}
		synctest.Wait() // ten ran, ten wait
		for range 50 {
			more.Go(func() {
				for range 40 {
					if !run().Failed {
						t.Error("a call too many ran")
					}
				}
			})
		}
		more.Wait()
		first.Wait()
		start := time.Now()
		if res := run(); res.Failed || time.Since(start) > 2*time.Second {
			t.Errorf("the next one: %+v after %s", res, time.Since(start))
		}
		tools.Flush()
	})
}

// named is a connector with one tool of this name.
type named struct{ tool string }

func (n named) Name() string { return n.tool }

func (n named) Tools() []*sdk.Tool {
	return []*sdk.Tool{sdk.MustTool(n.tool, "One", "One.", sdk.Read, func(context.Context, struct{}) (any, error) { return nil, nil })}
}

// Without a setting, one question to every device fits into the limit. Few devices don't make it smaller,
// and very many don't make it endless.
func TestLimitGrowsWithTheDevices(t *testing.T) {
	devices := func(from, to int) (o owner) {
		for i := range to - from {
			o = append(o, sdk.Device{Name: fmt.Sprint("fw", from+i)})
		}
		return o
	}
	// later are those that wait for their turn, for 10 seconds at most.
	for _, c := range []struct{ devices, set, atOnce, inASecond, later int }{
		{1, 0, 10, 1, 10}, {10, 0, 10, 1, 10}, {20, 0, 20, 2, 20}, {50, 0, 50, 5, 50}, {100, 0, 100, 10, 100}, {500, 0, 100, 10, 100},
		{50, 12, 2, 0, 2}, {1, 300, 50, 5, 50}, {50, 1, 1, 0, 0},
	} {
		synctest.Test(t, func(t *testing.T) { // no time goes by between the calls
			// Two kinds of devices, because the limit is for all of them together.
			tools, err := mcpserver.NewTools(mcpserver.Options{Audit: &memAudit{}, CallsPerMinute: c.set},
				devices(0, c.devices/2), devices(c.devices/2, c.devices))
			if err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			var all sync.WaitGroup
			var done, refused atomic.Int32
			for range c.atOnce + c.later + 5 {
				all.Go(func() {
					if !tools.RunLink(t.Context(), link.Call{Tool: "list_devices"}).Failed {
						done.Add(1)
					} else if refused.Add(1); time.Since(start) > 0 {
						t.Error("a refused call waited")
					}
				})
			}
			for _, at := range []struct {
				after time.Duration
				want  int
			}{{0, c.atOnce}, {time.Second, c.atOnce + c.inASecond}, {10 * time.Second, c.atOnce + c.later}} {
				time.Sleep(at.after - time.Since(start))
				synctest.Wait()
				if got := done.Load(); int(got) != at.want || refused.Load() != 5 {
					t.Errorf("%d devices, %d in the config: %d calls after %s, want %d, and %d refused", c.devices, c.set, got, at.after, at.want, refused.Load())
				}
			}
			all.Wait()
			tools.Flush() // the count of the refused calls waits for a timer
		})
	}
}

// The log has one line when a device stops answering and one when it answers again, and none in between.
func TestTheLogSaysWhenADeviceIsAway(t *testing.T) {
	var log strings.Builder
	c, tools := newChecked(t, &log)
	for i, step := range []struct {
		err  error
		want string
	}{
		{nil, ""},
		{errors.New("fortigate fw: no answer, with the password=hunter2"), `level=WARN msg="a device can't be reached" device=list/fw why="The call failed.`},
		{errors.New("fortigate fw: another reason"), ""},
		{nil, `level=INFO msg="a device answers again" device=list/fw`},
		{nil, ""},
		{errors.New("fortigate fw: no answer"), `level=WARN msg="a device can't be reached" device=list/fw why="fortigate fw: no answer"`},
	} {
		log.Reset()
		c.devices = nil
		c.set("fw", answers("v1", step.err))
		tools.Devices(t.Context())
		if l := log.String(); (step.want == "") != (l == "") || !strings.Contains(l, step.want) || strings.Count(l, "\n") > 1 || strings.Contains(l, "hunter2") {
			t.Errorf("look %d: %q", i+1, l)
		}
	}
	c, tools = newChecked(t, &log) // a device that is away from the beginning
	c.set("fw", answers("", errors.New("fortigate fw: no answer")))
	log.Reset()
	if tools.Devices(t.Context()); strings.Count(log.String(), "can't be reached") != 1 {
		t.Errorf("at the start: %q", log.String())
	}
}

// A note about how the relay reaches a device is in both lists, also when the device never answered.
func TestAccessNote(t *testing.T) {
	devices := owner{
		{Name: "open", Type: "Switch", AccessNote: "not encrypted.", Check: answers("", errors.New("no answer"))},
		{Name: "both", Type: "FortiGate", AccessNote: "not encrypted.", Check: answers("v8.0.2", nil), Note: note},
		{Name: "safe", Type: "Switch", Check: answers("1.0", nil)},
	}
	tools, err := mcpserver.NewTools(mcpserver.Options{Audit: &memAudit{}, Logger: slog.New(slog.DiscardHandler)}, devices)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, d := range tools.Devices(t.Context()) {
		got = append(got, d.Note)
	}
	if want := []string{"not encrypted.", "not encrypted. v8.0.2 is untested", ""}; !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
	res := tools.RunLink(t.Context(), link.Call{Tool: "list_devices"})
	const want = `[{"name":"open","note":"not encrypted.","type":"Switch"},{"name":"both","note":"not encrypted.","type":"FortiGate"},{"name":"safe","type":"Switch"}]`
	if res.Failed || len(res.Texts) != 1 || res.Texts[0] != want {
		t.Errorf("%+v", res)
	}
}

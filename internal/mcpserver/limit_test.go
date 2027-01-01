// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: Apache-2.0

package mcpserver_test

import (
	"context"
	"fmt"
	"slices"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/mcpserver"
	"github.com/besfort-ai/besfort/pkg/link"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

// asking is a connector with one tool that asks the device it is told.
type asking struct{ asked *atomic.Int32 }

func (asking) Name() string { return "asking" }

func (a asking) Tools() []*sdk.Tool {
	type in struct {
		Device string `json:"device"`
	}
	return []*sdk.Tool{sdk.MustTool("ask_device", "Ask", "Asks.", sdk.Read, func(ctx context.Context, in in) (any, error) {
		sdk.Asks(ctx, in.Device)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		a.asked.Add(1)
		return "ok", nil
	})}
}

// One busy person doesn't use up the calls of the others, and no person and no device gets more than one alone did.
func TestLimitForEachPersonAndDevice(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		log, asked := &memAudit{}, new(atomic.Int32)
		tools, err := mcpserver.NewTools(mcpserver.Options{Audit: log}, asking{asked})
		if err != nil {
			t.Fatal(err)
		}
		// at counts how many of many calls at the same moment run without waiting.
		at := func(person, device string) (ran int) {
			for range 100 {
				start := time.Now()
				ctx, cancel := context.WithTimeout(t.Context(), time.Millisecond)
				res := tools.RunLink(ctx, link.Call{Tool: "ask_device", Person: link.Party{ID: person}, Args: fmt.Appendf(nil, `{"device":%q}`, device)})
				cancel()
				if res.Failed || time.Since(start) > 0 {
					break
				}
				ran++
			}
			return ran
		}
		if n := at("ann", "fw1"); n != 10 {
			t.Errorf("one person: %d at once, want 10", n)
		}
		if n := at("bob", "fw2"); n != 10 {
			t.Errorf("a second person: %d at once, want 10", n)
		}
		before := asked.Load()
		if n := at("cid", "fw1"); n != 0 || asked.Load() != before {
			t.Errorf("a busy device: %d calls ran, and it was asked %d times more", n, asked.Load()-before)
		}
		time.Sleep(time.Minute)
		ran := 0
		for i := range 8 {
			ran += at(fmt.Sprint("p", i), fmt.Sprint("sw", i))
		}
		if ran != 50 {
			t.Errorf("all together: %d at once, want 50", ran)
		}
		tools.Flush()
	})
}

// many is a connector with this many devices.
type many struct {
	asking
	devices int
}

func (m many) Devices() (all []sdk.Device) {
	for i := range m.devices {
		all = append(all, sdk.Device{Name: fmt.Sprint("fw", i), Type: "test"})
	}
	return all
}

// With many devices one person gets more calls, and there is still as much left for a second one.
func TestABusyPersonLeavesRoomWithManyDevices(t *testing.T) {
	for devices, each := range map[int]int{1: 10, 26: 26, 50: 50, 51: 51, 100: 100, 300: 100} {
		synctest.Test(t, func(t *testing.T) {
			tools, err := mcpserver.NewTools(mcpserver.Options{Audit: &memAudit{}}, many{asking{new(atomic.Int32)}, devices})
			if err != nil {
				t.Fatal(err)
			}
			for _, person := range []string{"ann", "bob"} {
				ran := 0
				for range 110 { // list_devices asks no device, so only the limits of the person and of the relay count
					start := time.Now()
					ctx, cancel := context.WithTimeout(t.Context(), time.Millisecond)
					res := tools.RunLink(ctx, link.Call{Tool: "list_devices", Person: link.Party{ID: person}, Args: []byte(`{}`)})
					cancel()
					if res.Failed || time.Since(start) > 0 {
						break
					}
					ran++
				}
				if ran != each {
					t.Errorf("%d devices: %s got %d at once, want %d", devices, person, ran, each)
				}
			}
			tools.Flush()
		})
	}
}

// several is a connector with a tool that names several devices, one that only tells about a device, and one that leaves
// out the busy ones.
type several struct{}

func (several) Name() string { return "several" }

func (several) Tools() []*sdk.Tool {
	type in struct {
		Devices []string `json:"devices"`
	}
	tool := func(name string, each func(context.Context, string)) *sdk.Tool {
		return sdk.MustTool(name, "Ask", "Asks.", sdk.Read, func(ctx context.Context, in in) (any, error) {
			for _, d := range in.Devices {
				each(ctx, d)
			}
			return "ok", ctx.Err()
		})
	}
	return []*sdk.Tool{tool("ask_all", sdk.Asks), tool("tell_about", mcpserver.About), sdk.MustTool("ask_if_free", "Ask", "Asks.", sdk.Read, func(ctx context.Context, in in) (any, error) {
		free := []string{}
		for _, d := range slices.Concat(in.Devices, in.Devices) { // the second time takes nothing more
			if mcpserver.MayAsk(ctx, d) {
				free = append(free, d)
			}
		}
		return free, ctx.Err()
	})}
}

// A call that stops at a busy device takes nothing from the devices after it. One that only tells about a device needs no place there.
func TestOnlyAskedDevicesCount(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		log := &memAudit{}
		tools, err := mcpserver.NewTools(mcpserver.Options{Audit: log}, several{})
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		at := func(tool, devices string, only ...string) link.Result { // each time another person
			n++
			ctx, cancel := context.WithTimeout(t.Context(), time.Millisecond)
			defer cancel()
			return tools.RunLink(ctx, link.Call{Tool: tool, Person: link.Party{ID: fmt.Sprint("p", n)}, Args: fmt.Appendf(nil, `{"devices":[%s]}`, devices), Only: only})
		}
		use := func(device string) (ran int) {
			for ran < 20 && !at("ask_all", device).Failed {
				ran++
			}
			return ran
		}
		if ran := use(`"fw1"`); ran != 10 {
			t.Fatalf("%d calls for one device, want 10", ran)
		}
		// Without a time limit of its own, the call is refused because of the device.
		refused := 0
		for range 30 {
			go func() {
				_ = tools.RunLink(t.Context(), link.Call{Tool: "ask_all", Person: link.Party{ID: "waits"}, Args: []byte(`{"devices":["fw1"]}`)})
			}()
		}
		synctest.Wait()
		for range 5 {
			if res := tools.RunLink(t.Context(), link.Call{Tool: "ask_all", Person: link.Party{ID: "ann"}, Args: []byte(`{"devices":["fw1","fw2"]}`)}); res.Failed {
				refused++
			}
		}
		if refused == 0 {
			t.Fatal("no call was refused")
		}
		if res := at("tell_about", `"fw1"`); res.Failed || res.Device != "fw1" {
			t.Errorf("a call that asks no device: %+v", res)
		}
		if res := at("tell_about", `"fw1"`, "fw3"); !res.Failed {
			t.Errorf("about a device that the call may not read: %+v", res)
		}
		if ran := use(`"fw2"`); ran != 10 {
			t.Errorf("the device that was never asked has %d places left, want 10", ran)
		}
		tools.Flush()
	})
}

// A tool that can do without a busy device goes on at once, and what it asks counts.
func TestToolThatLeavesOutBusyDevices(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tools, err := mcpserver.NewTools(mcpserver.Options{Audit: &memAudit{}}, several{})
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		call := func(tool, devices string) link.Result { // each time another person
			n++
			ctx, cancel := context.WithTimeout(t.Context(), time.Millisecond)
			defer cancel()
			return tools.RunLink(ctx, link.Call{Tool: tool, Person: link.Party{ID: fmt.Sprint("p", n)}, Args: fmt.Appendf(nil, `{"devices":[%s]}`, devices)})
		}
		for range 10 {
			if res := call("ask_all", `"fw1"`); res.Failed {
				t.Fatalf("%+v", res)
			}
		}
		for range 3 {
			if res := call("ask_if_free", `"fw1","fw2"`); res.Failed || res.Texts[0] != `["fw2","fw2"]` || res.Device != "fw2" {
				t.Errorf("one of two devices is busy: %+v", res)
			}
		}
		ran := 0
		for ran < 20 && !call("ask_all", `"fw2"`).Failed {
			ran++
		}
		if ran != 7 {
			t.Errorf("%d places left after three calls, want 7", ran)
		}
		tools.Flush()
	})
}

// A call that a busy device refuses still has its line, which says why.
func TestBusyDeviceInTheAuditLine(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		log, asked := &memAudit{}, new(atomic.Int32)
		tools, err := mcpserver.NewTools(mcpserver.Options{Audit: log, CallsPerMinute: 600}, asking{asked})
		if err != nil {
			t.Fatal(err)
		}
		other, err := mcpserver.NewTools(mcpserver.Options{Audit: log}, asking{asked})
		if err != nil {
			t.Fatal(err)
		}
		call := func(ts *mcpserver.Tools, person string) link.Result {
			return ts.RunLink(t.Context(), link.Call{Tool: "ask_device", Person: link.Party{ID: person}, Args: []byte(`{"device":"fw1"}`)})
		}
		for range 100 { // a number in the config counts for each person and device too
			if res := call(tools, "ann"); res.Failed {
				t.Fatalf("with 600 a minute: %+v", res)
			}
		}
		for range 10 {
			call(other, "ann")
		}
		var last link.Result
		for range 30 { // those that are a little too early wait
			if last = call(other, "bob"); last.Failed {
				break
			}
		}
		if last.Failed {
			t.Errorf("a call that only has to wait a second: %+v", last)
		}
		done := make(chan link.Result, 40)
		for i := range 40 {
			go func() { done <- call(other, fmt.Sprint("p", i)) }()
		}
		refused := link.Result{}
		for range 40 {
			if res := <-done; res.Failed {
				refused = res
			}
		}
		if !refused.Failed || refused.Device != "fw1" || len(refused.Texts) != 1 {
			t.Fatalf("no call was refused for the device: %+v", refused)
		}
		log.mu.Lock()
		defer log.mu.Unlock()
		if !slices.ContainsFunc(log.events, func(e audit.Event) bool {
			return e.Reason == "rate limit of a device" && e.Decision == audit.Allowed && e.Outcome == audit.Failed && e.Device == "fw1"
		}) {
			t.Error("no audit line names the limit of the device")
		}
		other.Flush()
		tools.Flush()
	})
}

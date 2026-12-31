// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: Apache-2.0

package mcpserver_test

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/besfort-ai/besfort/internal/mcpserver"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

// roomy has a tool that works on a large answer for as long as its argument says.
type roomy struct{ working, most, small atomic.Int32 }

type roomyArgs struct {
	Seconds int  `json:"seconds"`
	Small   bool `json:"small,omitempty"`
}

func (*roomy) Name() string { return "roomy" }

func (r *roomy) Tools() []*sdk.Tool {
	return []*sdk.Tool{sdk.MustTool("work", "Work", "works", sdk.Read, func(ctx context.Context, a roomyArgs) (any, error) {
		if a.Small {
			r.small.Add(1)
			return "ok", nil
		}
		// Two answers at once, and one more: a call needs only one place for all of them.
		var both sync.WaitGroup
		var failed atomic.Pointer[error]
		for range 2 {
			both.Go(func() {
				if err := sdk.Room(ctx); err != nil {
					failed.Store(&err)
				}
			})
		}
		both.Wait()
		if err := failed.Load(); err != nil {
			return nil, *err
		}
		now := r.working.Add(1)
		defer r.working.Add(-1)
		for most := r.most.Load(); now > most && !r.most.CompareAndSwap(most, now); most = r.most.Load() {
		}
		if err := sdk.Room(ctx); err != nil {
			return nil, err
		}
		select {
		case <-time.After(time.Duration(a.Seconds) * time.Second):
			return "ok", nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	})}
}

// Only a few calls work on a large answer at once. The others wait, get their turn, and hold up nobody
// who has a small one.
func TestRoomForLargeAnswers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := &roomy{}
		cs := connect(t, mcpserver.Options{Version: "test", Audit: &memAudit{}, CallTime: 10 * time.Second, CallsPerMinute: 100}, r)
		defer cs.Close()
		call := func(seconds int, small bool) (string, bool) {
			res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "work", Arguments: roomyArgs{Seconds: seconds, Small: small}})
			if err != nil {
				t.Error(err)
				return "", true
			}
			return text(res), res.IsError
		}
		var all sync.WaitGroup
		for range 6 {
			all.Go(func() {
				if out, failed := call(3, false); failed {
					t.Error(out)
				}
			})
		}
		time.Sleep(time.Second)
		if _, failed := call(0, true); failed || r.small.Load() != 1 || r.working.Load() != 2 {
			t.Errorf("a small answer has to wait, or %d calls work and not 2", r.working.Load())
		}
		all.Wait()
		if r.most.Load() != 2 {
			t.Errorf("%d calls worked at once", r.most.Load())
		}
		// Two that never end: they and those behind them stop with the time of a call, and give their places back.
		for range 6 {
			all.Go(func() {
				if out, failed := call(60, false); !failed || !strings.Contains(out, "time limit") {
					t.Errorf("a call without an end: %s", out)
				}
			})
		}
		all.Wait()
		if out, failed := call(0, false); failed {
			t.Errorf("no place left: %s", out)
		}
	})
}

//go:build !windows

// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"context"
	"sync"
	"testing"

	"github.com/besfort-ai/besfort/internal/change"
)

// The service and besfort approve are two programs with the same folder. One approval does the change, and each other one
// says why it doesn't.
func TestApprovedByTwoPrograms(t *testing.T) {
	for range 20 {
		w := start(t)
		p := w.prepare("new text")
		service := w.relay
		w.open(service.Dir)
		var wg sync.WaitGroup
		type end struct {
			s   change.State
			err error
		}
		ends := make(chan end, 10)
		for range cap(ends) / 2 {
			for _, r := range []*change.Relay{service, w.relay} {
				wg.Go(func() {
					s, err := r.Approve(context.WithoutCancel(t.Context()), p.ID, p.Hash(), "root")
					ends <- end{s, err}
				})
				wg.Go(func() {
					if _, err := r.State(p.ID); err != nil {
						t.Errorf("the state: %v", err)
					}
					if err := r.Finish(t.Context()); err != nil {
						t.Errorf("the look at open changes: %v", err)
					}
				})
			}
		}
		wg.Wait()
		close(ends)
		worked := 0
		for e := range ends {
			switch {
			case e.err == nil && e.s.Where == change.Done:
				worked++
			case e.err == nil:
				t.Errorf("no error, and the change is %q", e.s.Where)
			}
		}
		if worked != 1 {
			t.Errorf("%d approvals did the change, want 1", worked)
		}
		w.check(p.ID, change.Done, "new text", 1, "opened", "done")
	}
}

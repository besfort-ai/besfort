// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/besfort-ai/besfort/internal/audit"
)

// ownRecords is how many refused calls of one person get a record of their own in a minute. The
// limit for calls does not count refused ones, so without this one client could fill the audit trail.
const ownRecords = 20

const (
	lastOwn     = "From here on, more refused calls in this minute are only counted. This one: " // in front, because long reasons are cut
	onlyCounted = "(refused calls)"                                                              // in place of a tool
)

// refusals are the refused calls of one person in one minute.
type refusals struct {
	who     Caller
	records int
	left    int // calls without a record of their own
	timer   *time.Timer
}

// refused writes the record of a refused call, or counts the call.
func (g *Gateway) refused(ctx context.Context, who Caller, rec audit.Call) error {
	g.mu.Lock()
	r := g.refusalsOf(who)
	if r.records == ownRecords {
		r.left++
		g.mu.Unlock()
		return nil
	}
	r.records++
	if r.records == ownRecords {
		rec.Reason = lastOwn + rec.Reason // so the trail says it even if the server crashes before the number
	}
	g.mu.Unlock()
	_, err := g.trail.Append(ctx, who.TenantID, rec)
	if err != nil {
		g.mu.Lock()
		r.records-- // the next one gets this place, and the note if it was the last
		g.refusalsOf(who).left++
		g.mu.Unlock()
	}
	return err
}

// refusalsOf returns the count of this minute. The caller holds the lock.
func (g *Gateway) refusalsOf(who Caller) *refusals {
	id := who.TenantID + who.PersonID
	r := g.minutes[id]
	if r == nil {
		r = &refusals{who: who}
		r.timer = time.AfterFunc(time.Minute, func() { g.endMinute(id) })
		g.minutes[id] = r
	}
	return r
}

// endMinute writes down how many calls of a person have no record.
func (g *Gateway) endMinute(id string) {
	g.mu.Lock()
	r := g.minutes[id]
	if r == nil || g.closing {
		g.mu.Unlock()
		return // Close does it
	}
	delete(g.minutes, id)
	g.numbers.Add(1)
	g.mu.Unlock()
	defer g.numbers.Done()
	if err := g.writeNumber(r); err != nil {
		g.log.Error("the number of refused calls was not recorded, the next try is in a minute", "tenant", r.who.TenantID, "calls", r.left, "err", err)
		g.mu.Lock()
		g.refusalsOf(r.who).left += r.left
		g.mu.Unlock()
	}
}

// writeNumber writes one record for all calls of r that have none. Nobody else has r any more.
func (g *Gateway) writeNumber(r *refusals) error {
	if r.left == 0 {
		return nil
	}
	reason := fmt.Sprintf("%d more refused calls have no record of their own. At most %d in a minute get one.", r.left, ownRecords)
	if r.left == 1 {
		reason = fmt.Sprintf("1 more refused call has no record of its own. At most %d in a minute get one.", ownRecords)
	}
	_, err := g.trail.Append(context.Background(), r.who.TenantID, audit.Call{
		UserID: r.who.PersonID, User: r.who.Person, Role: r.who.Role,
		Tool: onlyCounted, Decision: audit.Denied, Outcome: audit.Failed, Reason: reason,
	})
	return err
}

// Close writes down what is only counted so far, and waits for a number that is just being written.
// Call it when no more requests come in, and before the database is closed.
func (g *Gateway) Close(ctx context.Context) error {
	g.mu.Lock()
	g.closing = true
	g.mu.Unlock()
	done := make(chan error, 1)
	go func() {
		g.numbers.Wait() // one that fails goes back into minutes
		g.mu.Lock()
		open := g.minutes
		g.minutes = map[string]*refusals{}
		g.mu.Unlock()
		var failed error
		for _, r := range open {
			r.timer.Stop()
			if err := g.writeNumber(r); err != nil {
				failed = errors.Join(failed, fmt.Errorf("%d calls: %w", r.left, err))
			}
		}
		done <- failed
	}()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

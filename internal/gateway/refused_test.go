// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/besfort-ai/besfort/internal/audit"
)

// A client that asks again and again cannot fill the audit trail, and no call goes missing from it.
func TestManyRefusedCalls(t *testing.T) {
	s := newSite(t)
	s.relay(t, s.acme)
	ann := s.client(t, "acme/ann")
	for range ownRecords + 7 {
		if text, failed, err := call(t.Context(), ann, "no_such_tool", nil); err != nil || !failed || text != "the relay has no such tool: restart the AI client, so that it reads the list of tools again" {
			t.Fatalf("%q %v %v", text, failed, err)
		}
	}
	// Neither her own calls that work nor other people's refused ones are only counted.
	if text, failed, err := call(t.Context(), ann, "echo", nil); failed || err != nil {
		t.Fatalf("%q %v", text, err)
	}
	if _, failed, _ := call(t.Context(), s.client(t, "acme/bob"), "no_such_tool", nil); !failed {
		t.Fatal("not refused")
	}
	if err := s.gate.Close(t.Context()); err != nil { // the server stops
		t.Fatal(err)
	}
	r := s.records(t, s.acme, ownRecords+3)
	if why := r[ownRecords-1].Reason; !strings.Contains(why, "only counted") || !strings.Contains(why, "This one: the relay has no such tool") {
		t.Errorf("the last record of its own says %q", why)
	}
	if r[ownRecords].Tool != "echo" || r[ownRecords+1].UserID != "bob" {
		t.Errorf("%+v", r[ownRecords:])
	}
	if last := r[ownRecords+2]; !strings.HasPrefix(last.Reason, "7 more refused calls") || last.UserID != "ann" || last.Decision != audit.Denied {
		t.Errorf("the number stands in %+v", last)
	}
}

// brokenTrail stands for the audit trail. It keeps the reasons, unless the database is away.
type brokenTrail struct {
	Trail
	mu      sync.Mutex
	slow    time.Duration
	away    bool
	reasons []string
}

func (b *brokenTrail) Append(_ context.Context, _ string, c audit.Call) (audit.Record, error) {
	b.mu.Lock()
	slow := b.slow
	b.mu.Unlock()
	time.Sleep(slow)
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.away {
		return audit.Record{}, errors.New("database away")
	}
	b.reasons = append(b.reasons, c.Reason)
	return audit.Record{}, nil
}

// goAway empties the trail, and takes the database away or brings it back. slow is how long it takes
// for one record from now on.
func (b *brokenTrail) goAway(away bool, slow time.Duration) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.away, b.slow, b.reasons = away, slow, nil
}

func TestTheNumberOfRefusedCalls(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		trail := &brokenTrail{}
		g := New(nil, trail, nil, slog.New(slog.DiscardHandler), "test")
		refuse := func(n int) (failed int) {
			for range n {
				if g.refused(t.Context(), Caller{TenantID: "acme", PersonID: "ann"}, audit.Call{Reason: "no"}) != nil {
					failed++
				}
			}
			return failed
		}
		wait := func() { time.Sleep(time.Minute); synctest.Wait() }

		refuse(ownRecords)
		wait()
		if n := len(trail.reasons); n != ownRecords {
			t.Errorf("%d records for %d calls", n, ownRecords)
		}
		// The next minute counts anew. Calls whose record could not be written are in the number, and
		// a number that could not be written comes a minute later.
		trail.goAway(true, 0)
		if n := refuse(ownRecords + 5); n != ownRecords+5 {
			t.Errorf("%d calls heard that there is no record", n)
		}
		wait()
		trail.goAway(false, 0)
		wait()
		if got := strings.Join(trail.reasons, "|"); !strings.HasPrefix(got, "25 more refused calls") || len(trail.reasons) != 1 {
			t.Errorf("after the database came back: %q", got)
		}
		// The server stops while a number is being written, and that write fails.
		trail.goAway(false, 0)
		refuse(ownRecords + 3)
		trail.goAway(true, 5*time.Second)
		wait()
		time.AfterFunc(6*time.Second, func() { trail.goAway(false, 0) })
		if err := g.Close(t.Context()); err != nil {
			t.Error(err)
		}
		if got := strings.Join(trail.reasons, "|"); !strings.HasPrefix(got, "3 more refused calls") || len(trail.reasons) != 1 {
			t.Errorf("after the stop: %q", got)
		}
		refuse(ownRecords + 3)
		trail.goAway(true, 0)
		if g.Close(t.Context()) == nil {
			t.Error("nobody hears that the number is lost")
		}
	})
}

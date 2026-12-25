package audit_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/store"
)

// slow is a test with reads that go on until end.
type slow struct {
	log     *audit.Log
	release chan struct{}
	reads   sync.WaitGroup
}

func newSlow(t *testing.T, f fixture, connections int32) *slow {
	t.Helper()
	few := f.pool.Config()
	few.MaxConns = connections
	pool, err := pgxpool.NewWithConfig(t.Context(), few)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return &slow{log: audit.New(store.New(pool)).Waits(time.Minute), release: make(chan struct{})}
}

type read func(ctx context.Context, tenantID string, do func() error) error

// begin starts many reads. Only want of them may run at the same time.
func (s *slow) begin(t *testing.T, r read, tenant string, many, want int) {
	t.Helper()
	began := make(chan struct{}, many)
	for range many {
		s.reads.Go(func() {
			err := r(t.Context(), tenant, func() error {
				began <- struct{}{}
				<-s.release
				return nil
			})
			if err != nil {
				t.Errorf("a read that waited for its turn: %v", err)
			}
		})
	}
	for n := range want {
		select {
		case <-began:
		case <-time.After(20 * time.Second):
			t.Errorf("only %d reads began, not %d", n, want)
			return
		}
	}
	select {
	case <-began:
		t.Errorf("more than %d reads at the same time", want)
	case <-time.After(200 * time.Millisecond):
	}
}

func (s *slow) end() {
	close(s.release)
	s.reads.Wait()
	s.release = make(chan struct{})
}

func (s *slow) list(tenant string) func(context.Context) error {
	return func(ctx context.Context) error { _, _, err := s.log.List(ctx, tenant, audit.Filter{}); return err }
}

func (s *slow) check(tenant string) func(context.Context) error {
	return func(ctx context.Context) error { _, err := s.log.Verify(ctx, tenant); return err }
}

// quick does something that must not wait for the slow reads.
func quick(t *testing.T, what string, do func(context.Context) error) {
	t.Helper()
	ctx, stop := context.WithTimeout(t.Context(), 20*time.Second)
	defer stop()
	if err := do(ctx); err != nil {
		t.Errorf("%s: %v", what, err)
	}
}

// However many slow reads there are, the others still get a connection to the database.
func TestSlowReadsLeaveConnectionsForOthers(t *testing.T) {
	f := setup(t)
	s := newSlow(t, f, 5) // three lists at the same time, two of them for one organization, and three checks
	const third = "00000000-0000-0000-0000-000000000003"
	others := func(when string) {
		t.Helper()
		for _, tenant := range []string{f.a, f.b} {
			quick(t, "a new record "+when, func(ctx context.Context) error { _, err := s.log.Append(ctx, tenant, call()); return err })
			quick(t, "one record "+when, func(ctx context.Context) error { _, err := s.log.Get(ctx, tenant, 1); return err })
		}
	}

	s.begin(t, s.log.ReadMany, f.a, 10, 2)
	quick(t, "another organization beside the lists of one", s.list(f.b))
	s.begin(t, s.log.ReadMany, f.b, 10, 1)
	others("beside lists")
	quick(t, "a check beside lists", s.check(f.a))
	// Nobody waits for long, and each kind of list waits. The third organization waits only for the others.
	short := s.log.Waits(300 * time.Millisecond)
	for range 3 {
		for what, ask := range map[string]func(ctx context.Context) error{
			"the list":           func(ctx context.Context) error { _, _, err := short.List(ctx, f.a, audit.Filter{}); return err },
			"the choices":        func(ctx context.Context) error { _, err := short.Choices(ctx, f.a); return err },
			"another one's list": func(ctx context.Context) error { _, _, err := short.List(ctx, third, audit.Filter{}); return err },
		} {
			if err := ask(t.Context()); !errors.Is(err, audit.ErrBusy) {
				t.Errorf("%s didn't wait for its turn: %v", what, err)
			}
		}
	}
	gone, leave := context.WithCancel(t.Context())
	leave()
	if err := s.list(f.a)(gone); !errors.Is(err, context.Canceled) {
		t.Errorf("somebody left while they waited: %v", err)
	}
	s.end()

	s.begin(t, s.log.ReadAll, f.a, 5, 3)
	quick(t, "a list beside checks", s.list(f.a))
	quick(t, "the list of another organization beside checks", s.list(f.b))
	others("beside checks")
	s.begin(t, s.log.ReadMany, f.a, 5, 1)
	others("beside checks and lists")
	// A check waits as long as whoever asked for it does, and not only as long as a list.
	soon, stop := context.WithTimeout(t.Context(), 600*time.Millisecond)
	defer stop()
	begun := time.Now()
	if _, err := s.log.Waits(50*time.Millisecond).Verify(soon, f.b); !errors.Is(err, context.DeadlineExceeded) || time.Since(begun) < 500*time.Millisecond {
		t.Errorf("a check didn't wait for its turn: %v after %s", err, time.Since(begun))
	}
	s.end()

	for _, tenant := range []string{f.a, f.b, third} {
		quick(t, "the list afterwards", s.list(tenant))
	}
	quick(t, "the check afterwards", s.check(f.a))
}

// The number of connections comes from the database's settings.
func TestSlowReadsWithTwoConnections(t *testing.T) {
	f := setup(t)
	s := newSlow(t, f, 2)
	if _, err := s.log.Append(t.Context(), f.a, call()); err != nil {
		t.Fatal(err)
	}
	s.begin(t, s.log.ReadMany, f.a, 5, 1)
	quick(t, "a check beside a list", s.check(f.a))
	quick(t, "one record beside a list", func(ctx context.Context) error { _, err := s.log.Get(ctx, f.a, 1); return err })
	s.end()
	s.begin(t, s.log.ReadAll, f.a, 5, 1)
	quick(t, "a list beside a check", s.list(f.b))
	s.end()
}

func TestHowManyLongReads(t *testing.T) {
	for connections, want := range map[int][3]int{2: {1, 2, 1}, 3: {1, 2, 1}, 4: {2, 3, 2}, 5: {3, 4, 2}, 10: {8, 9, 2}, 100: {98, 99, 2}} {
		if each, both, ofOne := audit.Share(connections); [3]int{each, both, ofOne} != want {
			t.Errorf("with %d connections: %d of each kind, %d together, %d for one organization, want %v", connections, each, both, ofOne, want)
		}
	}
	if audit.LongestWait != 5*time.Second { // the page says it after so long, and a request may take 30
		t.Errorf("a list waits %s", audit.LongestWait)
	}
}

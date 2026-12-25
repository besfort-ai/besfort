package audit

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
)

// longestWait is how long a read waits for its turn. A person looks at an empty page meanwhile.
const longestWait = 5 * time.Second

// ErrBusy means that the turn of a read did not come in time.
var ErrBusy = errors.New("audit: too many long reads at the same time")

// turns lets the reads of many records wait for each other. They can take seconds, and everything that the server
// does needs a connection to the database.
type turns struct {
	lists, checks chan struct{}
	long          chan struct{} // both together
	ofOne         int           // lists at the same time for one organization, so that others get a turn too
	one           sync.Map      // the turns for lists of each organization
}

func newTurns(connections int) *turns {
	each, both, ofOne := share(connections)
	return &turns{lists: make(chan struct{}, each), checks: make(chan struct{}, each), long: make(chan struct{}, both), ofOne: ofOne}
}

// share says how many lists run at the same time, as many checks of a whole chain, and how many of both together.
// A check can take many times as long as a list. So checks alone never use up what both have together, and there is
// always a turn for a list. Everything else has at least one connection for itself, except when there are only two.
func share(connections int) (each, both, ofOne int) {
	each = max(connections-2, 1)
	return each, each + 1, min(each, 2) // the page with the list reads two at once
}

// readMany is InTenant for a list of records, or for what the filters offer.
func (l *Log) readMany(ctx context.Context, tenantID string, fn func(tx pgx.Tx) error) error {
	wait, stop := context.WithTimeout(ctx, l.wait)
	defer stop()
	one, _ := l.turns.one.LoadOrStore(tenantID, make(chan struct{}, l.turns.ofOne))
	// First among its own, so that one organization doesn't stand in the line of all with more than these.
	for _, line := range []chan struct{}{one.(chan struct{}), l.turns.lists, l.turns.long} {
		if err := turn(wait, line); err != nil {
			if ctx.Err() == nil {
				err = ErrBusy
			}
			return err
		}
		defer func() { <-line }()
	}
	return l.store.InTenant(ctx, tenantID, fn)
}

// readAll is InTenant for the check of a whole chain. It waits as long as whoever asked does.
func (l *Log) readAll(ctx context.Context, tenantID string, fn func(tx pgx.Tx) error) error {
	for _, line := range []chan struct{}{l.turns.checks, l.turns.long} {
		if err := turn(ctx, line); err != nil {
			return fmt.Errorf("the turn of a check did not come: %w", err)
		}
		defer func() { <-line }()
	}
	return l.store.InTenant(ctx, tenantID, fn)
}

func turn(ctx context.Context, line chan struct{}) error {
	select {
	case line <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

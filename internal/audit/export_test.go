package audit

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// Aged returns a Log whose records are d old when they are written.
func (l *Log) Aged(d time.Duration) *Log {
	return &Log{store: l.store, age: d, batch: l.batch, turns: l.turns, wait: l.wait}
}

// Batch returns a Log whose clean-up deletes n records at a time.
func (l *Log) Batch(n int) *Log { return &Log{store: l.store, batch: n, turns: l.turns, wait: l.wait} }

// Sum calculates the hash again.
func (r Record) Sum() (string, error) { return r.sum() }

// ReadMany is a read of many records that takes as long as fn.
func (l *Log) ReadMany(ctx context.Context, tenantID string, fn func() error) error {
	return l.readMany(ctx, tenantID, func(pgx.Tx) error { return fn() })
}

// Waits returns a Log with the same turns that waits d for one.
func (l *Log) Waits(d time.Duration) *Log {
	return &Log{store: l.store, batch: l.batch, turns: l.turns, wait: d}
}

// ReadAll holds the turn of a check while do runs.
func (l *Log) ReadAll(ctx context.Context, tenantID string, do func() error) error {
	return l.readAll(ctx, tenantID, func(pgx.Tx) error { return do() })
}

const LongestWait = longestWait

var Share = share

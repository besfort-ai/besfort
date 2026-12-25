package audit

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// Aged returns a Log whose records are d old when they are written.
func (l *Log) Aged(d time.Duration) *Log {
	c := *l
	c.age = d
	return &c
}

// Batch returns a Log whose clean-up deletes n records at a time.
func (l *Log) Batch(n int) *Log {
	c := *l
	c.batch = n
	return &c
}

// Parts returns a Log whose check reads n records at a time.
func (l *Log) Parts(n int) *Log {
	c := *l
	c.part = n
	return &c
}

// Part says how many records a check reads at a time.
func (l *Log) Part() int { return l.part }

// Sum calculates the hash again.
func (r Record) Sum() (string, error) { return r.sum() }

// ReadMany is a read of many records that takes as long as fn.
func (l *Log) ReadMany(ctx context.Context, tenantID string, fn func() error) error {
	return l.readMany(ctx, tenantID, func(pgx.Tx) error { return fn() })
}

// Waits returns a Log with the same turns that waits d for one.
func (l *Log) Waits(d time.Duration) *Log {
	c := *l
	c.wait = d
	return &c
}

// ReadAll holds the turn of a check while do runs.
func (l *Log) ReadAll(ctx context.Context, tenantID string, do func() error) error {
	return l.readAll(ctx, tenantID, func(pgx.Tx) error { return do() })
}

const LongestWait = longestWait

var Share = share

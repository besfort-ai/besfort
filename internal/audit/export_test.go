package audit

import "time"

// Aged returns a Log whose records are d old when they are written.
func (l *Log) Aged(d time.Duration) *Log { return &Log{store: l.store, age: d, batch: l.batch} }

// Batch returns a Log whose clean-up deletes n records at a time.
func (l *Log) Batch(n int) *Log { return &Log{store: l.store, batch: n} }

// Sum calculates the hash again.
func (r Record) Sum() (string, error) { return r.sum() }

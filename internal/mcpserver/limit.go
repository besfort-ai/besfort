// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: Apache-2.0

package mcpserver

import (
	"context"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

const (
	// atOnce is the part of the calls of a minute that can come at the same time: a sixth.
	atOnce = 6
	// forAll is how many calls a minute the relay lets through in all, and forOne how many for one person or
	// one device. Both are more with many devices, for one up to mostCalls.
	forAll, forOne, mostCalls = 300, 60, 600
	// patience is the longest that a call waits for its turn.
	patience = 10 * time.Second
	// manyBuckets is how many persons or devices the relay counts before it forgets the quiet ones.
	manyBuckets = 1000
)

// limits counts the calls, in all and for each person and device.
type limits struct {
	mu              sync.Mutex // so that no other call takes a turn before one that came too early gave its turn back
	total           *rate.Limiter
	one             int // calls a minute for one person or device
	persons, device map[string]*rate.Limiter
}

func bucket(perMinute int) *rate.Limiter {
	return rate.NewLimiter(rate.Limit(float64(perMinute)/60), max(1, perMinute/atOnce))
}

// newLimits takes the number of the config. When it is set, it is the most for all together, and one person can use it up.
// Otherwise one busy person always leaves at least as many calls as one person gets.
func newLimits(set, devices int) *limits {
	all, one := set, set
	if set <= 0 {
		one = min(max(forOne, devices*atOnce), mostCalls) // so that one question to every device fits
		all = max(forAll, 2*one)
	}
	return &limits{total: bucket(all), one: one, persons: map[string]*rate.Limiter{}, device: map[string]*rate.Limiter{}}
}

// of is the bucket of one person or device. A full one says no more than a new one, so it can be forgotten.
func (l *limits) of(buckets map[string]*rate.Limiter, name string) *rate.Limiter {
	l.mu.Lock()
	defer l.mu.Unlock()
	if b := buckets[name]; b != nil {
		return b
	}
	if len(buckets) >= manyBuckets {
		for other, b := range buckets {
			if b.Tokens() >= float64(b.Burst()) {
				delete(buckets, other)
			}
		}
	}
	buckets[name] = bucket(l.one)
	return buckets[name]
}

// now counts a call in this bucket when there is a place at this moment, and says whether there was one.
func (l *limits) now(b *rate.Limiter) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return b.Allow()
}

// turn counts a call in each of these buckets. An AI client often asks many things at the same moment, so a call that is
// only a little too early waits. It returns false when the wait would be too long, or when nobody waits for the call any
// more. A call that is refused here counts in none of these buckets. One that a busy device refuses still counts for the
// person and in all, because each has a line in the audit file, and nobody may fill the disk with them.
func (l *limits) turn(ctx context.Context, buckets ...*rate.Limiter) bool {
	l.mu.Lock()
	now, wait := time.Now(), time.Duration(0)
	places := make([]*rate.Reservation, len(buckets))
	for i, b := range buckets {
		places[i] = b.ReserveN(now, 1)
		wait = max(wait, places[i].DelayFrom(now))
	}
	// A call that doesn't run counts nowhere, also where it didn't have to wait. CancelAt only gives back what was still
	// to come, so the others get their one back by taking minus one.
	giveBack := func(at time.Time) {
		for i, p := range places {
			if p.DelayFrom(now) <= at.Sub(now) {
				buckets[i].AllowN(at, -1)
			} else {
				p.CancelAt(at)
			}
		}
	}
	if wait > patience {
		giveBack(now)
	}
	l.mu.Unlock()
	if wait == 0 || wait > patience {
		return wait == 0
	}
	select {
	case <-time.After(wait):
		return ctx.Err() == nil // both can come at the same moment
	case <-ctx.Done():
		l.mu.Lock()
		defer l.mu.Unlock()
		giveBack(time.Now()) // gives back what no later call counts on
		return false
	}
}

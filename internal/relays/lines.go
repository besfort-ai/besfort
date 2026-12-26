package relays

import (
	"context"
	"sync"
	"time"
)

// strangerLimit is how long the database may work for somebody who still has to show who they are.
const strangerLimit = 5 * time.Second

// lines are where they wait for the database, so that many at once leave connections to it for everybody else.
//
// A relay that was connected to this server before has a line of its own. And of each organization only one is in work
// at a time, so nobody can take all the places with one of them that is slow.
type lines struct {
	known, others chan struct{}

	mu   sync.Mutex
	each map[string]*line // by organization, only as long as somebody is there
}

type line struct {
	place chan struct{}
	here  int
}

// newLines needs to know how many connections to the database there are. With two, there is one line for all, because one
// connection stays free.
func newLines(connections int) *lines {
	l := &lines{others: make(chan struct{}, min(max(1, (connections-1)/2), 8)), each: map[string]*line{}}
	if l.known = l.others; connections > 2 {
		l.known = make(chan struct{}, 1)
	}
	return l
}

// enter waits for a place. Without an error, the caller gives it back with leave.
func (l *lines) enter(ctx context.Context, tenantID string, known bool) (leave func(), err error) {
	all, name := l.others, tenantID
	if known {
		all, name = l.known, tenantID+" known"
	}
	l.mu.Lock()
	own := l.each[name]
	if own == nil {
		own = &line{place: make(chan struct{}, 1)}
		l.each[name] = own
	}
	own.here++
	l.mu.Unlock()
	gone := func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		if own.here--; own.here == 0 {
			delete(l.each, name)
		}
	}
	select {
	case own.place <- struct{}{}:
	case <-ctx.Done():
		gone()
		return nil, ctx.Err()
	}
	select {
	case all <- struct{}{}:
		return func() { <-all; <-own.place; gone() }, nil
	case <-ctx.Done():
		<-own.place
		gone()
		return nil, ctx.Err()
	}
}

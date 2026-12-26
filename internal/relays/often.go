package relays

import (
	"maps"
	"slices"
	"time"
)

// Two relays with the same key take turns: each new connection ends the other one, and that one comes back
// after a moment. The page would only ever say "Connected". So the Hub counts how often a relay came.
// After a while they rest for up to 5 minutes, the longest pause of a relay, and then come one right after the other.
const (
	often   = 6 // so many times
	oftenIn = 30 * time.Minute
	quiet   = 7 * time.Minute // without a new connection for this long, it is over
	mostOf  = 99              // no more are kept
)

// arrivals are the times at which the relay of an organization connected.
type arrivals struct {
	relay string
	at    []time.Time
	said  bool // it was often, and is not over
}

// arrived writes down that a relay connected, and says whether that begins to be often. The caller holds mu.
func (h *Hub) arrived(tenantID, relay string, now time.Time) (begins bool) {
	maps.DeleteFunc(h.came, func(_ string, a *arrivals) bool { // those that count no more
		return !slices.ContainsFunc(a.at, func(t time.Time) bool { return now.Sub(t) <= oftenIn })
	})
	a := h.came[tenantID]
	if a == nil || a.relay != relay { // a new relay in the place of another one starts from the beginning
		a = &arrivals{relay: relay}
		h.came[tenantID] = a
	}
	before := a.lately(now) > 0
	a.at = append(a.at, now)
	if len(a.at) > mostOf {
		a.at = slices.Delete(a.at, 0, len(a.at)-mostOf)
	}
	return a.lately(now) > 0 && !before
}

// lately says how many times the relay connected in the last 30 minutes, or 0 when that is not often. Once it
// was often, it stays so until it is quiet. Otherwise a relay that comes about six times would be on and off.
func (a *arrivals) lately(now time.Time) int {
	if a == nil {
		return 0
	}
	a.at = slices.DeleteFunc(a.at, func(t time.Time) bool { return now.Sub(t) > oftenIn })
	a.said = len(a.at) > 0 && (a.said || len(a.at) >= often) && now.Sub(a.at[len(a.at)-1]) <= quiet
	if !a.said {
		return 0
	}
	return len(a.at)
}

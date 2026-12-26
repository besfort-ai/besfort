package relays

import (
	"testing"
	"time"
)

func TestHowOftenARelayConnected(t *testing.T) {
	h := &Hub{came: map[string]*arrivals{}}
	now := time.Now()
	for i := range often - 1 {
		if h.arrived("acme", "one", now.Add(time.Duration(i)*time.Second)) || h.came["acme"].lately(now.Add(time.Minute)) != 0 {
			t.Fatalf("%d times is said to be often", i+1)
		}
	}
	// The first five are just not too long ago.
	last := now.Add(oftenIn)
	if !h.arrived("acme", "one", last) || h.came["acme"].lately(last) != often {
		t.Errorf("%d times is not often", often)
	}
	if h.arrived("acme", "one", last) || h.came["acme"].lately(last) != often+1 {
		t.Error("it begins twice")
	}
	if h.arrived("other", "one", last) || h.came["other"].lately(last) != 0 {
		t.Error("another organization has it too")
	}
	for range 3 * mostOf {
		h.arrived("acme", "one", last)
	}
	if n := h.came["acme"].lately(last.Add(quiet)); n != mostOf {
		t.Errorf("%d are kept", n)
	}
	if n := h.came["acme"].lately(last.Add(quiet + time.Second)); n != 0 {
		t.Errorf("it is over, but the page says %d", n)
	}
	if h.arrived("acme", "two", last) || h.came["acme"].lately(last) != 0 {
		t.Error("a new relay takes over how often the old one came")
	}
	if n := h.came["nobody"].lately(now); n != 0 {
		t.Errorf("an organization without a relay: %d", n)
	}
}

// Five of six are too long ago when the next one comes.
func TestOnlyTheLastHalfHourCounts(t *testing.T) {
	h := &Hub{came: map[string]*arrivals{}}
	now := time.Now()
	for range often - 1 {
		h.arrived("acme", "one", now)
	}
	if h.arrived("acme", "one", now.Add(oftenIn+time.Second)) {
		t.Error("connections of more than half an hour ago count")
	}
}

// Once the page and the log said it, they don't say it on and off.
func TestOftenBeginsOnce(t *testing.T) {
	minutes := func(m float64) time.Duration { return time.Duration(m * float64(time.Minute)) }
	// What two real relays with one key did in eleven minutes, and then with the longest pause of a relay.
	turns := []time.Duration{}
	for _, s := range []float64{0, 3, 3.6, 4.5, 5.8, 7.1, 9.8, 13.1, 20.9, 26.4, 42.3, 52.2, 80.8, 106.5, 153.1, 190.8, 270, 270.5, 480.6, 481.3, 663.3, 664} {
		turns = append(turns, minutes(s/60))
	}
	for m := 16.0; m < 120; m += 5 {
		turns = append(turns, minutes(m), minutes(m)+time.Second)
	}
	every := []time.Duration{} // one relay whose connection breaks again and again
	for i := range 20 {
		every = append(every, minutes(5.5*float64(i)))
	}
	for name, all := range map[string][]time.Duration{"two that take turns": turns, "every five and a half minutes": every} {
		h := &Hub{came: map[string]*arrivals{}}
		now, begins := time.Now(), 0
		for i, d := range all {
			if i >= often && h.came["acme"].lately(now.Add(d)) == 0 {
				t.Errorf("%s: just before connection %d, the page says nothing", name, i+1)
			}
			if h.arrived("acme", "one", now.Add(d)) {
				begins++
			}
		}
		if begins != 1 {
			t.Errorf("%s: it begins %d times", name, begins)
		}
		// A day later, with nobody who looked at the page in between.
		if n := h.came["acme"].lately(now.Add(24 * time.Hour)); n != 0 {
			t.Errorf("%s: a day later the page says %d", name, n)
		}
	}
}

// An organization whose relay is long gone takes no room, also when the page looked at it since.
func TestArrivalsThatCountNoMore(t *testing.T) {
	h := &Hub{came: map[string]*arrivals{}}
	now := time.Now()
	for _, gone := range []string{"a", "b", "c"} {
		h.arrived(gone, "one", now)
	}
	if n := h.came["b"].lately(now.Add(2 * oftenIn)); n != 0 {
		t.Errorf("still often: %d", n)
	}
	h.arrived("c", "one", now.Add(oftenIn))
	if h.arrived("acme", "one", now.Add(oftenIn+time.Second)) || len(h.came) != 2 || h.came["acme"] == nil || h.came["c"] == nil {
		t.Errorf("kept: %v", h.came)
	}
}

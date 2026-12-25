package relays

import (
	"context"
	"errors"
	"strconv"
	"testing"
	"time"
)

func TestLines(t *testing.T) {
	for connections, want := range map[int]int{2: 1, 3: 1, 5: 2, 9: 4, 100: 8} {
		if got := cap(newLines(connections).others); got != want {
			t.Errorf("%d connections: %d places, want %d", connections, got, want)
		}
	}
	for connections := 2; connections <= 100; connections++ {
		l, places := newLines(connections), 0
		for i := range connections { // for each a known relay and somebody else, all of other organizations
			for _, known := range []bool{true, false} {
				ctx, cancel := context.WithTimeout(t.Context(), time.Millisecond)
				if _, err := l.enter(ctx, strconv.Itoa(i), known); err == nil {
					places++
				}
				cancel()
			}
		}
		if places < 1 || places >= connections {
			t.Errorf("%d connections: %d places of both lines, so none stays free", connections, places)
		}
	}
	l := newLines(5)
	enter := func(name string, known bool) func() {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		leave, err := l.enter(ctx, name, known)
		if err != nil {
			t.Fatalf("%s has no place: %v", name, err)
		}
		return leave
	}
	waits := func(name string, known bool) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
		defer cancel()
		if _, err := l.enter(ctx, name, known); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("%s doesn't wait: %v", name, err)
		}
	}
	a := enter("a", false)
	waits("a", false) // only one of each organization
	b := enter("b", false)
	waits("c", false) // all places are taken
	known := enter("a", true)
	waits("b", true)
	first, second := make(chan error, 1), make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
		defer cancel()
		_, err := l.enter(ctx, "c", false)
		first <- err
	}()
	time.Sleep(50 * time.Millisecond) // until it is the first of its organization
	go func() {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		leave, err := l.enter(ctx, "c", false)
		if err == nil {
			leave()
		}
		second <- err
	}()
	if err := <-first; !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("the first one doesn't wait: %v", err)
	}
	b()
	if err := <-second; err != nil {
		t.Errorf("the first one gave up and kept the place: %v", err)
	}
	a()
	enter("a", false)()
	known()
	enter("b", true)()
	enter("c", true)()
	if len(l.each) != 0 || len(l.known) != 0 || len(l.others) != 0 {
		t.Errorf("somebody still has a place: %d organizations, %d known, %d others", len(l.each), len(l.known), len(l.others))
	}
}

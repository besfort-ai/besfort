// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/besfort-ai/besfort/internal/crash"
	"github.com/besfort-ai/besfort/internal/devicetls"
)

type quotingError struct{ timeout bool }

func (quotingError) Error() string   { return `malformed answer "hunter2"` }
func (e quotingError) Timeout() bool { return e.timeout }
func (quotingError) Temporary() bool { return false }

// Only errors that can't hold text from the device are passed on.
func TestConnectionError(t *testing.T) {
	for _, c := range []struct {
		err     error
		want    string
		timeout bool
	}{
		{quotingError{timeout: true}, "the device did not answer in time; try again, and check the device if it happens again", true},
		{quotingError{}, "the device did not send a valid answer; check that the address and the port are right", false},
		{errors.New("hunter2"), "the device did not send a valid answer; check that the address and the port are right", false},
		{&net.OpError{Op: "read", Net: "tcp", Err: errors.New("connection reset")}, "the connection to the device broke off (connection reset); try again, and check the device if it happens again", false},
		{&net.OpError{Op: "dial", Net: "tcp", Err: &net.DNSError{Name: "fw.example.lan", IsNotFound: true}}, "the name fw.example.lan is not known in the relay's network; check the address, or use the IP address", false},
		{&net.DNSError{Name: "fw.example.lan", IsTimeout: true}, "the name server of the relay's computer could not say where fw.example.lan is; check that name server, or use the IP address", true},
	} {
		for _, err := range []error{c.err, &url.Error{Op: "Get", URL: "https://hunter2", Err: fmt.Errorf("hunter2: %w", c.err)}} {
			got := devicetls.Error(err)
			var network net.Error
			if got.Error() != c.want || (errors.As(got, &network) && network.Timeout()) != c.timeout {
				t.Errorf("devicetls.Error(%v) = %v, want %q, timeout %v", err, got, c.want, c.timeout)
			}
		}
	}
}

// Many questions wait for the second try of a refused key. Only one of them makes it.
func TestOneQuestionTriesTheKeyAgain(t *testing.T) {
	t.Parallel()
	now := time.Now()
	c := &Client{now: func() time.Time { return now }}
	_ = c.failed(&try{}, &APIError{Status: http.StatusUnauthorized})
	now = now.Add(secondTry)
	_, first := c.holdBack()
	if _, second := c.holdBack(); first != nil || second == nil {
		t.Errorf("the first question: %v, the second: %v", first, second)
	}
}

// quietFortiGate gives one answer after the other: a status, or one of these.
type quietFortiGate struct {
	t       *testing.T
	answers []int
	asked   int
}

const (
	never  = -iota - 1 // no answer
	away               // it can't be reached, so it doesn't get the key
	cut                // the answer stops after its first line
	cut401             // the same, and the first line says 401
	html               // a page that isn't JSON
)

type endless struct{ ctx context.Context }

func (e endless) Read([]byte) (int, error) { <-e.ctx.Done(); return 0, e.ctx.Err() }
func (endless) Close() error               { return nil }

func (f *quietFortiGate) RoundTrip(r *http.Request) (*http.Response, error) {
	f.asked++
	if f.asked > len(f.answers) {
		f.t.Error("one question too many reached the FortiGate")
		return nil, errors.New("too many")
	}
	a := f.answers[f.asked-1]
	if a == away {
		return nil, &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}
	}
	httptrace.ContextClientTrace(r.Context()).GotConn(httptrace.GotConnInfo{})
	switch a {
	case never:
		<-r.Context().Done()
		return nil, r.Context().Err()
	case cut:
		return &http.Response{StatusCode: http.StatusOK, Body: endless{r.Context()}}, nil
	case cut401:
		return &http.Response{StatusCode: http.StatusUnauthorized, Body: endless{r.Context()}}, nil
	}
	if a == html {
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("<html>"))}, nil
	}
	return &http.Response{StatusCode: a, Body: io.NopCloser(strings.NewReader(`{"status":"success","results":{}}`))}, nil
}

// A question without an answer can have been a try with a wrong key, also when somebody stopped it.
// So it counts as one. A key that worked before gets more patience.
func TestUnansweredQuestionsCount(t *testing.T) {
	const second, minute, day = time.Second, time.Minute, 24 * time.Hour
	const slow, refused, held, long, fine, off = "GET /api/v2/monitor/system/status: the device did not answer in time", "HTTP 401", "waits a minute", "waits 5 minutes", "", "GET /api/v2/monitor/system/status: the address in the settings can't be used"
	type question struct {
		after time.Duration // since the start
		stop  time.Duration // when somebody stops it, 0 for never, -1 for before
		want  string
	}
	for name, x := range map[string]struct {
		answers   []int
		questions []question
	}{
		"too late, then refused": {[]int{never, 401}, []question{
			{0, 0, slow}, {21 * second, 0, held}, {80*second - 1, 0, held}, {80 * second, 0, refused}, {day, 0, refused}}},
		"stopped, then refused": {[]int{never, 401}, []question{
			{0, second, "canceled"}, {2 * second, 0, "What happened last: somebody stopped"}, {61 * second, 0, refused}, {day, 0, refused}}},
		"cut, then refused": {[]int{cut, 401}, []question{
			{0, 0, "the answer is not complete"}, {21 * second, 0, held}, {2 * minute, 0, refused}, {day, 0, refused}}},
		"refused, and the rest never comes": {[]int{cut401, 401}, []question{
			{0, 0, refused}, {second, 0, refused}, {5 * minute, 0, refused}, {day, 0, refused}}},
		"never an answer": {[]int{never, never, never}, []question{
			{0, 0, slow}, {minute, 0, held}, {2 * minute, 0, slow}, {7 * minute, 0, long}, {8 * minute, 0, slow}}},
		"too late, then taken": {[]int{never, 200, never, 200}, []question{
			{0, 0, slow}, {6 * minute, 0, fine}, {7 * minute, 0, slow}, {8 * minute, 0, fine}}},
		"slow with a good key": {[]int{200, never, never, never, 200, never, 200}, []question{
			{0, 0, fine}, {minute, 0, slow}, {2 * minute, 0, slow}, {2*minute + 21*second, 0, held}, {4 * minute, 0, slow},
			{9 * minute, 0, long}, {10 * minute, 0, fine}, {11 * minute, 0, slow}, {12 * minute, 0, fine}}},
		"the key was changed": {[]int{200, never, 401, 401}, []question{
			{0, 0, fine}, {minute, 0, slow}, {2 * minute, 0, refused}, {3 * minute, 0, refused}, {7 * minute, 0, refused}, {day, 0, refused}}},
		"no answer twice, then refused": {[]int{200, never, never, 401}, []question{
			{0, 0, fine}, {minute, 0, slow}, {2 * minute, 0, slow}, {4 * minute, 0, refused}, {10 * minute, 0, refused}, {day, 0, refused}}},
		"refused, then stopped": {[]int{401, never}, []question{
			{0, 0, refused}, {5 * minute, second, "canceled"}, {6 * minute, 0, refused}, {day, 0, refused}}},
		"refused, then not reached": {[]int{401, away, 401}, []question{
			{0, 0, refused}, {5 * minute, 0, off}, {6 * minute, 0, refused}, {day, 0, refused}}},
		"refused, then a problem": {[]int{401, 500, 200}, []question{
			{0, 0, refused}, {5 * minute, 0, "HTTP 500"}, {5*minute + 1, 0, refused}, {10*minute - 1, 0, refused}, {10 * minute, 0, fine}}},
		"blocked, then no answer": {[]int{429, never, never, 200}, []question{
			{0, 0, "HTTP 429"}, {minute, 0, slow}, {6 * minute, 0, long}, {7 * minute, 0, slow}, {13 * minute, 0, fine}}},
		"an answer that says nothing about the key": {[]int{never, 500, 302, html, 200}, []question{
			{0, 0, slow}, {21 * second, 0, "What happened last: GET /api/v2/monitor/system/status: the device did not answer in time"},
			{2 * minute, 0, "HTTP 500"}, {3*minute - 1, 0, "What happened last: GET /api/v2/monitor/system/status returned HTTP 500"},
			{3 * minute, 0, "HTTP 302"}, {4*minute - 1, 0, "returned HTTP 302"},
			{4 * minute, 0, "not FortiOS JSON"}, {5*minute - 1, 0, "not FortiOS JSON"}, {5 * minute, 0, fine}}},
		"a problem, without a doubt about the key": {[]int{500, 500, html, 200}, []question{
			{0, 0, "HTTP 500"}, {1, 0, "HTTP 500"}, {2, 0, "not FortiOS JSON"}, {3, 0, fine}}},
		"no answer, then not reached": {[]int{never, away, away, 200}, []question{
			{0, 0, slow}, {2 * minute, 0, off}, {2*minute + second, 0, off}, {2*minute + 2*second, 0, fine}}},
		"stopped before it began": {[]int{200}, []question{
			{0, -1, "canceled"}, {1, 0, fine}}},
		"a missing right": {[]int{403, never, 200}, []question{
			{0, 0, "HTTP 403"}, {minute, 0, slow}, {2 * minute, 0, fine}}},
		"not reached": {[]int{away, away, 200}, []question{
			{0, 0, off}, {second, 0, off}, {2 * second, 0, fine}}},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := &quietFortiGate{t: t, answers: x.answers}
				c := &Client{name: "lab", base: &url.URL{Scheme: "https", Host: "fw"}, now: time.Now, http: &http.Client{Transport: f, Timeout: 20 * second}}
				start := time.Now()
				for _, q := range x.questions {
					time.Sleep(q.after - time.Since(start))
					ctx, cancel := context.WithCancel(t.Context())
					if q.stop > 0 {
						time.AfterFunc(q.stop, cancel)
					} else if q.stop < 0 {
						cancel()
					}
					_, err := c.get(ctx, PathSystemStatus, nil)
					cancel()
					if q.want == "" && err != nil || q.want != "" && !strings.Contains(fmt.Sprint(err), q.want) {
						t.Errorf("after %s: %v, want %q", q.after, err, q.want)
					}
					var slow net.Error
					if err != nil && strings.Contains(err.Error(), "What happened last") && (errors.Is(err, context.Canceled) || errors.As(err, &slow)) {
						t.Errorf("after %s: this question has the end of another one", q.after)
					}
				}
				if f.asked != len(f.answers) {
					t.Errorf("%d questions reached the FortiGate, want %d", f.asked, len(f.answers))
				}
			})
		})
	}
}

// slowFortiGate gives the same answer each time, after a while.
type slowFortiGate struct {
	after time.Duration
	right func() bool // whether the key is right
	asked atomic.Int32
}

func (f *slowFortiGate) RoundTrip(r *http.Request) (*http.Response, error) {
	f.asked.Add(1)
	httptrace.ContextClientTrace(r.Context()).GotConn(httptrace.GotConnInfo{})
	select {
	case <-r.Context().Done():
		return nil, r.Context().Err()
	case <-time.After(f.after):
	}
	status := http.StatusOK
	if !f.right() {
		status = http.StatusUnauthorized
	}
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(`{"status":"success","version":"v7.4.9","results":{}}`))}, nil
}

func (f *slowFortiGate) client() *Client {
	return &Client{name: "lab", base: &url.URL{Scheme: "https", Host: "fw"}, now: time.Now, http: &http.Client{Transport: f, Timeout: 20 * time.Second}}
}

// Questions that overlap all the time count too: a key that was changed is not sent without end.
func TestUnansweredQuestionsOverlap(t *testing.T) {
	for askers := 1; askers <= 3; askers++ {
		synctest.Test(t, func(t *testing.T) {
			start := time.Now()
			f := &slowFortiGate{after: 25 * time.Second, right: func() bool { return false }}
			c := f.client()
			c.key.accepted()
			var all sync.WaitGroup
			for i := range askers {
				all.Go(func() {
					time.Sleep(time.Duration(i) * 7 * time.Second)
					for time.Since(start) < time.Hour {
						_, _ = c.get(t.Context(), PathSystemStatus, nil)
						time.Sleep(time.Second)
					}
				})
			}
			all.Wait()
			// Two tries at once, one after a minute, then one every 5 minutes and its 20 seconds.
			if n := int(f.asked.Load()); n < 10 || n > 12+3*askers {
				t.Errorf("%d askers: the key was sent %d times in an hour", askers, n)
			}
		})
	}
}

// Two questions at the same time are one try, whatever their ends are.
func TestTwoQuestionsAtTheSameTime(t *testing.T) {
	for name, x := range map[string]struct {
		taken   bool
		second  int // the answer to the second question
		third   string
		reached int
	}{
		"both without an answer, with a key that worked": {true, never, "", 3},
		"no answer and refused":                          {false, 401, "HTTP 401", 2},
	} {
		synctest.Test(t, func(t *testing.T) {
			now := time.Now()
			f := &quietFortiGate{t: t, answers: []int{never, x.second, 200, 200}}
			c := &Client{name: "lab", base: &url.URL{Scheme: "https", Host: "fw"}, now: func() time.Time { return now }, http: &http.Client{Transport: f}}
			c.key.taken = x.taken
			first, err := c.holdBack()
			if err != nil {
				t.Fatal(err)
			}
			second, err := c.holdBack()
			if err != nil {
				t.Fatal(err)
			}
			first.sent.Store(true)
			second.sent.Store(true)
			now = now.Add(time.Second)
			c.ended(first, context.Canceled, false)
			now = now.Add(time.Second)
			if x.second == never {
				c.ended(second, context.Canceled, false)
			} else {
				_ = c.failed(second, &APIError{Status: x.second})
				c.ended(second, errors.New("refused"), true)
			}
			f.asked = 2
			if _, err := c.get(t.Context(), PathSystemStatus, nil); x.third == "" && err != nil || x.third != "" && !strings.Contains(fmt.Sprint(err), x.third) {
				t.Errorf("%s: %v, want %q", name, err, x.third)
			}
			if f.asked != x.reached {
				t.Errorf("%s: %d questions reached the FortiGate, want %d", name, f.asked, x.reached)
			}
			now = now.Add(secondTry)
			if _, err := c.get(t.Context(), PathSystemStatus, nil); err != nil { // the second try is still there
				t.Errorf("%s: 5 minutes later: %v", name, err)
			}
		})
	}
}

// Somebody stops questions. The stop counts as before, but the question goes on, and its late answer takes the
// doubt away. The key is sent with each question of the table that isn't held back, and never by the relay itself.
func TestAStoppedQuestionGoesOn(t *testing.T) {
	const second, minute = time.Second, time.Minute
	type question struct {
		at, stops time.Duration // stops is 0 when nobody stops it
		want      string        // of its answer
	}
	stop := func(at, stops time.Duration) question { return question{at, stops, "context canceled"} }
	for name, x := range map[string]struct {
		never bool          // the key never worked before
		waits bool          // the relay already waits, because the FortiGate was too slow
		after time.Duration // the FortiGate needs this long for an answer
		from  time.Duration // the key is right from here on
		until time.Duration // and up to here, when that is set
		ask   []question
		asked int32
	}{
		"five in a row":                      {after: 2 * second, ask: []question{stop(0, second), stop(3*second, second), stop(6*second, second), stop(9*second, second), stop(12*second, second), {16 * second, 0, ""}}, asked: 6},
		"two at once":                        {after: 5 * second, ask: []question{stop(0, second), stop(0, second), {second * 6, 0, ""}}, asked: 3},
		"two one after the other, too early": {after: 10 * second, ask: []question{stop(0, second), stop(2*second, second), {4 * second, 0, "waits a minute"}, {11 * second, 0, "waits a minute"}, {64 * second, 0, ""}}, asked: 3},
		"a key that never worked before":     {never: true, after: 2 * second, ask: []question{stop(0, second), {second * 3 / 2, 0, "waits a minute"}, {3 * second, 0, ""}}, asked: 2},
		"no answer in time":                  {after: minute, ask: []question{stop(0, second), stop(3*second, second), {30 * second, 0, "waits a minute"}}, asked: 2},
		"a key that is wrong by now":         {after: 2 * second, from: 24 * time.Hour, ask: []question{stop(0, second), {4 * second, 0, "HTTP 401"}, {minute, 0, "HTTP 401"}, {6 * minute, 0, "HTTP 401"}, {time.Hour, 0, "HTTP 401"}}, asked: 3},
		"two stops, wrong by now":            {after: 2 * second, from: 24 * time.Hour, ask: []question{stop(0, second), stop(4*second, second), {10 * second, 0, "waits a minute"}, {2 * minute, 0, "HTTP 401"}, {time.Hour, 0, "HTTP 401"}}, asked: 3},
		"changed before the late answer":     {after: 5 * second, until: 3 * second, ask: []question{stop(0, second), {4 * second, 0, "HTTP 401"}, {minute, 0, "HTTP 401"}}, asked: 2},
		// The good answer at 5 seconds says nothing about the second question, which had a wrong key already.
		"changed between two stops": {after: 5 * second, until: 5500 * time.Millisecond, ask: []question{stop(0, second), stop(2*second, second), {6 * second, 0, "waits a minute"}, {8 * second, 0, "waits a minute"}, {2 * minute, 0, "HTTP 401"}, {time.Hour, 0, "HTTP 401"}}, asked: 3},
		// Just starting: a 401 for the stopped one is no try that others lose.
		"right after 30 seconds":    {after: 2 * second, from: 30 * second, ask: []question{stop(0, second), {40 * second, 0, ""}, {4 * minute, 0, ""}}, asked: 3},
		"nobody else for 6 minutes": {after: 2 * second, from: 30 * second, ask: []question{stop(0, second), stop(6*minute, second), {8 * minute, 0, ""}, {time.Hour, 0, ""}}, asked: 4},
		"the second try is stopped": {after: 2 * second, from: 30 * second, ask: []question{{0, 0, "HTTP 401"}, stop(6*minute, second), {8 * minute, 0, "HTTP 401"}}, asked: 2},
		"stopped after a wait":      {waits: true, after: 5 * second, ask: []question{{second, 0, "too slow"}, stop(2*minute, second), {2*minute + 3*second, 0, "waits 5 minutes"}, {2*minute + 6*second, 0, ""}}, asked: 2},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				f := &slowFortiGate{after: x.after}
				f.right = func() bool {
					gone := time.Since(start)
					return gone >= x.from && (x.until == 0 || gone < x.until)
				}
				c := f.client()
				if !x.never {
					c.key.accepted()
				}
				if x.waits {
					c.key.unsure = c.key.patience()
					c.wait(unsureWait, errors.New("too slow"))
				}
				var all sync.WaitGroup
				for _, q := range x.ask {
					all.Go(func() {
						time.Sleep(q.at)
						ctx, cancel := context.WithCancel(t.Context())
						defer cancel()
						if q.stops > 0 {
							time.AfterFunc(q.stops, cancel)
						}
						_, err := c.get(ctx, PathPolicies, nil)
						if q.want == "" && err != nil || q.want != "" && !strings.Contains(fmt.Sprint(err), q.want) {
							t.Errorf("at %s: %v, want %q", q.at, err, q.want)
						}
						if back := time.Since(start) - q.at; q.stops > 0 && back != q.stops {
							t.Errorf("at %s: stopped after %s, and it came back after %s", q.at, q.stops, back)
						}
					})
				}
				all.Wait()
				if n := f.asked.Load(); n != x.asked {
					t.Errorf("the key was sent %d times, want %d", n, x.asked)
				}
			})
		})
	}
}

// oneByOne gives each question an answer of its own, after its own time.
type oneByOne struct {
	answers []reply // status only
	after   []time.Duration
	asked   atomic.Int32
}

func (f *oneByOne) RoundTrip(r *http.Request) (*http.Response, error) {
	n := f.asked.Add(1) - 1
	httptrace.ContextClientTrace(r.Context()).GotConn(httptrace.GotConnInfo{})
	select {
	case <-r.Context().Done():
		return nil, r.Context().Err()
	case <-time.After(f.after[n]):
	}
	return &http.Response{StatusCode: f.answers[n].status, Body: io.NopCloser(strings.NewReader(`{"status":"success","results":{}}`))}, nil
}

// The FortiGate blocks the relay after the first question was sent. Its good answer comes much later, when somebody
// has already stopped the try after the block. That try is newer, so everybody still waits.
func TestLateAnswerAfterABlock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := &oneByOne{answers: []reply{{status: 200}, {status: 429}, {status: 200}}, after: []time.Duration{100 * time.Second, 0, time.Hour}}
		c := (&slowFortiGate{}).client()
		c.http = &http.Client{Transport: f, Timeout: 2 * time.Minute}
		c.key.accepted()
		start := time.Now()
		for _, q := range []struct {
			at   time.Duration
			want string
		}{{0, "context canceled"}, {2 * time.Second, "HTTP 429"}, {63 * time.Second, "context canceled"}, {102 * time.Second, "waits 5 minutes"}} {
			time.Sleep(q.at - time.Since(start))
			ctx, cancel := context.WithCancel(t.Context())
			time.AfterFunc(time.Second, cancel)
			if _, err := c.get(ctx, PathPolicies, nil); !strings.Contains(fmt.Sprint(err), q.want) {
				t.Errorf("at %s: %v, want %q", q.at, err, q.want)
			}
			cancel()
		}
		if n := f.asked.Load(); n != 3 {
			t.Errorf("the key was sent %d times, want 3", n)
		}
	})
}

// stopsLater ends in the moment in which somebody waits for its end, but only after everything else has happened.
type stopsLater struct {
	context.Context
	over atomic.Bool
}

func (s *stopsLater) Done() <-chan struct{} {
	synctest.Wait()
	s.over.Store(true)
	done := make(chan struct{})
	close(done)
	return done
}

func (s *stopsLater) Err() error {
	if s.over.Load() {
		return context.Canceled
	}
	return nil
}

// A refusal that is there already counts, also when somebody stops the question in the same moment.
func TestRefusalInTheMomentOfTheStop(t *testing.T) {
	for range 30 { // Go picks one of two ends by chance
		synctest.Test(t, func(t *testing.T) {
			c := (&slowFortiGate{right: func() bool { return false }}).client()
			if _, err := c.get(&stopsLater{Context: t.Context()}, PathPolicies, nil); !strings.Contains(fmt.Sprint(err), "HTTP 401") || !c.key.refused {
				t.Fatalf("%v, counts as refused: %v", err, c.key.refused)
			}
		})
	}
}

// The same when another stopped question goes on already, and this one gets its answer before it can end.
func TestRefusalBeforeTheEnd(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := (&slowFortiGate{}).client()
		c.http.Transport, c.goesOn = refusesAtTheEnd{}, true
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		if _, err := c.get(ctx, PathPolicies, nil); !strings.Contains(fmt.Sprint(err), "HTTP 401") || !c.key.refused {
			t.Errorf("%v, counts as refused: %v", err, c.key.refused)
		}
	})
}

// A crash there isn't lost either.
func TestCrashBeforeTheEnd(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := (&slowFortiGate{}).client()
		c.http, c.goesOn = &http.Client{Transport: refusesAtTheEnd{crash: true}}, true // no time limit, which would stay after the crash
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		defer func() {
			if place := crash.Where(recover()); !strings.HasPrefix(place, "string at fortigate/client_internal_test.go:") {
				t.Errorf("%q", place)
			}
		}()
		_, err := c.get(ctx, PathPolicies, nil)
		t.Errorf("no crash: %v", err)
	})
}

type refusesAtTheEnd struct{ crash bool }

func (f refusesAtTheEnd) RoundTrip(r *http.Request) (*http.Response, error) {
	httptrace.ContextClientTrace(r.Context()).GotConn(httptrace.GotConnInfo{})
	<-r.Context().Done()
	if f.crash {
		panic("hunter2")
	}
	return &http.Response{StatusCode: http.StatusUnauthorized, Body: http.NoBody}, nil
}

// brokenOff is a FortiGate that never answers and keeps what it sees of the questions.
type brokenOff struct {
	connects bool // else the questions wait for the connection
	asked    atomic.Int32
	ended    atomic.Int32
}

func (f *brokenOff) RoundTrip(r *http.Request) (*http.Response, error) {
	f.asked.Add(1)
	defer f.ended.Add(1)
	if f.connects {
		httptrace.ContextClientTrace(r.Context()).GotConn(httptrace.GotConnInfo{})
	}
	<-r.Context().Done()
	return nil, r.Context().Err()
}

func state(c *Client) (unsure int, goesOn bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.key.unsure, c.goesOn
}

// One stopped question at a time goes on. The others end at once, and so does one that has no connection yet,
// so that the key never goes out after the stop.
func TestStoppedQuestionsThatEnd(t *testing.T) {
	for connects, x := range map[bool]struct{ ended, unsure int }{true: {3, 1}, false: {4, 0}} {
		synctest.Test(t, func(t *testing.T) {
			f := &brokenOff{connects: connects}
			c := &Client{name: "lab", base: &url.URL{Scheme: "https", Host: "fw"}, now: time.Now, http: &http.Client{Transport: f, Timeout: 20 * time.Second}}
			c.key.accepted()
			ctx, cancel := context.WithCancel(t.Context())
			for range 4 {
				go func() {
					if _, err := c.get(ctx, PathPolicies, nil); !errors.Is(err, context.Canceled) {
						t.Errorf("%v", err)
					}
				}()
			}
			time.Sleep(time.Second)
			cancel()
			synctest.Wait()
			if unsure, goesOn := state(c); f.asked.Load() != 4 || int(f.ended.Load()) != x.ended || unsure != x.unsure || goesOn != connects {
				t.Errorf("connected %v: %d asked, %d ended, %d count, one goes on: %v", connects, f.asked.Load(), f.ended.Load(), unsure, goesOn)
			}
			time.Sleep(20 * time.Second) // the time limit ends the last one
			synctest.Wait()
			if _, goesOn := state(c); f.ended.Load() != 4 || goesOn {
				t.Errorf("connected %v: %d ended after the time limit, one goes on: %v", connects, f.ended.Load(), goesOn)
			}
		})
	}
}

type justConnected struct{}

func (justConnected) RoundTrip(r *http.Request) (*http.Response, error) {
	<-r.Context().Done()
	time.Sleep(time.Millisecond)
	httptrace.ContextClientTrace(r.Context()).GotConn(httptrace.GotConnInfo{})
	return nil, r.Context().Err()
}

// The connection comes in the moment of the stop, so the key may be out. That counts.
func TestStopWhileItConnects(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := (&slowFortiGate{}).client()
		c.http.Transport = justConnected{}
		c.key.accepted()
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		if _, err := c.get(ctx, PathPolicies, nil); err == nil {
			t.Error("no error")
		}
		if unsure, goesOn := state(c); unsure != 1 || goesOn {
			t.Errorf("%d count, one goes on: %v", unsure, goesOn)
		}
	})
}

// What a late answer changes. Only a good one says something, and not after a newer refusal.
func TestLateAnswer(t *testing.T) {
	t.Parallel()
	good := `{"status":"success","results":{}}`
	refused, blocked := &APIError{Status: http.StatusUnauthorized}, &APIError{Status: http.StatusTooManyRequests}
	waits := errors.New("the relay waits")
	for name, x := range map[string]struct {
		late  reply
		last  error
		helps bool
	}{
		"good":                        {reply{status: 200, body: []byte(good)}, waits, true},
		"good, and nobody waits":      {reply{status: 200, body: []byte(good)}, nil, true},
		"good, after a refusal":       {reply{status: 200, body: []byte(good)}, refused, false},
		"good, after a block":         {reply{status: 200, body: []byte(good)}, blocked, false},
		"refused":                     {reply{status: 401}, waits, false},
		"refused inside of an answer": {reply{status: 200, body: []byte(`{"status":"error","http_status":401}`)}, waits, false},
		"allowed too little":          {reply{status: 403, body: []byte(good)}, waits, false},
		"a problem of the FortiGate":  {reply{status: 503}, waits, false},
		"another page":                {reply{status: 200, body: []byte("<html>")}, waits, false},
		"broken off":                  {reply{status: 200, body: []byte(good), err: errors.New("broken off")}, waits, false},
		"a crash":                     {reply{status: 200, body: []byte(good), crash: &crash.Error{}}, waits, false},
	} {
		c := (&slowFortiGate{}).client()
		c.key.last, c.key.unsure, c.goesOn = x.last, 1, true
		late := make(chan reply, 1)
		late <- x.late
		c.stoppedAnswer(late, time.Time{})
		if k := c.key; (k.last == nil && k.unsure == 0 && k.taken) != x.helps || !x.helps && !errors.Is(k.last, x.last) || c.goesOn {
			t.Errorf("%s: %+v, still going on: %v", name, k, c.goesOn)
		}
	}
}

// A crash while a question is sent reaches whoever asked, with its place.
func TestCrashInAQuestion(t *testing.T) {
	t.Parallel()
	c := (&slowFortiGate{right: func() bool { panic("hunter2") }}).client()
	defer func() {
		if place := crash.Where(recover()); !strings.HasPrefix(place, "string at fortigate/client_internal_test.go:") {
			t.Errorf("%q", place)
		}
	}()
	_, _ = c.get(t.Context(), PathPolicies, nil)
	t.Error("no crash")
}

// After the stop nobody asks any more, and a crash doesn't end the relay.
func TestCrashAfterTheStop(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := (&slowFortiGate{after: 5 * time.Second, right: func() bool { panic("hunter2") }}).client()
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		if _, err := c.get(ctx, PathPolicies, nil); err == nil {
			t.Error("no error")
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		if _, goesOn := state(c); goesOn {
			t.Error("the question still goes on")
		}
	})
}

// The relay's own check waits for 10 seconds. A FortiGate that needs longer stays usable all the same,
// and gets one question of the check at a time.
func TestCheckOfASlowFortiGate(t *testing.T) {
	for _, after := range []time.Duration{9 * time.Second, 11 * time.Second, 19 * time.Second} {
		synctest.Test(t, func(t *testing.T) {
			f := &slowFortiGate{after: after, right: func() bool { return true }}
			c := f.client()
			start, over := time.Now(), make(chan struct{})
			go func() {
				defer close(over)
				for time.Since(start) < 6*time.Hour {
					ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
					version, err := c.check(ctx)
					var slow net.Error
					late := errors.As(err, &slow) && slow.Timeout()
					if late != (after > 10*time.Second) || !late && (err != nil || version != "v7.4.9") {
						t.Errorf("%s: the check got %q, %v", after, version, err)
					}
					cancel()
					time.Sleep(time.Minute)
				}
			}()
			for time.Since(start) < 6*time.Hour {
				if _, err := c.get(t.Context(), PathSystemStatus, nil); err != nil {
					t.Fatalf("%s: a question after %s: %v", after, time.Since(start), err)
				}
				time.Sleep(97 * time.Second)
			}
			<-over
			time.Sleep(time.Minute)
			f.asked.Store(0)
			ended, cancel := context.WithCancel(t.Context())
			cancel()
			_, err := c.check(ended)
			if synctest.Wait(); !errors.Is(err, context.Canceled) || f.asked.Load() != 0 {
				t.Errorf("%s: a check that ended before it began: %v, asked %d times", after, err, f.asked.Load())
			}
			for range 3 {
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				_, _ = c.check(ctx)
				cancel()
				ctx, cancel = context.WithTimeout(t.Context(), 100*time.Millisecond)
				_, _ = c.end(ctx) // the list of all devices waits for the same question
				cancel()
			}
			if n := f.asked.Load(); n != 1 {
				t.Errorf("%s: three checks within 3 seconds asked %d times, want 1", after, n)
			}
			time.Sleep(time.Minute)
			if _, _ = c.check(t.Context()); f.asked.Load() != 2 {
				t.Errorf("%s: the next check did not ask", after)
			}
		})
	}
}

// The check asks beside the caller, who can't catch a crash there.
func TestCrashInTheCheck(t *testing.T) {
	t.Parallel()
	c := (&slowFortiGate{right: func() bool { panic("hunter2") }}).client()
	for range 2 {
		_, err := c.check(t.Context())
		if caught := (*crash.Error)(nil); !errors.As(err, &caught) || !strings.HasPrefix(caught.Place, "string at fortigate/client_internal_test.go:") || err.Error() != "FortiGate lab: the check crashed" {
			t.Errorf("%v", err)
		}
	}
}

// lateEnd ends an answer in good order, but only after the time is up.
type lateEnd struct {
	text io.Reader
	wait time.Duration
}

func (l *lateEnd) Read(p []byte) (int, error) {
	n, err := l.text.Read(p)
	if err != nil {
		time.Sleep(l.wait)
	}
	return n, err
}

type answers func(*http.Request) (*http.Response, error)

func (a answers) RoundTrip(r *http.Request) (*http.Response, error) { return a(r) }

// Half an answer that ends when the time is up means that the device was too slow. Before that, it is only half an answer.
func TestHalfAnAnswerAtTheEndOfTheTime(t *testing.T) {
	for _, c := range []struct {
		text       string
		late       bool
		want, less string
	}{
		{`{"results":`, true, "did not answer in time", "ends in the middle"},
		{`{"results":`, false, "ends in the middle", "in time"},
		{`{"results":[]}`, true, "<nil>", ""},
	} {
		client, err := NewClient(DeviceConfig{Name: "lab", URL: "https://192.0.2.1", Token: "made-up"})
		if err != nil {
			t.Fatal(err)
		}
		body := &lateEnd{text: strings.NewReader(c.text)}
		client.http.Timeout = time.Minute
		if c.late {
			client.http.Timeout, body.wait = 50*time.Millisecond, 60*time.Millisecond
		}
		client.http.Transport = answers(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(body)}, nil
		})
		var list []struct{}
		_, err = client.get(t.Context(), "/api/v2/cmdb/firewall/policy", &list)
		if got := fmt.Sprint(err); !strings.Contains(got, c.want) || c.less != "" && strings.Contains(got, c.less) {
			t.Errorf("%s, late %v: %s, want %q", c.text, c.late, got, c.want)
		}
	}
}

// Whatever stands in the place of the version, the answer is read.
func TestOpenWithAnyVersion(t *testing.T) {
	t.Parallel()
	for version, want := range map[string]string{`"v7.4.14"`: "v7.4.14", `"zebra"`: "zebra", `8.0`: "", `null`: "", `{"major":8}`: "", `["v8.0.1"]`: "v8.0.1"} {
		env, err := (&Client{}).open("/x", http.StatusOK, []byte(`{"status":"success","version":`+version+`,"results":[]}`))
		if err != nil || string(env.Version) != want {
			t.Errorf("%s: %+v %v", version, env, err)
		}
	}
}

// A backup of a special build is read, too, and nothing is taken for granted that depends on the version.
func TestHeadOfABackup(t *testing.T) {
	t.Parallel()
	const more = ":opmode=0:vdom=0:user=admin\n"
	for head, want := range map[string]string{
		"FGT60F-7.4.14-FW-build2829-251201": "7.4.14 2829", "FGT-VM_1-7.4.14-FW-build2829-251201": "7.4.14 2829", "FGT60F-8.0.0-BETA1-FW-build0021-270101": "8.0.0 0021",
		"FGT60F-zebra-FW-build7-270101": "zebra 7", "FGT60F-8.1-build7-270101": "8.1 7", "FGT60F-FW-251201": "", "FGT60F": "",
	} {
		got := ""
		if m := headOf([]byte("#config-version=" + head + more)); m != nil {
			got = string(m[1]) + " " + string(m[2])
		}
		if got != want {
			t.Errorf("%s: %q, want %q", head, got, want)
		}
	}
	if _, there := passwordPolicy(nil, "vzebra")["status"]; there {
		t.Error("the relay says whether the password policy is on by default in a version that it doesn't know")
	}
	if passwordPolicy(nil, "v7.4.14")["status"] != "disable" {
		t.Error("the default of 7.4.14 is gone")
	}
	c, err := ReadBackup("x", strings.NewReader("#config-version=FGT60F-zebra-FW-build7-270101"+more+"config system interface\nend\nconfig firewall policy\nend\n"))
	if err != nil {
		t.Fatal(err)
	}
	st, err := c.SystemStatus(t.Context())
	if err != nil || !strings.Contains(st.VersionNote, "in a way that this relay can't read") {
		t.Errorf("%+v %v", st, err)
	}
}

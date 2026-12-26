// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/besfort-ai/relay/pkg/link"
	"github.com/jackc/pgx/v5"

	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/store"
)

func TestStoppingARunningCall(t *testing.T) {
	s := newSite(t)
	s.relay(t, s.acme)
	s.relay(t, s.globex)
	ctx, giveUp := context.WithCancel(t.Context())
	defer giveUp()
	slow := func(person string) chan string { // a call that nobody means until the pause, or at all
		answer, c := make(chan string, 1), s.client(t, person)
		go func() {
			text, _, _ := call(ctx, c, "slow", nil)
			answer <- text
		}()
		<-s.started
		return answer
	}
	gus, bob := slow("globex/gus"), slow("acme/bob")
	for i, way := range []struct {
		name, says string
		do         func() error
	}{
		{"its connection is removed", "access of this AI client has ended", func() error { s.gate.StopConnection(s.acme, "connection-of-ann"); return nil }},
		{"its person is removed", "this person was removed", func() error { s.gate.StopPerson(s.acme, "ann"); return nil }},
		{"the client says so", "AI client stopped", func() error { s.cancel(t, "acme/ann", "mine"); return nil }},
		{"the pause", "is paused", func() error { return s.gate.Pause(t.Context(), s.as(s.acme, "Olga")) }},
		{"the relay is disconnected", "relay was disconnected", func() error {
			s.gate.StopRelay(s.acme)
			return s.hub.Disconnect(t.Context(), s.users[s.acme])
		}},
	} {
		if way.name == "the relay is disconnected" {
			if err := s.gate.Resume(t.Context(), s.users[s.acme]); err != nil {
				t.Fatal(err)
			}
		}
		answer := s.slowMine(t, "acme/ann")
		start := time.Now()
		if err := way.do(); err != nil {
			t.Fatal(err)
		}
		if text := <-answer; !strings.Contains(text, way.says) || !strings.Contains(text, `"isError":true`) {
			t.Errorf("%s: the answer is %s", way.name, text)
		}
		if way.name == "the pause" {
			if text := <-bob; !strings.Contains(text, way.says) {
				t.Errorf("the pause left a call running, or it ended before: %q", text)
			}
			<-s.stopped
		}
		if err := <-s.stopped; !errors.Is(err, link.ErrCanceled) {
			t.Errorf("%s: the relay stopped with %v", way.name, err)
		}
		if took := time.Since(start); took > 2*time.Second {
			t.Errorf("%s: it took %s", way.name, took)
		}
		r, _, err := s.trail.List(t.Context(), s.acme, audit.Filter{Tool: "slow", UserID: "ann"})
		if err != nil || len(r) != i+1 || r[0].Outcome != audit.Canceled || !strings.Contains(r[0].Reason, way.says) {
			t.Errorf("%s: records %+v %v", way.name, r, err)
		}
	}
	// Whatever stopped a call first is its reason.
	s.gate.StopPerson(s.globex, "gus")
	if text := <-gus; !strings.Contains(text, "this person was removed") {
		t.Errorf("another organization's call ended before: %q", text)
	}
}

// Clients number their messages, so many use the same id. Only the client's own call with
// that id ends, and none when it is not clear which one is meant.
func TestCancelingAnotherCall(t *testing.T) {
	s := newSite(t)
	s.relay(t, s.acme)
	first := s.slowMine(t, "acme/ann")
	s.cancel(t, "acme/ann", "another")
	s.cancel(t, "acme/bob", "mine")
	s.cancel(t, "globex/ann", "mine") // her connection has the same name there
	second := s.slowMine(t, "acme/ann")
	s.cancel(t, "acme/ann", "mine")
	s.gate.StopPerson(s.acme, "ann") // whatever stopped a call first is its reason
	for _, answer := range []chan string{first, second} {
		if text := <-answer; !strings.Contains(text, "this person was removed") {
			t.Errorf("a call ended before: %s", text)
		}
	}
}

// slowMine starts a call with the id "mine" and waits until it runs.
func (s *site) slowMine(t *testing.T, person string) chan string {
	t.Helper()
	answer := make(chan string, 1)
	go func() {
		answer <- s.post(t, person, `{"jsonrpc":"2.0","id":"mine","method":"tools/call","params":{"name":"slow"}}`)
	}()
	<-s.started
	return answer
}

// cancel says that the call with this id is not needed any more.
func (s *site) cancel(t *testing.T, person, id string) {
	t.Helper()
	s.post(t, person, `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"`+id+`"}}`) //nolint:misspell // the name in MCP
}

func (s *site) post(t *testing.T, person, message string) string {
	r, err := http.NewRequestWithContext(t.Context(), "POST", s.url+"/mcp", strings.NewReader(message))
	if err != nil {
		t.Error(err)
		return ""
	}
	text, err := send(r, person)
	if err != nil {
		t.Error(err)
	}
	return text
}

func TestPause(t *testing.T) {
	s := newSite(t)
	s.relay(t, s.acme)
	c := s.client(t, "acme/ann")
	if err := s.gate.Pause(t.Context(), s.as(s.acme, "Olga")); err != nil {
		t.Fatal(err)
	}
	if err := s.gate.Pause(t.Context(), s.as(s.acme, "Somebody else")); err != nil {
		t.Fatal(err)
	}
	// A client that comes now finds no tools and learns why, instead of an error that it explains itself.
	for person, want := range map[string]string{"acme/ann": "All AI access of this organization is paused", "globex/eve": "No relay of this organization is connected"} {
		late := s.client(t, person)
		if tools, err := late.ListTools(t.Context(), nil); err != nil || len(tools.Tools) != 0 || !strings.HasPrefix(late.InitializeResult().Instructions, want) {
			t.Errorf("%s comes during the pause: %+v %v %q", person, tools, err, late.InitializeResult().Instructions)
		}
	}
	// The client of this test connects with "server/discover". Older ones do it like this.
	if text := s.post(t, "acme/ann", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}`); !strings.Contains(text, "is paused") {
		t.Errorf("an older client during the pause: %s", text)
	}
	if text, failed, err := call(t.Context(), c, "echo", nil); err != nil || !failed || !strings.Contains(text, "is paused") {
		t.Errorf("a call: %q %v", text, err)
	}
	if r := s.records(t, s.acme, 1); r[0].Decision != audit.Denied || !strings.Contains(r[0].Reason, "is paused") {
		t.Errorf("record %+v", r[0])
	}
	// It is still there after a restart, and it is only acme's.
	again := New(s.hub, s.trail, s.st, slog.New(slog.DiscardHandler), "test")
	if p, err := again.Paused(t.Context(), s.acme); err != nil || p == nil || p.By != "Olga" || time.Since(p.At) > time.Minute {
		t.Errorf("after a restart: %+v %v", p, err)
	}
	if err := again.Resume(t.Context(), s.users[s.globex]); err != nil {
		t.Fatal(err)
	}
	if p, err := again.Paused(t.Context(), s.globex); err != nil || p != nil {
		t.Errorf("globex: %+v %v", p, err)
	}
	if _, failed, _ := call(t.Context(), c, "echo", nil); !failed {
		t.Error("another organization ended the pause")
	}
	if err := s.gate.Resume(t.Context(), s.users[s.acme]); err != nil {
		t.Fatal(err)
	}
	if text, failed, err := call(t.Context(), c, "echo", nil); failed || err != nil {
		t.Errorf("after the pause: %q %v", text, err)
	}
	late := s.client(t, "acme/ann")
	if tools, err := late.ListTools(t.Context(), nil); err != nil || len(tools.Tools) == 0 || late.InitializeResult().Instructions != aboutTools {
		t.Errorf("a client that comes after the pause: %+v %v %q", tools, err, late.InitializeResult().Instructions)
	}
	// Nobody can say whether there is a pause.
	if err := s.own.InTenant(t.Context(), s.acme, func(tx pgx.Tx) error {
		_, err := tx.Exec(t.Context(), `ALTER TABLE ai_pauses RENAME TO away`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if tools, err := late.ListTools(t.Context(), nil); err == nil || !strings.Contains(err.Error(), "cannot find out whether AI access is paused") {
		t.Errorf("the list without the database: %+v %v", tools, err)
	}
	// Only what changed something is written down: not the second pause, nor the end of none.
	var got []string
	for _, org := range []string{s.acme, s.globex} {
		r, _, err := s.trail.List(t.Context(), org, audit.Filter{Kind: "changes"})
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range r {
			got = append(got, r.Change+" by "+r.User)
		}
	}
	if want := []string{"ai_resumed by " + s.users[s.acme].DisplayName, "ai_paused by Olga", "relay_connected by " + s.users[s.acme].DisplayName}; !slices.Equal(got, want) {
		t.Errorf("records %q, want %q", got, want)
	}
}

// The connection was there when the request came in, but not any more when the call starts.
func TestAConnectionThatIsJustGone(t *testing.T) {
	s := newSite(t)
	s.relay(t, s.acme)
	for person, want := range map[string]string{"removed": "has ended", "unknown": "cannot check whether"} {
		if text, failed, err := call(t.Context(), s.client(t, "acme/"+person), "echo", nil); err != nil || !failed || !strings.Contains(text, want) {
			t.Errorf("%s: %q %v", person, text, err)
		}
	}
	if r := s.records(t, s.acme, 2); r[0].Decision != audit.Denied || r[1].Decision != audit.Denied {
		t.Errorf("records %+v", r)
	}
}

func (s *site) as(tenantID, name string) store.User {
	u := s.users[tenantID]
	u.DisplayName = name
	return u
}

// send posts one MCP message as a person and returns the answer.
func send(r *http.Request, person string) (string, error) {
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "application/json, text/event-stream")
	res, err := (&http.Client{Transport: as(person)}).Do(r)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	var b strings.Builder
	_, err = io.Copy(&b, res.Body)
	return b.String(), err
}

// Without a record there is no change.
func TestNoChangeWithoutARecord(t *testing.T) {
	s := newSite(t)
	s.relay(t, s.acme)
	u := s.users[s.acme]
	if err := s.gate.Pause(t.Context(), s.users[s.globex]); err != nil {
		t.Fatal(err)
	}
	code, err := newCode(t, s.hub, s.st, s.users[s.globex])
	if err != nil {
		t.Fatal(err)
	}
	if err := s.own.InTenant(t.Context(), s.acme, func(tx pgx.Tx) error {
		_, err := tx.Exec(t.Context(), `ALTER TABLE audit_records RENAME TO away`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	_, _, connected := link.Enroll(t.Context(), s.url, link.Network{}, code, "second")
	for name, err := range map[string]error{
		"pause": s.gate.Pause(t.Context(), u), "resume": s.gate.Resume(t.Context(), s.users[s.globex]),
		"disconnect": s.hub.Disconnect(t.Context(), u), "connect": connected,
	} {
		if err == nil {
			t.Errorf("%s worked without a record", name)
		}
	}
	for org, want := range map[string]struct{ paused, relay bool }{s.acme: {false, true}, s.globex: {true, false}} {
		p, err := s.gate.Paused(t.Context(), org)
		st, err2 := s.hub.Status(t.Context(), org)
		if err != nil || err2 != nil || (p != nil) != want.paused || (st.Relay != nil) != want.relay {
			t.Errorf("changed all the same: %+v %+v %v %v", p, st, err, err2)
		}
	}
}

// An update starts a newer copy of the server. A call that runs on the old one ends with a clear
// text and a record. Until the relay is there, people hear that it can be an update, and to try again first.
func TestCallWhileANewerCopyTakesOver(t *testing.T) {
	s := newSite(t)
	s.relay(t, s.acme)
	ann := s.client(t, "acme/ann")
	answer := s.slowMine(t, "acme/ann")
	s.hub.Ready()
	const ended = "the connection to the relay ended before it answered: try again in a minute"
	for waiting := true; waiting; {
		select {
		case got := <-answer:
			waiting = false
			if !strings.Contains(got, ended) {
				t.Errorf("the running call: %s", got)
			}
		case <-time.After(50 * time.Millisecond):
			if _, _, err := s.st.SayReady(t.Context(), 0, time.Minute); err != nil { // a newer copy each time
				t.Fatal(err)
			}
		}
	}
	next, failed, err := call(t.Context(), ann, "echo", nil)
	if err != nil || !failed || next != `the relay "office" has no connection to Besfort right now, for example because Besfort was just updated: `+
		`try again in a minute. If it stays away, whoever looks after its computer checks that it runs and reaches Besfort` {
		t.Errorf("the next call: %q %v", next, err)
	}
	if why := s.client(t, "acme/bob").InitializeResult().Instructions; why != relayComes {
		t.Errorf("a client that connects now hears: %s", why)
	}
	r := s.records(t, s.acme, 2)
	if r[0].Decision != audit.Allowed || r[0].Outcome != audit.Failed || r[0].Reason != ended || r[1].Reason != next {
		t.Errorf("the records: %+v", r)
	}
}

// Besfort looks at one message in each request. With several, a stop would be lost without a word.
func TestOneMessageInARequest(t *testing.T) {
	s := newSite(t)
	s.relay(t, s.acme)
	answer := s.slowMine(t, "acme/ann")
	const (
		stop  = `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"mine"}}` //nolint:misspell // the name in MCP
		start = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}`
		echo  = `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo"}}`
	)
	for _, several := range []string{"[" + stop + "]", " \r\n\t[" + stop + "," + start + "]", "[" + echo + "," + echo + "]", "[]", "["} {
		for _, version := range []string{"", "2025-03-26", "2025-11-25"} {
			r, err := http.NewRequestWithContext(t.Context(), "POST", s.url+"/mcp", strings.NewReader(several))
			if err != nil {
				t.Fatal(err)
			}
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Accept", "application/json, text/event-stream")
			if version != "" {
				r.Header.Set("MCP-Protocol-Version", version)
			}
			res, err := as("acme/ann").RoundTrip(r)
			if err != nil {
				t.Fatal(err)
			}
			text, _ := io.ReadAll(res.Body)
			_ = res.Body.Close()
			if res.StatusCode != http.StatusBadRequest || !strings.HasPrefix(string(text), "Send one message in each request.") {
				t.Errorf("%q %q: %d %s", several, version, res.StatusCode, text)
			}
		}
	}
	// One by one, both work.
	if text := s.post(t, "globex/eve", start); !strings.Contains(text, "No relay of this organization is connected") {
		t.Errorf("a client that comes: %s", text)
	}
	s.cancel(t, "acme/ann", "mine")
	if text := <-answer; !strings.Contains(text, "the AI client stopped") {
		t.Errorf("the stopped call: %s", text)
	}
	s.records(t, s.acme, 1) // none of the calls that came together
}

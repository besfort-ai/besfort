package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/besfort-ai/relay/pkg/link"

	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/gateway"
)

const paused, pauseButton, resumeButton = "All AI access is paused.", `action="/relay/pause"`, `action="/relay/resume"`

func TestPausingAIAccess(t *testing.T) {
	p := newPortal(t)
	p.startRelays(t)
	bob := p.viewer(t)
	if _, err := p.trail.Append(t.Context(), p.alice.TenantID, audit.Call{UserID: "a", User: "Alice", Client: "Claude", Tool: "list", Decision: audit.Allowed, Outcome: audit.OK}); err != nil {
		t.Fatal(err)
	}
	if _, page := p.get(t, &p.alice, "/relay"); !strings.Contains(page, pauseButton) || strings.Contains(page, paused) {
		t.Errorf("an owner cannot pause: %s", page)
	}
	if status, _ := p.post(t, bob, "/relay/pause"); status != http.StatusForbidden {
		t.Errorf("a viewer pauses: %d", status)
	}
	if status, _ := p.post(t, p.alice, "/relay/pause"); status != http.StatusSeeOther {
		t.Fatalf("pause: %d", status)
	}
	for _, path := range []string{"/", "/audit", "/audit/1", "/relay"} {
		if _, page := p.get(t, &p.alice, path); !strings.Contains(page, paused) || !strings.Contains(page, p.alice.DisplayName+" paused it on") || !strings.Contains(page, resumeButton) || strings.Contains(page, pauseButton) {
			t.Errorf("%s for the owner while it is paused: %s", path, page)
		}
		if _, page := p.get(t, &bob, path); !strings.Contains(page, paused) || strings.Contains(page, resumeButton) {
			t.Errorf("%s for a viewer while it is paused: %s", path, page)
		}
		if _, page := p.get(t, &p.carol, path); strings.Contains(page, paused) {
			t.Errorf("%s: another organization sees the pause", path)
		}
	}
	if status, _ := p.post(t, bob, "/relay/resume"); status != http.StatusForbidden {
		t.Errorf("a viewer resumes: %d", status)
	}
	p.shows(t, p.alice, paused)
	if status, _ := p.post(t, p.alice, "/relay/resume"); status != http.StatusSeeOther {
		t.Errorf("resume: %d", status)
	}
	if _, page := p.get(t, &p.alice, "/relay"); strings.Contains(page, paused) || !strings.Contains(page, pauseButton) {
		t.Errorf("after the pause: %s", page)
	}
}

// Whoever disconnects the relay on the page also stops the calls that run on it.
func TestDisconnectStopsRunningCalls(t *testing.T) {
	p := newPortal(t)
	p.startRelays(t)
	id, key, err := link.Enroll(t.Context(), p.url, link.Network{}, p.code(t, p.alice), "office")
	if err != nil {
		t.Fatal(err)
	}
	started, ended := make(chan struct{}, 1), make(chan error, 1)
	r := &link.Relay{Server: p.url, ID: id, Key: key, Version: "v1", Tools: []link.Tool{{Name: "slow", Access: link.ReadOnly}},
		Run: func(ctx context.Context, _ link.Call) link.Result {
			started <- struct{}{}
			<-ctx.Done()
			return link.Result{}
		}}
	go func() { ended <- r.Connect(t.Context()) }()
	p.shows(t, p.alice, connected)

	h := p.srv.ai.(*gateway.Gateway).Handler(func(context.Context) (gateway.Caller, bool) {
		return gateway.Caller{TenantID: p.alice.TenantID, PersonID: p.alice.ID, Person: "Alice", Role: "owner", ConnectionID: "c", Connection: "Claude"}, true
	}, func(context.Context, gateway.Caller) (bool, error) { return true, nil })
	answer := make(chan string, 1)
	go func() {
		req := httptest.NewRequestWithContext(t.Context(), "POST", "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"slow"}}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		answer <- w.Body.String()
	}()
	<-started
	if status, _ := p.post(t, p.alice, "/relay/disconnect"); status != http.StatusSeeOther {
		t.Errorf("disconnect: %d", status)
	}
	if text := <-answer; !strings.Contains(text, "relay was disconnected in Besfort") {
		t.Errorf("the answer: %s", text)
	}
	wantEnd(t, ended, link.ErrUnknownRelay)
}

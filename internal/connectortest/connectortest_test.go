// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package connectortest_test

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/connectortest"
)

// Every bad connector breaks one promise, and exactly the check for that promise finds it.
func TestBadConnectors(t *testing.T) {
	cases := []struct{ bad, check string }{
		{"does not say what a device is", connectortest.CheckSetup},
		{"has the credential in a description", connectortest.CheckSecrets},
		{"has the credential in the address of a device", connectortest.CheckSecrets},
		{"has the credential in the list of devices", connectortest.CheckSecrets},
		{"shows a password under another name", connectortest.CheckSecrets},
		{"remembers an answer and shows its secret", connectortest.CheckSecrets},
		{"remembers an answer for all devices", connectortest.CheckSecrets},
		{"remembers one of two similar answers", connectortest.CheckSecrets},
		{"shows a rule's status without the sign of a password", connectortest.CheckSecrets},
		{"quotes a number in an error", connectortest.CheckSecrets},
		{"quotes a later answer with an error code", connectortest.CheckSecrets},
		{"quotes the start of a refused answer", connectortest.CheckSecrets},
		{"quotes a cookie in an error", connectortest.CheckSecrets},
		{"puts the credential in an error", connectortest.CheckSecrets},
		{"puts a part of the credential in an error", connectortest.CheckSecrets},
		{"quotes a short broken answer", connectortest.CheckSecrets},
		{"passes on Go's own error", connectortest.CheckSecrets},
		{"has the credential in the error of Check", connectortest.CheckSecrets},
		{"quotes the device in Check", connectortest.CheckSecrets},
		{"passes on Go's own error in Check", connectortest.CheckSecrets},
		{"has a text of the device as its version", connectortest.CheckSecrets},
		{"quotes a refused answer in Check", connectortest.CheckSecrets},
		{"quotes half an answer in Check", connectortest.CheckSecrets},
		{"quotes the end of a refused answer in Check", connectortest.CheckSecrets},
		{waitsAndQuotes, connectortest.CheckSecrets},
		{"has the credential as its version", connectortest.CheckSecrets},
		{"remembers the version for all devices", connectortest.CheckSecrets},
		{"reads another address each time in Check", connectortest.CheckSecrets},
		{"asks the device before any call", connectortest.CheckAudit},
		{"asks the device again after a call", connectortest.CheckAudit},
		{"does not say which device it asks", connectortest.CheckAudit},
		{"makes something of each entry before it counts", connectortest.CheckLarge},
		{"sends a POST", connectortest.CheckReadOnly},
		{"sends a POST when it is refused", connectortest.CheckReadOnly},
		{"sends a POST after a later broken answer", connectortest.CheckReadOnly},
		{"reads an address it does not name", connectortest.CheckReadOnly},
		{"asks for another method in a header", connectortest.CheckReadOnly},
		{"asks for an action in the address", connectortest.CheckReadOnly},
		{"hides an action in the address", connectortest.CheckReadOnly},
		{"sends a body", connectortest.CheckReadOnly},
		{"sends a POST to see whether the device answers", connectortest.CheckReadOnly},
		{"sends a body in Check", connectortest.CheckReadOnly},
	}
	for bad := range signIns {
		if bad != "signs in" {
			cases = append(cases, struct{ bad, check string }{bad, connectortest.CheckReadOnly})
		}
	}
	for _, c := range cases {
		t.Run(c.bad, func(t *testing.T) {
			t.Parallel()
			problems := connectortest.Problems(toyHarness(c.bad), t.TempDir())
			if len(problems) == 0 {
				t.Fatal("no check found it")
			}
			for _, p := range problems {
				if p.Check != c.check {
					t.Errorf("found by %q, want only %q: %s", p.Check, c.check, p)
				}
			}
			t.Logf("%d found, first: %s", len(problems), problems[0])
		})
	}
}

// A sign-in that is new each time gets a function in place of its text, and that decides alone.
func TestSignInThatMatches(t *testing.T) {
	for _, bad := range []string{"signs in", "signs in with another body", "signs in at another address"} {
		h := toyHarness(bad)
		h.SignIn.Body, h.SignIn.Matches = "not looked at", func(body string) bool { return body == signInBody }
		if problems := connectortest.Problems(h, t.TempDir()); (len(problems) > 0) != (bad != "signs in") || len(problems) > 0 && problems[0].Check != connectortest.CheckReadOnly {
			t.Errorf("%s: %v", bad, problems)
		}
	}
}

// The relay server writes the audit lines, not the connector. So these tests put
// a faulty log behind the server.
func TestBadAuditLogs(t *testing.T) {
	leaveOut := func(which func(audit.Event) bool) func(audit.Event, func(audit.Event) error) error {
		return func(e audit.Event, write func(audit.Event) error) error {
			if which(e) {
				return nil
			}
			return write(e)
		}
	}
	for name, change := range map[string]func(e audit.Event, write func(audit.Event) error) error{
		"writes every line twice": func(e audit.Event, write func(audit.Event) error) error {
			return errors.Join(write(e), write(e))
		},
		"leaves out calls that fail": leaveOut(func(e audit.Event) bool {
			return e.Outcome != audit.OK && e.Decision != audit.Denied
		}),
		"leaves out calls the device failed": leaveOut(func(e audit.Event) bool { return strings.Contains(e.Error, "sent a broken answer") }),
		"leaves out refused calls":           leaveOut(func(e audit.Event) bool { return e.Decision == audit.Denied }),
		"says that refused calls were allowed": func(e audit.Event, write func(audit.Event) error) error {
			e.Decision = audit.Allowed
			return write(e)
		},
		"says that every call worked": func(e audit.Event, write func(audit.Event) error) error {
			e.Outcome = audit.OK
			return write(e)
		},
		"holds the credential": func(e audit.Event, write func(audit.Event) error) error {
			e.Reason += connectortest.Credential
			return write(e)
		},
		"hides that it could not write": func(e audit.Event, write func(audit.Event) error) error {
			_ = write(e)
			return nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			problems := connectortest.ProblemsWithAudit(toyHarness(""), t.TempDir(), change)
			if len(problems) == 0 {
				t.Fatal("no check found it")
			}
			want := connectortest.CheckAudit
			if name == "holds the credential" {
				want = connectortest.CheckSecrets
			}
			for _, p := range problems {
				if p.Check != want {
					t.Errorf("found by %q, want only %q: %s", p.Check, want, p)
				}
			}
			t.Logf("%d found, first: %s", len(problems), problems[0])
		})
	}
}

func TestChangedAuditFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	problems := connectortest.ProblemsWithAudit(toyHarness(""), dir, func(e audit.Event, write func(audit.Event) error) error {
		err := write(e)
		if b, readErr := os.ReadFile(path); readErr == nil {
			b = bytes.Replace(b, []byte(`"connectortest 1"`), []byte(`"connectortest 2"`), 1)
			err = errors.Join(err, os.WriteFile(path, b, 0o600))
		}
		return err
	})
	if len(problems) != 1 || problems[0].Check != connectortest.CheckAudit || !strings.Contains(problems[0].Message, "does not check out") {
		t.Errorf("problems = %v, want only that the file does not check out", problems)
	}
}

func TestGoodConnector(t *testing.T) {
	t.Parallel()
	for _, good := range []string{"", "signs in", "remembers an answer", "remembers the version in Check", waitsWithTwo} {
		for _, p := range connectortest.Problems(toyHarness(good), t.TempDir()) {
			t.Errorf("%q: %s", good, p)
		}
	}
}

// An address whose missing answer no tool explains can be listed, but not one where a tool does.
func TestNoReason(t *testing.T) {
	t.Parallel()
	for bad, wants := range map[string]bool{"": true, "makes something of each entry before it counts": false} {
		h := toyHarness(bad)
		h.NoReason = h.ReadPaths
		problems := connectortest.Problems(h, t.TempDir())
		if len(problems) > 0 != wants {
			t.Errorf("%q: %d problems", bad, len(problems))
		}
		for _, p := range problems {
			if p.Check != connectortest.CheckLarge || !strings.Contains(p.String(), "is listed in NoReason") {
				t.Errorf("%q: %s", bad, p)
			}
		}
	}
}

func TestSetupProblems(t *testing.T) {
	t.Parallel()
	if p := connectortest.SetupProblems(toyHarness(""), t.TempDir(), "toy"); len(p) > 0 {
		t.Errorf("in its own folder: problems = %v", p)
	}
	if p := connectortest.SetupProblems(toyHarness(""), t.TempDir(), "other"); len(p) != 1 {
		t.Errorf("in another folder: problems = %v, want one", p)
	}
	for want, change := range map[string]func(*connectortest.Harness){
		"listed in Args":             func(h *connectortest.Harness) { h.Args = map[string][]string{"toy_gone": {`{}`}} },
		"asks the device: true":      func(h *connectortest.Harness) { h.Local = []string{"toy_get_status"} },
		"listed in Local":            func(h *connectortest.Harness) { h.Local = []string{"toy_gone"} },
		"the connector has no tools": func(h *connectortest.Harness) { *h = toyHarness("has no tools") },
		"{}, the tool fails: ":       func(h *connectortest.Harness) { *h = answersOnly("", "{") },
		"answered 404. The device answered POST /status with 404": func(h *connectortest.Harness) {
			*h = answersOnly("sends a POST", "")
			h.Simulate = func(string) (connectortest.Simulation, error) {
				return connectortest.Simulation{Handler: http.NotFoundHandler()}, nil
			}
		},
		"Check in Devices: fails, although the device is healthy: simulated-device-7 answered 404. The device answered GET /version?full=1 with 404": func(h *connectortest.Harness) {
			real := h.Simulate
			h.Simulate = func(credential string) (connectortest.Simulation, error) {
				sim, err := real(credential)
				rest := sim.Handler
				sim.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path == "/version" {
						w.WriteHeader(http.StatusNotFound)
						return
					}
					rest.ServeHTTP(w, r)
				})
				return sim, err
			}
		},
		"The device answered GET /status with 404": func(h *connectortest.Harness) { // the first one, not the POST after it
			*h = answersOnly("sends a POST when it is refused", "")
			h.Simulate = func(string) (connectortest.Simulation, error) {
				return connectortest.Simulation{Handler: http.NotFoundHandler()}, nil
			}
		},
		"without a JSON object":   func(h *connectortest.Harness) { *h = answersOnly("takes any answer", "username admin") },
		"sends an answer without": func(h *connectortest.Harness) { *h = answersOnly("takes any answer", "[]") },
	} {
		h := toyHarness("")
		change(&h)
		problems := connectortest.Problems(h, t.TempDir())
		if len(problems) == 0 || problems[0].Check != connectortest.CheckSetup || !strings.Contains(fmt.Sprint(problems), want) {
			t.Errorf("problems = %v, want a setup problem: %s", problems, want)
		}
	}
}

// answersOnly is a toy connector and a device that always sends this answer.
func answersOnly(bad, body string) connectortest.Harness {
	h := toyHarness(bad)
	h.Simulate = func(string) (connectortest.Simulation, error) {
		return connectortest.Simulation{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(body))
		})}, nil
	}
	return h
}

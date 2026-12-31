// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/internal/change"
	"github.com/besfort-ai/besfort/internal/connectortest"
	"github.com/besfort-ai/besfort/internal/devicetls"
)

const unknown = change.Unknown

func TestWhatToDo(t *testing.T) {
	status, body, broken := 0, "zebra", false
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if broken {
			panic(http.ErrAbortHandler)
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	ts.Config.ErrorLog = log.New(io.Discard, "", 0)
	ts.StartTLS()
	defer ts.Close()
	sum := sha256.Sum256(ts.Certificate().Raw)
	c, err := New(Config{Name: "edge", URL: ts.URL, PinSHA256: devicetls.FormatPin(sum[:]), Read: Key{"read-key", "read-secret"}, Change: Key{"change-key", "change-secret"},
		Ports:   func(context.Context, string, string, []map[string]any) ([][2]int, error) { return nil, nil },
		Version: func(context.Context, string) (string, error) { return "26.7", nil }})
	if err != nil {
		t.Fatal(err)
	}
	// ask reads and then sends a change.
	ask := func() (read, write error) {
		_, read = c.ask(t.Context(), http.MethodGet, rulesPath, allFields)
		_, write = c.ask(t.Context(), http.MethodPost, applyPath, "")
		for _, err := range []error{read, write} {
			if err == nil {
				t.Fatalf("%d: no error", status)
			}
			connectortest.Plain(t, err.Error())
			if strings.Contains(err.Error(), "zebra") || strings.Contains(err.Error(), "-secret") {
				t.Errorf("%d: %v", status, err)
			}
		}
		if strings.Contains(read.Error(), unknown) || strings.Contains(read.Error(), "refused the change") {
			t.Errorf("%d: reading sounds like a change: %v", status, read)
		}
		return read, write
	}
	says := map[int]string{
		401: "make a new API key", 403: "needs the right", 404: "update", 429: "a few minutes",
		201: "check that url", 204: "check that url", 301: "address", 302: "address", 500: "try again in a minute", 503: "try again in a minute",
	}
	check := func(refused bool, write error) {
		t.Helper()
		if strings.Contains(write.Error(), unknown) == refused || strings.Contains(write.Error(), "OPNsense refused") != refused {
			t.Errorf("%d: %v", status, write)
		}
		if !refused && !strings.Contains(write.Error(), "Look at the device before you try again") {
			t.Errorf("%d: %v", status, write)
		}
		told := (*change.Told)(nil)
		if errors.As(write, &told) != refused {
			t.Errorf("%d: what to do about a refusal: %v", status, write)
		}
	}
	for _, status = range connectortest.Statuses {
		read, write := ask()
		if !strings.Contains(read.Error(), says[status]) {
			t.Errorf("%d: %v", status, read)
		}
		// Each request has its own key, and the advice names the one that was used.
		if status == 401 || status == 403 {
			if !strings.Contains(read.Error(), "key for reading") || strings.Contains(read.Error(), "key for changes") || !strings.Contains(write.Error(), "key for changes") || strings.Contains(write.Error(), "key for reading") {
				t.Errorf("%d: the wrong key: %v, %v", status, read, write)
			}
		}
		check(status >= 400 && status < 500, write)
	}
	// Each key has its own rights and its own guide. The key for reading never gets the right to edit.
	status = http.StatusForbidden
	_, rules := c.list(t.Context(), rulesPath, allFields)
	_, aliases := c.aliasList(t.Context())
	_, source := c.list(t.Context(), sourcePath, "")
	_, export := c.export(t.Context())
	_, write := c.ask(t.Context(), http.MethodPost, applyPath, "")
	const reading, changing = "docs/opnsense-setup.md", "docs/change-rules.md"
	for _, q := range []struct {
		err                    error
		key, right, guide, not string
	}{
		{rules, "key for reading", `"Firewall: Rules"`, reading, changing},
		{aliases, "key for reading", `"Firewall: Aliases"`, reading, changing},
		{source, "key for reading", natRight, reading, changing},
		{export, "key for reading", natRight, reading, changing},
		{write, "key for changes", "needs the right", changing, reading},
	} {
		if q.err == nil {
			t.Fatalf("%s: no error", q.right)
		}
		said := q.err.Error()
		if !strings.Contains(said, q.key) || !strings.Contains(said, q.right) || !strings.Contains(said, q.guide) || strings.Contains(said, q.not) {
			t.Errorf("it does not name the %s, %s and %s: %s", q.key, q.right, q.guide, said)
		}
		if q.guide == reading && strings.Contains(said, "Edit") {
			t.Errorf("the key for reading gets a right for changes: %s", said)
		}
	}
	// Here OPNsense itself says that it did not do it.
	status, body = http.StatusInternalServerError, `{"errorMessage":"made up","errorTitle":"made up"}`
	if e, write := c.ask(t.Context(), http.MethodPost, delAlias+"00000000-0000-4000-8000-000000000001", ""); saysNo(e) {
		check(true, write)
	} else {
		t.Error("the test does not send what OPNsense sends")
	}
	// In this order: after the server is closed, nothing can break off any more.
	for _, c := range []struct {
		name string
		stop func()
	}{{"breaks off", func() { broken = true }}, {"nobody there", ts.Close}} {
		name := c.name
		c.stop()
		read, write := ask()
		check(false, write)
		if name == "nobody there" && !strings.Contains(read.Error(), "check that the device is on") {
			t.Errorf("%s: %v", name, read)
		}
		if strings.Contains(write.Error(), "; try again") {
			t.Errorf("%s: it asks to try again: %v", name, write)
		}
	}
}

// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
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
	status, broken := 0, false
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if broken {
			panic(http.ErrAbortHandler)
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, "zebra")
	}))
	ts.Config.ErrorLog = log.New(io.Discard, "", 0)
	ts.StartTLS()
	defer ts.Close()
	sum := sha256.Sum256(ts.Certificate().Raw)
	c, err := New(Config{Name: "edge", URL: ts.URL, VDOM: "root", Read: "read-key", Change: "change-key", PinSHA256: devicetls.FormatPin(sum[:])})
	if err != nil {
		t.Fatal(err)
	}
	// ask reads and then sends a change.
	ask := func() (read, write error) {
		_, read = c.Read(t.Context(), change.RuleObject, "1")
		_, _, write = c.Do(t.Context(), change.Step{Action: change.Delete, Object: change.RuleObject, ID: "1"})
		for _, err := range []error{read, write} {
			if err == nil {
				t.Fatalf("%d: no error", status)
			}
			connectortest.Plain(t, err.Error())
			if strings.Contains(err.Error(), "zebra") || strings.Contains(err.Error(), "change-key") || strings.Contains(err.Error(), "read-key") {
				t.Errorf("%d: %v", status, err)
			}
		}
		if strings.Contains(read.Error(), unknown) || strings.Contains(read.Error(), "refused the change") {
			t.Errorf("%d: reading sounds like a change: %v", status, read)
		}
		return read, write
	}
	says := map[int]string{
		401: "make a new key", 403: "access to this area", 404: "check", 424: "check vdom", 429: "wait a few minutes",
		201: "check that the address", 204: "check that the address", 301: "address", 302: "address", 500: "try again in a minute", 503: "try again in a minute",
	}
	for _, status = range connectortest.Statuses {
		read, write := ask()
		if !strings.Contains(read.Error(), says[status]) {
			t.Errorf("%d: %v", status, read)
		}
		// Each request has its own key, and the advice names the one that was used.
		if status == 401 || status == 403 {
			if !strings.Contains(read.Error(), "key for reading") || strings.Contains(read.Error(), "read and write") || !strings.Contains(write.Error(), "key for changes") {
				t.Errorf("%d: the wrong key: %v, %v", status, read, write)
			}
		}
		// The profile in the guide for changes may write, so it is not for the key for reading.
		if status == 403 && (!strings.Contains(read.Error(), "docs/fortigate-setup.md") || strings.Contains(read.Error(), "docs/change-rules.md") || !strings.Contains(write.Error(), "docs/change-rules.md")) {
			t.Errorf("the wrong guide: %v, %v", read, write)
		}
		refused := status >= 400 && status < 500
		if errors.Is(write, change.ErrRefused) != refused || strings.Contains(write.Error(), unknown) == refused || strings.Contains(write.Error(), "FortiGate refused") != refused {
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
	// In this order: after the server is closed, nothing can break off any more.
	for _, c := range []struct {
		name string
		stop func()
	}{{"breaks off", func() { broken = true }}, {"nobody there", ts.Close}} {
		name := c.name
		c.stop()
		read, write := ask()
		if errors.Is(write, change.ErrRefused) || !strings.Contains(write.Error(), unknown) || !strings.Contains(write.Error(), "Look at the device before you try again") {
			t.Errorf("%s: %v", name, write)
		}
		if name == "nobody there" && !strings.Contains(read.Error(), "check that the device is on") {
			t.Errorf("%s: %v", name, read)
		}
		if name == "breaks off" && strings.Contains(write.Error(), "; try again") {
			t.Errorf("%s: it asks to try again: %v", name, write)
		}
	}
}

// The person who approved hears why the FortiGate said no. When nobody knows, that isn't said.
func TestARefusalSaysWhatToDo(t *testing.T) {
	w := start(t)
	p := w.prepare("new text")
	w.fgt.Refuse = http.StatusForbidden
	if s := w.does(p, nil); s.Where != change.NotDone || !strings.HasPrefix(s.Reason(), "The device refused it. ") || !strings.Contains(s.Advice, "read and write") {
		t.Errorf("it is %q: %s", s.Where, s.Reason())
	}
}

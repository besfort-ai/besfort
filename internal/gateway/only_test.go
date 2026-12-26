// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/internal/audit"
)

func TestAnAIClientReadsOnlyItsDevices(t *testing.T) {
	s := newSite(t)
	s.relay(t, s.acme)
	ann, bob := s.client(t, "acme/ann"), s.client(t, "acme/bob")
	choose := func(devices ...string) { s.mu.Lock(); s.only["ann"] = devices; s.mu.Unlock() }
	heard := func() (n int, last []string) {
		s.mu.Lock()
		defer s.mu.Unlock()
		return len(s.got), slices.Clone(s.got[len(s.got)-1])
	}
	args := func(device string) map[string]any { return map[string]any{"device": device} }

	s.device = "core" // what the relay says it asked
	for i, x := range []struct {
		devices  []string
		asks     string
		refused  string // a part of the answer
		reaches  bool   // the relay gets the call
		decision string
	}{
		{nil, "core", "", true, audit.Allowed},
		{[]string{"core", "fw1"}, "core", "", true, audit.Allowed}, // counts at once, for a client that is connected
		{[]string{"core"}, "", "", true, audit.Allowed},            // the relay knows whether there is only one
		{[]string{"fw1"}, "core", "may not read a device with this name", false, audit.Denied},
		{[]string{"fw1"}, "nowhere", "may not read a device with this name", false, audit.Denied},
		{[]string{"fw1"}, "fw1", "answered about a device that this call was not allowed to read", true, audit.Allowed}, // a relay that doesn't keep to it
		{nil, "core", "", true, audit.Allowed},
	} {
		choose(x.devices...)
		s.mu.Lock()
		before := len(s.got)
		s.mu.Unlock()
		text, failed, err := call(t.Context(), ann, "echo", args(x.asks))
		if err != nil || failed != (x.refused != "") || !strings.Contains(text, x.refused) {
			t.Errorf("%d: %v, %v, %s", i, err, failed, text)
		}
		if n, last := heard(); (n > before) != x.reaches || x.reaches && (!slices.Equal(last, x.devices) || (last == nil) != (x.devices == nil)) {
			t.Errorf("%d: the relay got %d calls, the last one for %v", i, n-before, last)
		}
		if r := s.records(t, s.acme, i+1)[i]; r.Decision != x.decision || (r.Outcome == audit.OK) != (x.refused == "") {
			t.Errorf("%d: the record: %+v", i, r)
		}
	}
	choose("fw1")
	// The answer must not tell whether there is such a device.
	there, _, err := call(t.Context(), ann, "echo", args("core"))
	if err != nil {
		t.Fatal(err)
	}
	if nowhere, _, err := call(t.Context(), ann, "echo", args("nowhere")); err != nil || there != nowhere {
		t.Errorf("%v: a device that is there gives %q, one that isn't %q", err, there, nowhere)
	}
	// "Device" is no name of an argument, for the relay neither. So it changes nothing about what the call asks for.
	for sent, refused := range map[string]bool{`{"Device":"core"}`: false, `{"device":"core","Device":"fw1"}`: true, `{"Device":"fw1","device":"core"}`: true, `{"device":"fw1","Device":"core"}`: false} {
		s.mu.Lock()
		s.device = "" // so the record gets what the call names
		before := len(s.got)
		s.mu.Unlock()
		text, failed, err := call(t.Context(), ann, "echo", json.RawMessage(sent))
		if n, _ := heard(); err != nil || failed != refused || (n > before) == refused || refused && text != there {
			t.Errorf("%s: %v, failed %v, the relay got %d calls: %s", sent, err, failed, n-before, text)
		}
	}
	if text, failed, err := call(t.Context(), bob, "echo", args("core")); err != nil || failed {
		t.Errorf("the choice of another AI client counts too: %v %s", err, text)
	}
}

// An older relay doesn't know the choice and would answer for every device.
func TestAnOlderRelayGetsNoCallOfSuchAClient(t *testing.T) {
	s := newSite(t)
	s.limits = false
	s.relay(t, s.acme)
	s.only["ann"] = []string{"fw1"}
	for _, args := range []any{map[string]any{"device": "fw1"}, nil} {
		if text, failed, err := call(t.Context(), s.client(t, "acme/ann"), "echo", args); err != nil || !failed || !strings.Contains(text, "has to update the relay") {
			t.Errorf("%v, %v, %s", err, failed, text)
		}
	}
	if len(s.got) != 0 {
		t.Error(fmt.Sprint("the relay got ", s.got))
	}
	if text, failed, err := call(t.Context(), s.client(t, "acme/bob"), "echo", nil); err != nil || failed {
		t.Errorf("a client for every device: %v, %s", err, text)
	}
}

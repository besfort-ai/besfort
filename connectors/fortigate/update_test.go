// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate_test

import (
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/connectors/fortigate"
	"github.com/besfort-ai/besfort/internal/connectortest"
	"github.com/besfort-ai/besfort/internal/devicetls"
)

// An update of FortiOS takes a field away, gives it another name or sends another kind of value. The review then never
// loses a finding without a word.
func TestReviewAfterAnUpdate(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	m, _, _ := newLab(t)
	m.Now = func() time.Time { return now }
	var mu sync.Mutex
	answers := map[string]any{}    // what the simulated FortiGate says, by address
	instead := map[string][]byte{} // what it says after the update
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		b := instead[r.URL.Path]
		if b == nil {
			real := httptest.NewRecorder()
			m.ServeHTTP(real, r)
			if b = real.Body.Bytes(); real.Code == http.StatusOK && answers[r.URL.Path] == nil {
				var v any
				if err := json.Unmarshal(b, &v); err != nil {
					t.Error(err)
				}
				answers[r.URL.Path] = v
			}
			w.WriteHeader(real.Code)
		}
		_, _ = w.Write(b)
	}))
	t.Cleanup(ts.Close)
	sum := sha256.Sum256(ts.Certificate().Raw)
	review := func() (r fortigate.Report, found []string, err error) {
		conn, err := fortigate.New(newClient(t, ts.URL, devicetls.FormatPin(sum[:]), token))
		if err != nil {
			t.Fatal(err)
		}
		fortigate.SetNowForTest(conn, func() time.Time { return now })
		d, _ := conn.Device("")
		rep, err := conn.Review(t.Context(), d)
		if err != nil {
			return r, nil, err
		}
		for _, f := range rep.Findings {
			found = append(found, f.ID+" "+f.Object)
		}
		return *rep, found, nil
	}
	before, found, err := review()
	if err != nil || len(found) < 10 {
		t.Fatal(found, err)
	}
	// Here the new word is another good value: a name, or the text of a person.
	other := []string{".results[].srcintf[].name", ".results[].dstaddr[].name"}
	for name, change := range map[string]func(entry map[string]any, field string){
		"missing": func(e map[string]any, f string) { delete(e, f) },
		"null":    func(e map[string]any, f string) { e[f] = nil },
		"a word":  func(e map[string]any, f string) { e[f] = "a-new-word" },
	} {
		for path, answer := range answers {
			connectortest.EachField(t, answer, change, func(field string, changed any) {
				if name == "a word" && slices.Contains(other, field) {
					return
				}
				b, err := json.Marshal(changed)
				if err != nil {
					t.Fatal(err)
				}
				instead = map[string][]byte{path: b}
				r, now, err := review()
				if err != nil || !slices.Equal(r.Notes, before.Notes) || !slices.Equal(r.NotChecked, before.NotChecked) {
					return
				}
				for _, f := range found {
					if !slices.Contains(now, f) {
						t.Errorf("%s of %s, %s: without a word, %s is gone", field, path, name, f)
					}
				}
			})
		}
	}
}

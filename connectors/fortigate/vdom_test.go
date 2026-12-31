// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/connectors/fortigate"
	"github.com/besfort-ai/besfort/internal/connectortest"
	"github.com/besfort-ai/besfort/mock/fortios"
)

// The key belongs to the VDOM shop: the rules come from there, and the status names root. The review doesn't say that it left out shop.
func TestReviewOfAnotherVDOM(t *testing.T) {
	t.Parallel()
	m, err := fortios.New("k")
	if err != nil {
		t.Fatal(err)
	}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := httptest.NewRecorder()
		m.ServeHTTP(rec, r)
		var a map[string]any
		if json.Unmarshal(rec.Body.Bytes(), &a) != nil {
			w.WriteHeader(rec.Code)
			_, _ = w.Write(rec.Body.Bytes())
			return
		}
		if a["vdom"] = "shop"; strings.Contains(r.URL.Path, "system/status") {
			a["vdom"] = "root"
		}
		if strings.HasSuffix(r.URL.Path, "cmdb/system/interface") {
			for i, x := range a["results"].([]any) {
				x.(map[string]any)["vdom"] = []string{"shop", "root"}[i%2]
			}
		}
		w.WriteHeader(rec.Code)
		_ = json.NewEncoder(w).Encode(a)
	})
	ts := httptest.NewTLSServer(h)
	defer ts.Close()
	cl, err := fortigate.NewClient(fortigate.DeviceConfig{Name: "fw", URL: ts.URL, Token: "k", CAFile: connectortest.CAFile(t, ts.Certificate().Raw)})
	if err != nil {
		t.Fatal(err)
	}
	c, err := fortigate.New(cl)
	if err != nil {
		t.Fatal(err)
	}
	r, err := c.Review(t.Context(), cl)
	if err != nil {
		t.Fatal(err)
	}
	if notes := strings.Join(r.Notes, "\n"); !strings.Contains(notes, "read only one of them, and not: root.") {
		t.Error(notes)
	}
}

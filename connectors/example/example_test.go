// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package example_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/connectors/example"
	"github.com/besfort-ai/besfort/internal/connectortest"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

// community is a secret that looks like any other word. The shared checks cannot recognize it, so
// TestAnswers looks that no answer holds it.
const community = "made-up-word"

// The simulated device answers like the real one, with made-up data. It refuses a wrong
// credential, as the real one does.
func simulate(credential string) (connectortest.Simulation, error) {
	answers := map[string]string{
		"/api/ports":  `{"ports":[{"name":"port1","up":true,"comment":"to the office","reads_with":"` + community + `"},{"name":"port2","up":false}]}`,
		"/api/status": `{"version":"1.0"}`,
	}
	return connectortest.Simulation{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		answer, there := answers[r.URL.RequestURI()] // with what stands after a ?, such as the page
		switch {
		case r.Header.Get("Authorization") != "Bearer "+credential:
			w.WriteHeader(http.StatusUnauthorized)
		case !there || r.Method != http.MethodGet:
			w.WriteHeader(http.StatusNotFound)
		default:
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, answer)
		}
	})}, nil
}

func TestConnector(t *testing.T) {
	connectortest.Run(t, connectortest.Harness{
		Simulate: simulate,
		Connect: func(d connectortest.Device) (sdk.Connector, error) {
			return example.New(d.Name, d.URL, d.Credential, d.PinSHA256, d.Timeout)
		},
		ReadPaths: []string{"/api/ports"},
		Args:      map[string][]string{"list_ports": {`{}`, `{"only_up":true}`}},
	})
}

// The credential must never go over the network unencrypted. The shared checks don't look at this.
func TestNew(t *testing.T) {
	pin := hex.EncodeToString(make([]byte, sha256.Size))
	if _, err := example.New("dev", "https://192.0.2.1:8443/", "token", pin, time.Second); err != nil {
		t.Errorf("a good address is refused: %v", err)
	}
	for _, address := range []string{"", "192.0.2.1", "http://192.0.2.1", "https://", "https://user:word@192.0.2.1", "https://192.0.2.1/api", "https://192.0.2.1?a=b"} {
		if _, err := example.New("dev", address, "token", pin, time.Second); err == nil {
			t.Errorf("%q is accepted", address)
		}
	}
	if _, err := example.New("dev", "https://192.0.2.1", "", pin, time.Second); err == nil {
		t.Error("a missing token is accepted")
	}
}

// What an answer means is different for every device, so the shared checks don't look at this.
func TestAnswers(t *testing.T) {
	for _, c := range []struct {
		path, answer, args string
		want               string // empty when it has to be an error
	}{
		{"/api/ports", `{"ports":[{"name":"a","up":true},{"name":"b","up":false},{"name":"c"}]}`, `{}`,
			`{"device":"dev","ports":[{"name":"a","up":true},{"name":"b","up":false},{"name":"c"}]}`},
		{"/api/ports", `{"ports":[{"name":"a","up":true},{"name":"b","up":false},{"name":"c"}]}`, `{"only_up":true}`,
			`{"device":"dev","ports":[{"name":"a","up":true}]}`},
		{"/api/ports", `{"ports":[{"name":"a","reads_with":"` + community + `"}]}`, `{}`, `{"device":"dev","ports":[{"name":"a"}]}`},
		{"/api/ports", `{"ports":[]}`, `{}`, `{"device":"dev","ports":[]}`},
		{"/api/ports", `{}`, `{}`, ""},
		{"/api/ports", `{"ports":[{"na`, `{}`, ""},
		{"/api/status", `{"version":"1.0"}`, "", "1.0"},
		{"/api/status", `{}`, "", ""},
	} {
		var asked []string
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			asked = append(asked, r.Method+" "+r.RequestURI)
			_, _ = io.WriteString(w, c.answer)
		}))
		pin := sha256.Sum256(srv.Certificate().Raw)
		conn, err := example.New("dev", srv.URL, "token", hex.EncodeToString(pin[:]), 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		var got string
		if c.path == "/api/status" {
			got, err = conn.Devices()[0].Check(t.Context())
		} else {
			var answer any
			if answer, err = conn.Tools()[0].Call(t.Context(), json.RawMessage(c.args)); err == nil {
				text, _ := json.Marshal(answer)
				got = string(text)
			}
		}
		srv.Close()
		if got != c.want || (err != nil) != (c.want == "") {
			t.Errorf("%s %s with %s: got %s, %v, want %s", c.path, c.answer, c.args, got, err, c.want)
		}
		if !slices.Equal(asked, []string{"GET " + c.path}) {
			t.Errorf("%s: the device was asked %q", c.path, asked)
		}
	}
}

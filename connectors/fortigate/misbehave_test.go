// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate_test

import (
	"compress/gzip"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/connectors/fortigate"
	"github.com/besfort-ai/besfort/internal/devicetls"
	"github.com/besfort-ai/besfort/mock/fortios"
)

// Something at the address of a FortiGate can answer in any way, for example after a wrong address or a
// fault. The relay stops reading in time, gives the key to nobody else, and goes on with the others.
func TestDevicesThatMisbehave(t *testing.T) {
	const most = 256 << 20 // the servers stop here, so that a relay without a limit doesn't fill the computer
	var elsewhere, sent atomic.Int64
	other := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { elsewhere.Add(1) }))
	t.Cleanup(other.Close)
	redirect := func(status int) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, other.URL+r.URL.Path, status) }
	}
	block := []byte(strings.Repeat(`{"name":"an address"},`, 1000))
	raw := func(start, line string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			conn, _, err := http.NewResponseController(w).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			defer conn.Close()
			_, err = io.WriteString(conn, start)
			for lines := []byte(strings.Repeat(line, 1000)); err == nil && sent.Load() < most; {
				var n int
				n, err = conn.Write(lines)
				sent.Add(int64(n))
			}
		}
	}
	bad := map[string]struct {
		answer http.HandlerFunc
		want   string
	}{
		"an answer without an end": {func(w http.ResponseWriter, _ *http.Request) {
			_, err := io.WriteString(w, `{"status":"success","results":[`)
			for err == nil && sent.Load() < most {
				var n int
				n, err = w.Write(block)
				sent.Add(int64(n))
			}
		}, "larger than 32 MB"},
		"a small answer that unpacks to a large one": {func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Encoding", "gzip")
			z := gzip.NewWriter(w)
			for n := 0; n < most; n += len(block) {
				if _, err := z.Write(block); err != nil {
					return
				}
			}
			_ = z.Close()
		}, "larger than 32 MB"},
		"one byte after the other": {func(w http.ResponseWriter, r *http.Request) {
			for n := 0; n < 1500 && r.Context().Err() == nil; n++ { // half a minute, much longer than the relay waits
				_, _ = io.WriteString(w, " ")
				_ = http.NewResponseController(w).Flush()
				time.Sleep(20 * time.Millisecond)
			}
		}, "did not answer in time"},
		"a header without an end":    {raw("HTTP/1.1 200 OK\r\n", "X-Name: an address\r\n"), "did not send a valid answer"},
		"early hints without an end": {raw("", "HTTP/1.1 103 Early Hints\r\nLink: </a.css>\r\n\r\n"), "did not send a valid answer"},
		"moved for good":             {redirect(http.StatusMovedPermanently), "HTTP 301"},
		"moved for a while":          {redirect(http.StatusTemporaryRedirect), "HTTP 307"},
	}
	client := func(name string, ts *httptest.Server, wait time.Duration) *fortigate.Client {
		sum := sha256.Sum256(ts.Certificate().Raw)
		c, err := fortigate.NewClient(fortigate.DeviceConfig{Name: name, URL: ts.URL, Token: token, PinSHA256: devicetls.FormatPin(sum[:]), Timeout: wait})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	_, good, _ := newLab(t)
	works := client("good", good, 0)
	var asked sync.WaitGroup
	for name, b := range bad {
		ts := httptest.NewUnstartedServer(b.answer)
		ts.Config.ErrorLog = log.New(io.Discard, "", 0)
		ts.StartTLS()
		t.Cleanup(ts.Close)
		wait := 5 * time.Minute // the answer ends the question, not the time
		if name == "one byte after the other" {
			wait = 2 * time.Second
		}
		c := client("bad", ts, wait)
		asked.Go(func() {
			if _, err := c.Policies(t.Context()); !strings.Contains(fmt.Sprint(err), b.want) || strings.Contains(fmt.Sprint(err), token) {
				t.Errorf("%s: %.300v, want %q", name, err, b.want)
			}
		})
	}
	done := make(chan struct{})
	go func() { asked.Wait(); close(done) }()
	for busy := true; busy; {
		select {
		case <-done:
			busy = false
		default:
		}
		if _, err := works.Policies(t.Context()); err != nil {
			t.Fatalf("the good one beside the others: %v", err)
		}
	}
	if n := elsewhere.Load(); n != 0 {
		t.Errorf("%d questions went on to another server", n)
	}
	if n := sent.Load() >> 20; n > 128 {
		t.Errorf("the relay took %d MB from the three that never end", n)
	}
}

// Another computer can get the address of a FortiGate later. The key doesn't go there.
func TestAnotherComputerAtTheAddress(t *testing.T) {
	t.Parallel()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), IPAddresses: []net.IP{{127, 0, 0, 1}}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	m, err := fortios.New(token)
	if err != nil {
		t.Fatal(err)
	}
	var moved atomic.Bool
	var asked atomic.Int64
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		w.Header().Set("Connection", "close")
		m.ServeHTTP(w, r)
	}))
	ts.Config.ErrorLog = log.New(io.Discard, "", 0)
	ts.TLS = &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
		if moved.Load() {
			return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}, nil
		}
		return nil, nil
	}}
	ts.StartTLS()
	t.Cleanup(ts.Close)
	sum := sha256.Sum256(ts.Certificate().Raw)
	c := newClient(t, ts.URL, devicetls.FormatPin(sum[:]), token)
	if _, err := c.SystemStatus(t.Context()); err != nil || asked.Load() != 1 {
		t.Fatalf("before: %v after %d questions", err, asked.Load())
	}
	moved.Store(true)
	if _, err := c.SystemStatus(t.Context()); !strings.Contains(fmt.Sprint(err), "pinned") || asked.Load() != 1 {
		t.Errorf("the other computer got %d questions: %v", asked.Load()-1, err)
	}
	moved.Store(false)
	if _, err := c.SystemStatus(t.Context()); err != nil {
		t.Errorf("the FortiGate is back: %v", err)
	}
}

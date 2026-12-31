// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package azure_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/connectors/azure"
	"github.com/besfort-ai/besfort/internal/devicetls"
	"github.com/besfort-ai/besfort/internal/guard"
	mock "github.com/besfort-ai/besfort/mock/azure"
	"github.com/besfort-ai/besfort/mock/entra"
)

// No test may reach Microsoft. The simulation has an IP address, so nothing here needs a name server.
func TestMain(m *testing.M) {
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("none in a test") }}
	os.Exit(m.Run())
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

var (
	key   = must(rsa.GenerateKey(rand.Reader, 2048))
	from  = time.Now().Add(-time.Hour).Truncate(time.Second)
	to    = from.AddDate(1, 0, 0)
	right = must(entra.Certificate(key, from, to))
	usual = azure.DeviceConfig{Name: "cloud", DirectoryID: strings.ToUpper(entra.Directory), ApplicationID: entra.App, Key: key, Certificate: right}
)

// at leads the connection to a simulation on this computer. The relay still asks for Microsoft's hosts, and a connection to
// anywhere else fails.
func at(simulation, pin string) func(*http.Transport) {
	check := must(devicetls.Config(pin, ""))
	return func(way *http.Transport) {
		way.TLSClientConfig = check
		way.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
			if !strings.HasPrefix(simulation, "127.0.0.1:") || address != entra.SignInHost+":443" && address != mock.ReadHost+":443" {
				return nil, errors.New("a test wants to go to " + address)
			}
			return (&net.Dialer{}).DialContext(ctx, network, simulation)
		}
	}
}

// lab is a client with a simulation of its own, and a clock that both of them use.
type lab struct {
	*mock.Server
	t     *testing.T
	cl    *azure.Client
	reads atomic.Int32 // requests besides the sign-in
	now   atomic.Int64
	// spoil may answer such a request instead of the simulation, and says whether it did.
	spoil func(http.ResponseWriter, *http.Request) bool
}

func start(t *testing.T, changes ...func(*azure.DeviceConfig)) *lab {
	t.Helper()
	l := &lab{Server: mock.New(right), t: t}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != entra.SignInHost {
			l.reads.Add(1)
			if l.spoil != nil && l.spoil(w, r) {
				return
			}
		}
		l.ServeHTTP(w, r)
	}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	pin := sha256.Sum256(srv.Certificate().Raw)
	l.now.Store(time.Now().Unix())
	l.Now = func() time.Time { return time.Unix(l.now.Load(), 0) }
	cfg := usual
	cfg.Lead, cfg.Now = at(srv.Listener.Addr().String(), hex.EncodeToString(pin[:])), l.Now
	for _, change := range changes {
		change(&cfg)
	}
	l.cl = must(azure.NewClient(cfg))
	return l
}

// answer is the one of the tool, after the guard as in the relay.
type answer struct {
	azure.Status
	text string
}

func (l *lab) later(d time.Duration) { l.now.Add(int64(d / time.Second)) }

func (l *lab) ask(ctx context.Context) (a answer, err error) {
	v, err := must(azure.New(l.cl)).Tools()[0].Call(ctx, json.RawMessage(`{}`))
	if err != nil {
		text := err.Error()
		if token := l.Token(); strings.Contains(text, "ade up") || strings.Contains(text, "quoted") || token != "" && strings.Contains(text, token[:30]) || !strings.HasPrefix(text, "azure cloud: ") {
			l.t.Errorf("an error quotes Microsoft, or doesn't say where it comes from: %v", err)
		}
		return a, err
	}
	checked := must(guard.CheckContext(ctx, v, 256<<10))
	a.text = string(checked.JSON)
	if strings.Contains(a.text, "ade up") || strings.Contains(a.text, "Made-up description") {
		l.t.Errorf("a text of Microsoft that nobody needs: %s", a.text)
	}
	return a, json.Unmarshal(checked.JSON, &a.Status)
}

func (l *lab) must() answer {
	l.t.Helper()
	a, err := l.ask(l.t.Context())
	if err != nil {
		l.t.Fatal(err)
	}
	return a
}

// fails asks and looks for a text in the error.
func (l *lab) fails(what, want string) {
	l.t.Helper()
	if a, err := l.ask(l.t.Context()); err == nil || !strings.Contains(err.Error(), want) {
		l.t.Errorf("%s: %v, %s\nwant %q", what, err, a.text, want)
	}
}

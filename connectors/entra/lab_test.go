// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package entra_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/connectors/entra"
	"github.com/besfort-ai/besfort/internal/devicetls"
	mock "github.com/besfort-ai/besfort/mock/entra"
)

const (
	readAt = "https://graph.microsoft.com/v1.0/"
	kind   = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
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
	right = must(mock.Certificate(key, from, to))
	usual = entra.DeviceConfig{Name: "office", DirectoryID: mock.Directory, ApplicationID: strings.ToUpper(mock.App), Key: key, Certificate: right}
)

// at leads the connection to a simulation on this computer. The relay still asks for Microsoft's hosts, and a connection to
// anywhere else fails.
func at(simulation, pin string) func(*http.Transport) {
	check := must(devicetls.Config(pin, ""))
	return func(way *http.Transport) {
		way.TLSClientConfig = check
		way.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
			if !strings.HasPrefix(simulation, "127.0.0.1:") || address != mock.SignInHost+":443" && address != mock.ReadHost+":443" {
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
	cl    *entra.Client
	asked atomic.Int32
	now   atomic.Int64
	sent  atomic.Value // the last signed text
	// spoil may answer instead of the simulation, and says whether it did.
	spoil func(http.ResponseWriter, *http.Request) bool
}

func start(t *testing.T, cfg entra.DeviceConfig) *lab {
	t.Helper()
	l := &lab{Server: mock.New(cfg.Certificate), t: t}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		l.asked.Add(1)
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		if form, _ := url.ParseQuery(string(body)); form.Has("client_assertion") {
			l.sent.Store(form.Get("client_assertion"))
		}
		if l.spoil == nil || !l.spoil(w, r) {
			l.ServeHTTP(w, r)
		}
	}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	pin := sha256.Sum256(srv.Certificate().Raw)
	l.now.Store(time.Now().Unix())
	l.Now = func() time.Time { return time.Unix(l.now.Load(), 0) }
	cfg.Lead, cfg.Now = at(srv.Listener.Addr().String(), hex.EncodeToString(pin[:])), l.Now
	l.Answers["people"] = mock.Object{"value": mock.List{}}
	cl, n, err := entra.NewClientForTest(cfg, `^people$`, `^$`)
	if err != nil {
		t.Fatal(err)
	}
	if l.cl = cl; n != 6 {
		t.Errorf("the relay may read %d addresses. Each of them needs a test for the gate, as in TestAddressesOfTheLists", n)
	}
	return l
}

func (l *lab) later(d time.Duration) { l.now.Add(int64(d / time.Second)) }

// signIn signs in when that is necessary, and read reads an address the way a tool does.
func (l *lab) signIn() error { return l.cl.SignInForTest(l.t.Context()) }
func (l *lab) read() error {
	_, _, err := l.cl.Get(l.t.Context(), "people", nil, 1<<20, &struct{}{})
	return err
}

// secrets are pieces of the last signed text and of the token.
func (l *lab) secrets() (all []string) {
	signed, _ := l.sent.Load().(string)
	for _, one := range []string{signed, l.Token()} {
		if one != "" {
			all = append(all, one, one[:30], one[len(one)-30:])
		}
	}
	return all
}

// fails looks for texts in an error. None may come from the simulation, and none from the sign-in.
func (l *lab) fails(what string, err error, texts ...string) {
	l.t.Helper()
	for _, text := range texts {
		if err == nil || !strings.Contains(err.Error(), text) {
			l.t.Errorf("%s: %v\nwant %q", what, err, text)
		}
	}
	if err != nil && (strings.Contains(err.Error(), "quoted") || strings.Contains(err.Error(), "ade up") || slices.ContainsFunc(l.secrets(), func(one string) bool { return strings.Contains(err.Error(), one) }) || !strings.HasPrefix(err.Error(), "entra office: ")) {
		l.t.Errorf("%s: %v", what, err)
	}
}

// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	readfortigate "github.com/besfort-ai/besfort/connectors/fortigate"
	readopnsense "github.com/besfort-ai/besfort/connectors/opnsense"
	readunifi "github.com/besfort-ai/besfort/connectors/unifi"
	readveeam "github.com/besfort-ai/besfort/connectors/veeam"
	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/connectortest"
	"github.com/besfort-ai/besfort/internal/mcpserver"
	"github.com/besfort-ai/besfort/mock/directory"
	"github.com/besfort-ai/besfort/mock/fortios"
	"github.com/besfort-ai/besfort/mock/opnsense"
	"github.com/besfort-ai/besfort/mock/unifi"
	"github.com/besfort-ai/besfort/mock/veeam"
	"github.com/besfort-ai/besfort/pkg/link"
)

// A check says for each kind of device with a certificate that it ends soon, and nothing when it doesn't.
func TestCheckNamesTheEndOfACertificate(t *testing.T) {
	const secret = "right-7Hs2kW9c+4mPz"
	t.Setenv("BESFORT_ENDS", secret)
	fw, err := fortios.New(secret)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		days int
		swap bool // those with a fingerprint and those with a ca_file change places
	}{{10, false}, {300, false}, {-5, false}, {-5, true}} {
		days := c.days
		end := time.Now().Add(time.Duration(days)*24*time.Hour + time.Hour)
		one := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: end, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, BasicConstraintsValid: true, IsCA: true}
		der, err := x509.CreateCertificate(rand.Reader, one, one, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		certs := []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}
		serve := func(h http.Handler) string {
			ts := httptest.NewUnstartedServer(h)
			ts.TLS = &tls.Config{Certificates: certs, MinVersion: tls.VersionTLS12}
			ts.StartTLS()
			t.Cleanup(ts.Close)
			return ts.URL
		}
		l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: certs, MinVersion: tls.VersionTLS12})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = l.Close() })
		go directory.Serve(l, directory.New(secret, time.Now(), 3))

		sum := sha256.Sum256(der)
		ca := connectortest.CAFile(t, der)
		pinned := fmt.Sprintf(`"credential":"env:BESFORT_ENDS","pin_sha256":%q`, hex.EncodeToString(sum[:]))
		signed := fmt.Sprintf(`"credential":"env:BESFORT_ENDS","ca_file":%q`, filepath.Base(ca))
		if c.swap {
			pinned, signed = signed, pinned
		}
		cfg := filepath.Join(filepath.Dir(ca), "config.json")
		if err := os.WriteFile(cfg, fmt.Appendf(nil, `{"fortigate":[{"name":"fw","url":%q,%s}],"active_directory":[{"name":"dc","url":%q,"user":%q,%s}],
			"opnsense":[{"name":"edge","url":%q,"user":%q,%s}],"veeam":[{"name":"backup","url":%q,"user":%q,%s}],"unifi":[{"name":"home","url":%q,%s}]}`,
			serve(fw), pinned, "ldaps://"+l.Addr().String(), directory.User, pinned, serve(opnsense.New(secret, 0)), opnsense.Key, signed,
			serve(veeam.New(secret)), veeam.ID, pinned, serve(unifi.New(secret)), signed), 0o600); err != nil {
			t.Fatal(err)
		}
		all := endDatesOf(t, cfg)
		day := end.UTC().Format(time.DateOnly)
		if days == -5 { // the relay still connects to the ones it knows by their fingerprint
			for name, known := range map[string]bool{"fw": true, "dc": true, "backup": true, "edge": false, "home": false} {
				got := all[name]
				if known != c.swap && (got.Ends != day || !strings.Contains(got.Note, "ended on "+day+". The relay knows it by its fingerprint")) ||
					known == c.swap && (got.Ends != "" || !strings.Contains(got.Reason, "the device's certificate expired on ")) {
					t.Errorf("%s, 5 days after the end, swapped %v: %+v", name, c.swap, got)
				}
			}
			continue
		}
		out, errOut, code := runCLI(t, "--config", cfg, "check")
		if code != 0 {
			t.Fatalf("%d %s %s", code, out, errOut)
		}
		if days == 300 {
			if strings.Contains(out, "certificate") {
				t.Errorf("300 days are not soon: %s", out)
			}
			for name, got := range all {
				if got.Ends != day || got.Note != "" {
					t.Errorf("%s: %+v", name, got)
				}
			}
			continue
		}
		note := "The certificate of the device ends on " + end.UTC().Format(time.DateOnly) + ", in 10 days. "
		for name, way := range map[string]string{"fw": "The relay knows it by its fingerprint", "dc": "The relay knows it by its fingerprint", "backup": "The relay knows it by its fingerprint",
			"edge": "Once it has ended, the relay no longer connects", "home": "Once it has ended, the relay no longer connects"} {
			_, after, _ := strings.Cut(out, "  "+name+": ok, ")
			_, after, _ = strings.Cut(after, "\n")
			if line, _, _ := strings.Cut(after, "\n"); !strings.HasPrefix(line, "    ") || !strings.Contains(line, note+way) {
				t.Errorf("%s: %q", name, line)
			}
			if got := all[name]; got.Ends != day || !strings.HasPrefix(got.Note, note+way) {
				t.Errorf("%s in the list of all: %+v", name, got)
			}
		}
	}
}

type endOfOne struct{ Device, Ends, Note, Reason string }

// endDatesOf is what list_end_dates says about each device of a config.
func endDatesOf(t *testing.T, path string) map[string]endOfOne {
	t.Helper()
	cfg, conn, err := loadDevices(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	log, err := audit.Open(filepath.Join(t.TempDir(), "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	tools, err := mcpserver.NewTools(mcpserver.Options{Audit: log}, conn.all()...)
	if err != nil {
		t.Fatal(err)
	}
	offered, err := tools.Link()
	if err != nil {
		t.Fatal(err)
	}
	for _, one := range offered {
		if !ownTools()[one.Name] {
			t.Errorf("besfort support doesn't know the tool %s", one.Name)
		}
	}
	res := tools.RunLink(t.Context(), link.Call{Tool: "list_end_dates"})
	var got struct {
		Certificates []endOfOne
		NotKnown     []endOfOne `json:"not_known"`
	}
	if res.Failed || json.Unmarshal([]byte(res.Texts[0]), &got) != nil || len(got.Certificates)+len(got.NotKnown) != cfg.Devices() {
		t.Fatalf("%+v", res)
	}
	all := map[string]endOfOne{}
	for _, one := range append(got.Certificates, got.NotKnown...) {
		all[one.Device] = one
	}
	return all
}

// Two devices can stand behind one address, each with its own certificate. An answer has the date of the one that gave it, also
// with questions side by side.
func TestCertificateOfTheDeviceThatAnswers(t *testing.T) {
	const secret = "right-7Hs2kW9c+4mPz"
	fw, err := fortios.New(secret)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		device     http.Handler
		text, than string // what the first device says, and the second one in its place
		mark       string // stands only in the status of the second one
		reader     func(url, ca string) (func(context.Context) (any, error), error)
	}{
		"FortiGate": {fw, `"hostname":"`, `"hostname":"second-`, "second-", func(url, ca string) (func(context.Context) (any, error), error) {
			c, err := readfortigate.NewClient(readfortigate.DeviceConfig{Name: "one", URL: url, Token: secret, CAFile: ca})
			return func(ctx context.Context) (any, error) { return c.SystemStatus(ctx) }, err
		}},
		"OPNsense": {opnsense.New(secret, 0), `"name":"fw.`, `"name":"second.`, "second.", func(url, ca string) (func(context.Context) (any, error), error) {
			c, err := readopnsense.NewClient(readopnsense.DeviceConfig{Name: "one", URL: url, Key: opnsense.Key, Secret: secret, CAFile: ca})
			if err != nil {
				return nil, err
			}
			conn, err := readopnsense.New(c)
			return func(ctx context.Context) (any, error) { return conn.Status(ctx, "one") }, err
		}},
		"UniFi": {unifi.New(secret), `"10.1.84"`, `"10.1.85"`, "10.1.85", func(url, ca string) (func(context.Context) (any, error), error) {
			c, err := readunifi.NewClient(readunifi.DeviceConfig{Name: "one", URL: url, Key: secret, CAFile: ca})
			if err != nil {
				return nil, err
			}
			conn, err := readunifi.New(c)
			return func(ctx context.Context) (any, error) { return conn.Status(ctx, "one", "") }, err
		}},
		"Veeam": {veeam.New(secret), `"timeZone":"`, `"timeZone":"second-`, "second-", func(url, ca string) (func(context.Context) (any, error), error) {
			c, err := readveeam.NewClient(readveeam.DeviceConfig{Name: "one", URL: url, ID: veeam.ID, Secret: secret, CAFile: ca})
			if err != nil {
				return nil, err
			}
			conn, err := readveeam.New(c)
			return func(ctx context.Context) (any, error) { return conn.Status(ctx, "one") }, err
		}},
	} {
		t.Run(name, func(t *testing.T) {
			var certs [2]tls.Certificate
			var ends [2]string
			for i := range certs {
				key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				end := time.Now().AddDate(0, 0, 10+300*i)
				one := &x509.Certificate{SerialNumber: big.NewInt(int64(i + 1)), NotAfter: end, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, BasicConstraintsValid: true, IsCA: true}
				der, err := x509.CreateCertificate(rand.Reader, one, one, &key.PublicKey, key)
				if err != nil {
					t.Fatal(err)
				}
				certs[i], ends[i] = tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, end.UTC().Format(time.DateOnly)
			}
			ca := connectortest.CAFile(t, certs[0].Certificate[0], certs[1].Certificate[0])
			var mu sync.Mutex
			second := map[string]bool{} // by the other end of the connection
			ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				other := second[r.RemoteAddr]
				mu.Unlock()
				w.Header().Set("Connection", "close") // so that the next question comes to the other one
				if !other {
					c.device.ServeHTTP(w, r)
					return
				}
				rec := httptest.NewRecorder()
				c.device.ServeHTTP(rec, r)
				w.WriteHeader(rec.Code)
				_, _ = w.Write(bytes.ReplaceAll(rec.Body.Bytes(), []byte(c.text), []byte(c.than)))
			}))
			ts.TLS = &tls.Config{MinVersion: tls.VersionTLS12, GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
				mu.Lock()
				defer mu.Unlock()
				i := len(second) % 2
				second[hello.Conn.RemoteAddr().String()] = i == 1
				return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: certs[i : i+1]}, nil
			}}
			ts.StartTLS()
			t.Cleanup(ts.Close)
			ask, err := c.reader(ts.URL, ca)
			if err != nil {
				t.Fatal(err)
			}
			var from [2]int
			var calls sync.WaitGroup
			for range 6 {
				calls.Go(func() {
					for range 10 {
						st, err := ask(t.Context())
						if err != nil {
							t.Error(err)
							return
						}
						b, err := json.Marshal(st)
						if err != nil {
							t.Error(err)
							return
						}
						i := 0
						if strings.Contains(string(b), c.mark) {
							i = 1
						}
						mu.Lock()
						from[i]++
						mu.Unlock()
						if !strings.Contains(string(b), `"certificate_ends":"`+ends[i]+`"`) || (i == 0) != strings.Contains(string(b), "certificate_note") {
							t.Errorf("device %d, want %s: %s", i+1, ends[i], b)
						}
					}
				})
			}
			calls.Wait()
			if from[0] == 0 || from[1] == 0 {
				t.Errorf("answers of each device: %v", from)
			}
		})
	}
}

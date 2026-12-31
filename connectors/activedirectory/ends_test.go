// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package activedirectory_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/connectors/activedirectory"
	"github.com/besfort-ai/besfort/internal/connectortest"
	"github.com/besfort-ai/besfort/mock/directory"
)

// handed is a listener whose connections come from somewhere else.
type handed struct {
	net.Listener
	conns chan net.Conn
}

func (h handed) Accept() (net.Conn, error) {
	if c, ok := <-h.conns; ok {
		return c, nil
	}
	return nil, net.ErrClosed
}

// Several domain controllers can answer at one address, each with its own certificate. An answer names the one that gave it,
// also with calls side by side.
func TestCertificateOfTheControllerThatAnswers(t *testing.T) {
	t.Parallel()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	want := map[string]string{}
	var both [][]byte
	var to [2]chan net.Conn
	var configs [2]*tls.Config
	for i, name := range []string{"dc1.birkholm.example", "dc2.birkholm.example"} {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		end := time.Now().AddDate(0, 0, 10+300*i)
		c := &x509.Certificate{SerialNumber: big.NewInt(int64(i + 1)), NotAfter: end, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, BasicConstraintsValid: true, IsCA: true}
		der, err := x509.CreateCertificate(rand.Reader, c, c, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		want[name] = end.UTC().Format(time.DateOnly)
		both = append(both, der)
		configs[i] = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS12}
		dir := directory.New(password, time.Now(), 3)
		dir.Set("", "dnsHostName", name)
		to[i] = make(chan net.Conn)
		go directory.Serve(handed{l, to[i]}, dir)
	}
	go func() {
		for i := 0; ; i++ {
			conn, err := l.Accept()
			if err != nil {
				close(to[0])
				close(to[1])
				return
			}
			to[i%2] <- tls.Server(conn, configs[i%2])
		}
	}()
	client, err := activedirectory.NewClient(activedirectory.DeviceConfig{Name: "office", URL: "ldaps://" + l.Addr().String(), User: directory.User, Password: password, CAFile: connectortest.CAFile(t, both...)})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := activedirectory.New(client)
	if err != nil {
		t.Fatal(err)
	}
	var calls sync.WaitGroup
	for range 6 {
		calls.Go(func() {
			for range 10 {
				d, err := conn.Overview(t.Context(), "office")
				if err != nil {
					t.Error(err)
					return
				}
				if d.CertificateEnds == "" || d.CertificateEnds != want[d.Controller] || (d.CertificateNote != "") != (d.Controller == "dc1.birkholm.example") {
					t.Errorf("%s: %+v, want %s", d.Controller, d.Certificate, want[d.Controller])
				}
			}
		})
	}
	calls.Wait()
}

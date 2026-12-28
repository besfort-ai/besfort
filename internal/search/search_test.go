// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package search

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	mock "github.com/besfort-ai/relay/mock/snmp"
)

func TestRange(t *testing.T) {
	for text, want := range map[string]int{"192.168.1.0/24": 254, "192.168.1.77/24": 254, "10.0.0.0/22": 1022, "172.31.255.0/30": 2, "192.168.1.5/32": 1, "192.168.1.4/31": 2} {
		if p, err := Range(text); err != nil || Count(p) != want {
			t.Errorf("%s: %v %v, want %d", text, p, err, want)
		}
	}
	for _, text := range []string{"", "192.168.1.1", "192.168.0.0/21", "10.0.0.0/8", "172.32.0.0/24", "172.0.0.0/24", "8.8.8.0/24", "127.0.0.0/24", "169.254.0.0/24", "100.64.0.0/24", "0.0.0.0/0", "fd00::/120", "::ffff:192.168.1.0/120", "192.169.0.0/24"} {
		if p, err := Range(text); err == nil {
			t.Errorf("%q is taken: %v", text, p)
		}
	}
}

func certificate(t *testing.T, name pkix.Name) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: name, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, c, c, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// serve listens on this computer. heard gets what the relay sends after the start of the connection.
func serve(t *testing.T, handle func(net.Conn)) (port string) {
	t.Helper()
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go handle(c)
		}
	}()
	_, port, _ = net.SplitHostPort(l.Addr().String())
	return port
}

func once(t *testing.T, s Search) []Found {
	t.Helper()
	s.Wait, s.Pause = time.Second, time.Millisecond
	found, err := s.Run(t.Context(), netip.MustParsePrefix("127.0.0.1/32"))
	if err != nil {
		t.Fatal(err)
	}
	return found
}

// The relay reads the certificate and the greeting, and says nothing over either connection.
func TestReadsOnlyWhatComesByItself(t *testing.T) {
	var wg sync.WaitGroup
	var mu sync.Mutex
	var said []byte
	note := func(r io.Reader) {
		b, _ := io.ReadAll(r)
		mu.Lock()
		defer mu.Unlock()
		said = append(said, b...)
	}
	cert := certificate(t, pkix.Name{CommonName: "FGT-made-up", Organization: []string{"Fortinet"}, OrganizationalUnit: []string{"FortiGate"}})
	wg.Add(2)
	web := serve(t, func(c net.Conn) {
		defer wg.Done()
		s := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
		_ = s.SetDeadline(time.Now().Add(10 * time.Second))
		note(s)
		_ = s.Close()
	})
	ssh := serve(t, func(c net.Conn) {
		defer wg.Done()
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		_, _ = io.WriteString(c, "SSH-2.0-made-up\r\n")
		note(c)
		_ = c.Close()
	})
	found := once(t, Search{HTTPS: []string{web}, SSH: []string{ssh}})
	wg.Wait()
	want := Found{netip.MustParseAddr("127.0.0.1"), Recognized, "Fortinet FortiGate", "FGT-made-up", guideFortiGate}
	if len(found) != 1 || found[0] != want {
		t.Errorf("%+v", found)
	}
	if len(said) != 0 {
		t.Errorf("the relay said %q", said)
	}
}

// The question over SNMP is only the one for the id: no user, no community, no value.
func TestAsksOnlyForTheID(t *testing.T) {
	conn, err := (&net.ListenConfig{}).ListenPacket(t.Context(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	watch := &watched{PacketConn: conn}
	go (&mock.Agent{User: "besfort", Auth: "sha256", AuthPassword: "made-up-password-1", Priv: "aes128", PrivPassword: "made-up-password-2", Engine: "\x80\x00\x3a\x8c\x05made-up"}).Serve(watch, mock.Switch().Handler())
	_, port, _ := net.SplitHostPort(conn.LocalAddr().String())
	found := once(t, Search{SNMP: []string{port}})
	if len(found) != 1 || found[0].State != Recognized || found[0].What != "MikroTik" || found[0].Guide != guideSwitch {
		t.Errorf("%+v", found)
	}
	watch.mu.Lock()
	defer watch.mu.Unlock()
	if watch.questions != 1 || bytes.Contains(watch.all, []byte("public")) || bytes.Contains(watch.all, []byte("besfort")) || len(watch.all) > 80 {
		t.Errorf("%d questions: %x", watch.questions, watch.all)
	}
}

type watched struct {
	net.PacketConn
	mu        sync.Mutex
	questions int
	all       []byte
}

func (w *watched) ReadFrom(b []byte) (int, net.Addr, error) {
	n, from, err := w.PacketConn.ReadFrom(b)
	if err == nil {
		w.mu.Lock()
		defer w.mu.Unlock()
		w.questions++
		w.all = append(w.all, b[:n]...)
	}
	return n, from, err
}

func TestJudge(t *testing.T) {
	cert := func(n pkix.Name) []*x509.Certificate {
		c, err := x509.ParseCertificate(certificate(t, n).Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		return []*x509.Certificate{c}
	}
	for name, x := range map[string]struct {
		h    heard
		want Found
	}{
		"OPNsense":              {heard{certificates: cert(pkix.Name{CommonName: "OPNsense.internal", Organization: []string{"OPNsense self-signed web certificate"}})}, Found{State: Recognized, What: "OPNsense firewall", Says: "OPNsense.internal", Guide: guideOPNsense}},
		"UniFi":                 {heard{certificates: cert(pkix.Name{CommonName: "unifi.local", Organization: []string{"Ubiquiti Inc."}})}, Found{State: Recognized, What: "Ubiquiti UniFi console", Says: "unifi.local", Guide: guideUniFi}},
		"another of Fortinet":   {heard{certificates: cert(pkix.Name{CommonName: "FP231F", Organization: []string{"Fortinet"}, OrganizationalUnit: []string{"FortiAP"}})}, Found{State: NotRecognized, Says: "FP231F"}},
		"another of Ubiquiti":   {heard{certificates: cert(pkix.Name{CommonName: "UbiquitiRouterUI", Organization: []string{"Ubiquiti Inc."}})}, Found{State: NotRecognized, Says: "UbiquitiRouterUI"}},
		"signed on an OPNsense": {heard{certificates: []*x509.Certificate{{Subject: pkix.Name{CommonName: "nas.example.com"}, Issuer: pkix.Name{CommonName: "OPNsense-CA"}}}}, Found{State: NotRecognized, Says: "nas.example.com"}},
		"signed on a FortiGate": {heard{certificates: []*x509.Certificate{{Subject: pkix.Name{CommonName: "nas.example.com"}, Issuer: pkix.Name{CommonName: "FGT60F", Organization: []string{"Fortinet"}, OrganizationalUnit: []string{"FortiGate CA"}}}}}, Found{State: NotRecognized, Says: "nas.example.com"}},
		"SSH of a MikroTik":     {heard{greeting: "SSH-2.0-ROSSSH\r\n"}, Found{State: Recognized, What: "MikroTik", Guide: guideSwitch}},
		"a printer":             {heard{snmp: true, maker: 2435, certificates: cert(pkix.Name{CommonName: "BRN1"})}, Found{State: NotTested, What: "Brother", Says: "BRN1", Guide: guideSNMP}},
		"a program on many":     {heard{snmp: true, maker: 8072}, Found{State: NotTested, Guide: guideSNMP}},
		"only a web page":       {heard{certificates: cert(pkix.Name{CommonName: "intranet"})}, Found{State: NotRecognized, Says: "intranet"}},
		"nothing known":         {heard{greeting: "SSH-2.0-OpenSSH_9.9\r\n"}, Found{State: NotRecognized}},
	} {
		if got := x.h.judge(); got != x.want {
			t.Errorf("%s: %+v, want %+v", name, got, x.want)
		}
	}
}

// A device that says nothing, or too much, holds nobody up. One that isn't there isn't in the list.
func TestOddDevices(t *testing.T) {
	quiet := serve(t, func(c net.Conn) { _, _ = io.Copy(io.Discard, c) })
	loud := serve(t, func(c net.Conn) {
		for err := error(nil); err == nil; {
			_, err = io.WriteString(c, strings.Repeat("x", 4096))
		}
	})
	start := time.Now()
	if found := once(t, Search{HTTPS: []string{quiet, loud}, SSH: []string{quiet, loud}}); len(found) != 1 || found[0].State != NotRecognized {
		t.Errorf("%+v", found)
	}
	if took := time.Since(start); took > 20*time.Second {
		t.Error("it took", took)
	}
	if found := once(t, Search{HTTPS: []string{"1"}, SSH: []string{"1"}, SNMP: []string{"1"}}); len(found) != 0 {
		t.Errorf("%+v", found)
	}
	ctx, stop := context.WithCancel(t.Context())
	stop()
	start = time.Now()
	if _, err := Usual.Run(ctx, netip.MustParsePrefix("192.0.2.0/24")); !errors.Is(err, context.Canceled) || time.Since(start) > 5*time.Second {
		t.Error(err, time.Since(start))
	}
}

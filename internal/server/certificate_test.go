package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// webServer is one with a certificate until ends. It counts as trusted by nobody.
func webServer(t *testing.T, name string, ends time.Time) (address string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{name}, NotBefore: ends.Add(-90 * 24 * time.Hour), NotAfter: ends}
	der, err := x509.CreateCertificate(rand.Reader, c, c, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.Config.ErrorLog = slog.NewLogLogger(slog.DiscardHandler, slog.LevelError)
	srv.TLS = &tls.Config{GetCertificate: func(asked *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if asked.ServerName != name { // it can have several addresses, and refuses one that it doesn't know
			return nil, errors.New("no certificate for " + asked.ServerName)
		}
		return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
	}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv.Listener.Addr().String()
}

func TestWhenTheCertificateEnds(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	for what, ends := range map[string]time.Time{"good": now.AddDate(0, 0, 40), "over": now.AddDate(0, 0, -3)} {
		if got, err := certificateOf(t.Context(), webServer(t, "besfort.example.com", ends), "besfort.example.com"); err != nil || !got.NotAfter.Equal(ends) {
			t.Errorf("%s: %v %v, want %v", what, got, err, ends)
		}
	}
	// One that this program trusts.
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)
	if got, err := certificateOf(t.Context(), srv.Listener.Addr().String(), "example.com"); err != nil || !got.Equal(srv.Certificate()) {
		t.Errorf("%v %v", got, err)
	}
	// Somebody who listens and says nothing.
	silent, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = silent.Close() })
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	if got, err := certificateOf(ctx, silent.Addr().String(), "besfort.example.com"); err == nil {
		t.Errorf("nobody said it: %v", got)
	}
}

// The web server starts after the app and gets new certificates. What was seen last stays while it is away.
func TestTheCertificateIsWatched(t *testing.T) {
	old, renewed := time.Now().AddDate(0, 0, 5).Truncate(time.Second), time.Now().AddDate(0, 0, 80).Truncate(time.Second)
	front, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = front.Close() })
	to := make(chan string, 1)
	to <- "" // nobody is there yet
	go func() {
		for {
			c, err := front.Accept()
			if err != nil {
				return
			}
			back := <-to
			to <- back
			go pass(c, back)
		}
	}()
	ctx, stop := context.WithCancel(t.Context())
	c, over := &Certificate{}, make(chan struct{})
	go func() {
		c.Watch(ctx, front.Addr().String(), "besfort.example.com", 10*time.Millisecond, slog.New(slog.DiscardHandler))
		close(over)
	}()
	ends := func() int64 {
		if seen := c.seen.Load(); seen != nil {
			return seen.NotAfter.Unix()
		}
		return 0
	}
	for _, step := range []struct {
		back string
		want int64
	}{{"", 0}, {webServer(t, "besfort.example.com", old), old.Unix()}, {"", old.Unix()}, {webServer(t, "besfort.example.com", renewed), renewed.Unix()}} {
		<-to
		to <- step.back
		time.Sleep(100 * time.Millisecond)
		for end := time.Now().Add(10 * time.Second); ends() != step.want; time.Sleep(10 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("with %q: %d, want %d", step.back, ends(), step.want)
			}
		}
	}
	stop()
	select {
	case <-over:
	case <-time.After(10 * time.Second):
		t.Error("it goes on after the end")
	}
}

func pass(c net.Conn, to string) {
	defer func() { _ = c.Close() }()
	if to == "" {
		return
	}
	b, err := (&net.Dialer{Timeout: time.Second}).Dial("tcp", to)
	if err != nil {
		return
	}
	defer func() { _ = b.Close() }()
	go func() { _, _ = b.(*net.TCPConn).ReadFrom(c) }()
	_, _ = c.(*net.TCPConn).ReadFrom(b)
}

func TestTheStartPageSaysWhenTheCertificateEnds(t *testing.T) {
	p := newPortal(t)
	p.startRelays(t)
	bob := p.viewer(t)
	const before, after = "The certificate of this server ends on ", "The certificate of this server ended on "
	page := func() string { _, page := p.get(t, &p.alice, "/"); return page }
	if strings.Contains(page(), "The certificate of this server") {
		t.Error("without a web server in front")
	}
	c := &Certificate{}
	p.srv.WithCertificate(c)
	const day = 24 * time.Hour
	for _, one := range []struct {
		life, left time.Duration
		want       string
	}{
		{90 * day, 16 * day, ""}, {90 * day, 14 * day, before}, {90 * day, time.Hour, before}, {90 * day, -day, after},
		{45 * day, 8 * day, ""}, {45 * day, 7 * day, before}, {12 * time.Hour, 3 * time.Hour, ""}, {12 * time.Hour, time.Hour, before},
		{365 * day, 31 * day, ""}, {365 * day, 29 * day, before}, {365 * day, -day, after}, {3650 * day, 31 * day, ""}, {3650 * day, 29 * day, before},
	} {
		c.seen.Store(nil)
		if strings.Contains(page(), "The certificate of this server") {
			t.Error("before anybody said when it ends")
		}
		ends := time.Now().UTC().Add(one.left)
		c.seen.Store(&x509.Certificate{NotBefore: ends.Add(-one.life), NotAfter: ends})
		got := page()
		if one.want == "" && strings.Contains(got, "The certificate of this server") || one.want != "" && !strings.Contains(got, one.want+ends.Format("2 January 2006")+" (UTC).") {
			t.Errorf("%+v: %s", one, got)
		}
		if one.want != "" && !strings.Contains(got, `docs/problems.md#the-certificate-ends"`) {
			t.Errorf("no way to the guide: %s", got)
		}
		if _, got := p.get(t, &bob, "/"); strings.Contains(got, "The certificate of this server") {
			t.Errorf("a viewer can do nothing about it: %s", got)
		}
	}
}

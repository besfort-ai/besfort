package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// The whole app asks its web server under its own name, and an admin reads the answer. And the day from the settings on
// which the secret ends.
func TestTheAppLooksAtItsCertificate(t *testing.T) {
	cfg := twoRoles(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ends := time.Now().UTC().AddDate(0, 0, 5)
	c := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: ends.AddDate(0, 0, -90), NotAfter: ends}
	der, err := x509.CreateCertificate(rand.Reader, c, c, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	front := httptest.NewUnstartedServer(http.NotFoundHandler())
	front.Config.ErrorLog = slog.NewLogLogger(slog.DiscardHandler, slog.LevelError)
	front.TLS = &tls.Config{GetCertificate: func(asked *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if asked.ServerName != cfg.PublicURL.Hostname() {
			return nil, errors.New("no certificate for " + asked.ServerName)
		}
		return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
	}}
	front.StartTLS()
	t.Cleanup(front.Close)
	cfg.CertificateFrom = front.Listener.Addr().String()
	cfg.EntraSecretEnds = ends.Truncate(24 * time.Hour)

	base, stop := start(t, testApp(t, cfg))
	defer stop()
	waitReady(t, base, 30*time.Second)
	admin := signInAs(t, base, "Ann")
	want := "The certificate of this server ends on " + ends.Format("2 January 2006")
	secret := "The client secret for the sign-in with Microsoft ends on " + ends.Format("2 January 2006")
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if _, page := send(t, admin, "GET", base+"/", url.Values{}); strings.Contains(page, want) {
			if !strings.Contains(page, secret) {
				t.Errorf("nothing about the secret on the start page: %s", page)
			}
			return
		} else if time.Now().After(end) {
			t.Fatalf("nothing about it on the start page: %s", page)
		}
	}
}

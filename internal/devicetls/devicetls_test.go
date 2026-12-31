// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package devicetls_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/internal/connectortest"
	"github.com/besfort-ai/besfort/internal/devicetls"
	"github.com/besfort-ai/besfort/internal/devicetls/silent"
)

// A domain controller without a certificate takes the connection and ends it at once.
func TestLDAPSWithoutACertificate(t *testing.T) {
	for _, reset := range []bool{false, true} {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		go func() {
			for {
				conn, err := l.Accept()
				if err != nil {
					return
				}
				_, _ = conn.Read(make([]byte, 4096)) // the relay's first message
				if reset {
					_ = conn.(*net.TCPConn).SetLinger(0)
				}
				_ = conn.Close()
			}
		}()
		const why = "has no certificate for LDAPS yet"
		if _, _, err := devicetls.FetchPin(t.Context(), "ldaps://"+l.Addr().String()); err == nil || !strings.Contains(err.Error(), why) {
			t.Errorf("reset %v: %v", reset, err)
		}
		if _, _, err := devicetls.FetchPin(t.Context(), "https://"+l.Addr().String()); err == nil || strings.Contains(err.Error(), "LDAPS") {
			t.Errorf("another device, reset %v: %v", reset, err)
		}
	}
}

func TestErrorLDAPS(t *testing.T) {
	for want, err := range map[string]error{
		"the name dc1.example.lan is not known in the relay's network; check it, and that this computer asks a name server that knows the domain":                                                                                             &net.OpError{Op: "dial", Err: &net.DNSError{Name: "dc1.example.lan", IsNotFound: true}},
		"the name server of the relay's computer could not say where dc1.example.lan is; check that name server":                                                                                                                              &net.OpError{Op: "dial", Err: &net.DNSError{Name: "dc1.example.lan"}},
		"the connection broke off before it was encrypted. Check the port in url first: LDAPS uses 636. If it is right, the domain controller probably has no certificate for LDAPS yet: the guide for Active Directory says more, in step 2": &net.OpError{Op: "write", Err: errors.New("broken pipe")},
		"the connection to the device broke off (i/o timeout); try again, and check the device if it happens again":                                                                                                                           &net.OpError{Op: "read", Err: os.ErrDeadlineExceeded},
		"the relay can't reach 192.0.2.1:636 (refused); check that the device is on, that the address and the port are right, and that no firewall is in between": &net.OpError{
			Op: "dial", Addr: &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 636}, Err: errors.New("refused")},
		"the device did not send a valid answer; check that the address and the port are right": errors.New(`malformed "hunter2"`),
	} {
		if got := devicetls.ErrorLDAPS(err); got.Error() != want {
			t.Errorf("%v: %v, want %q", err, got, want)
		}
	}
}

func TestThumbprintOfWindows(t *testing.T) {
	const short = "A9993E364706816ABA3E25717850C26C9CD0D89D"
	for pin, want := range map[string]string{
		short: "as the thumbprint that Windows shows", strings.Repeat("ab ", 20): "as the thumbprint that Windows shows",
		short[1:]: "64 digits and letters", short + "00": "64 digits and letters", "paste it here": "64 digits and letters",
	} {
		if _, err := devicetls.ParsePin(pin); err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "besfort fingerprint") || strings.Contains(err.Error(), pin) {
			t.Errorf("%s: %v", pin, err)
		}
	}
	if _, err := devicetls.ParsePin(strings.Repeat("AB:", 31) + "AB"); err != nil {
		t.Error(err)
	}
}

func TestCertificateFileOfWindows(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	file := connectortest.CAFile(t, der) // one that only this person can change
	if err := os.WriteFile(file, der, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := devicetls.Config("", file); err == nil || !strings.Contains(err.Error(), `"certutil -encode OLD.cer NEW.pem"`) {
		t.Errorf("a file that isn't in Base-64: %v", err)
	}
}

// The admin has to see which of the two is wrong, the certificate or the clock.
func TestOutOfDate(t *testing.T) {
	at := func(year int) time.Time { return time.Date(year, 3, 4, 5, 6, 0, 0, time.Local) }
	leaf := &x509.Certificate{Raw: []byte("leaf"), NotBefore: at(2024), NotAfter: at(2025)}
	above := &x509.Certificate{Raw: []byte("above"), NotBefore: at(2024), NotAfter: at(2025)}
	for _, c := range []struct {
		year   int
		cert   *x509.Certificate
		reason x509.InvalidReason
		want   string
	}{
		{2026, leaf, x509.Expired, "expired on 2025-03-04 05:06, and the clock of the relay's computer shows 2026-03-04 05:06"},
		{2020, leaf, x509.Expired, "is not valid before 2024-03-04 05:06, and the clock of the relay's computer shows 2020-03-04 05:06"},
		{2026, above, x509.Expired, "is signed by an authority whose own certificate expired on 2025-03-04 05:06, and the clock of the relay's computer shows 2026-03-04 05:06"},
		{2024, leaf, x509.Expired, "is signed by an authority whose own certificate is out of date, and the clock of the relay's computer shows 2024-03-04 05:06"}, // as on Windows
		{2026, leaf, x509.NotAuthorizedToSign, ""},
		{2026, nil, x509.Expired, ""},
	} {
		err := &tls.CertificateVerificationError{UnverifiedCertificates: []*x509.Certificate{leaf}, Err: x509.CertificateInvalidError{Cert: c.cert, Reason: c.reason, Detail: "planted"}}
		if got, above := devicetls.OutOfDate(err, at(c.year)); got != c.want || above != strings.Contains(got, "authority") {
			t.Errorf("%d: %q, want %q", c.year, got, c.want)
		}
	}
	if got, above := devicetls.OutOfDate(errors.New("planted"), at(2026)); got != "" || above {
		t.Error(got)
	}
}

// A name server that says nothing is not a device that is too slow.
func TestSilentNameServer(t *testing.T) {
	silent.NameServer(t)
	const whole = 5 * time.Second
	c := http.Client{Timeout: whole, Transport: &http.Transport{DialContext: devicetls.Dial(whole)}}
	res, err := c.Get("https://fw.example.lan")
	if err == nil {
		res.Body.Close()
		t.Fatal("no error")
	}
	if got := devicetls.Error(err).Error(); !strings.Contains(got, "the name server of the relay's computer could not say where fw.example.lan is") {
		t.Error(got)
	}
}

// When somebody stops a question while the name is looked up, the name server is not to blame.
func TestStoppedDuringTheLookup(t *testing.T) {
	silent.NameServer(t)
	ctx, stop := context.WithCancel(t.Context())
	time.AfterFunc(30*time.Millisecond, stop)
	_, err := devicetls.Dial(time.Minute)(ctx, "tcp", "fw.example.lan:443")
	for _, got := range []error{devicetls.Error(err), devicetls.ErrorLDAPS(err)} {
		if err == nil || got != context.Canceled { //nolint:errorlint // exactly this one, with nothing around it
			t.Errorf("%v, from %v", got, err)
		}
	}
}

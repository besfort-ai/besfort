// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package devicetls checks the certificate of a device the same way for every connector, and
// says what is wrong with a connection without quoting the device.
package devicetls

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/besfort-ai/besfort/internal/secrets"
)

// Config trusts only the certificate with this SHA-256 pin, or else those of the authority in
// caFile, or else those the system trusts.
func Config(pin, caFile string) (*tls.Config, error) {
	c := &tls.Config{MinVersion: tls.VersionTLS12}
	if pin != "" {
		want, err := ParsePin(pin)
		if err != nil {
			return nil, err
		}
		// The pin replaces CA checks. Go still runs VerifyConnection, which
		// compares the leaf certificate with the pin and fails closed.
		c.InsecureSkipVerify = true //nolint:gosec // replaced by the pin check in VerifyConnection below
		c.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("no certificate from device")
			}
			got := sha256.Sum256(cs.PeerCertificates[0].Raw)
			if hex.EncodeToString(got[:]) != want {
				return &pinError{got: FormatPin(got[:])}
			}
			return nil
		}
		return c, nil
	}
	if caFile != "" {
		pemFile, err := secrets.ReadTrusted(caFile)
		if err != nil {
			return nil, unread(caFile, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemFile) {
			return nil, errors.New("ca_file holds no certificate that the relay can read: it must be in Base-64 (PEM) and begin with -----BEGIN CERTIFICATE-----. On Windows, \"certutil -encode OLD.cer NEW.pem\" makes such a file")
		}
		c.RootCAs = pool
	}
	return c, nil
}

// shownFile is a blank and the path when it looks like the file of a certificate, and nothing otherwise.
func shownFile(path string) string {
	// An address is no path. The config has made ":/" of its "://" already.
	address := strings.Contains(path, "@") || strings.LastIndex(path, ":") > 1 // the one of C:\ is at 1
	if !address && slices.Contains([]string{".pem", ".crt", ".cer", ".der"}, strings.ToLower(filepath.Ext(path))) {
		return " " + path
	}
	return ""
}

// shownHost is a host that the network doesn't know, and other when that is hardly one: its last part is a long word.
func shownHost(name, other string) string {
	last := strings.TrimSuffix(name, ".")
	last = last[strings.LastIndex(last, ".")+1:]
	if len(last) > 15 { // a name of Windows has at most 15, and hardly any domain ends in more
		return other
	}
	return name
}

var errUnread = errors.New("the relay can't read this file")

// unread says why a ca_file can't be read, in the words of the system. It names the path only when shownFile does.
func unread(caFile string, err error) error {
	if errors.Is(err, secrets.ErrForeign) {
		return fmt.Errorf("ca_file%s: %w, so the relay does not use it. That also goes for a file that your own account can change, because the service doesn't know you. Check what is in it. Then, in a terminal opened with \"Run as administrator\", copy it into %%ProgramData%%\\Besfort\\relay under a new name, and put the new path into ca_file", shownFile(caFile), secrets.ErrForeign)
	}
	return fmt.Errorf("read ca_file: %w", CertificateFile(caFile, err))
}

// CertificateFile is err, which came from reading the file of a certificate. The path is in it only when it looks like one.
func CertificateFile(path string, err error) error {
	if err == nil || shownFile(path) != "" {
		return err
	}
	if errors.Is(err, secrets.ErrForeign) {
		return secrets.ErrForeign
	}
	var system syscall.Errno
	if errors.As(err, &system) {
		return system
	}
	return errUnread
}

// pinError says that the device showed another certificate than the pinned one.
type pinError struct{ got string }

func (e *pinError) Error() string {
	return fmt.Sprintf("certificate does not match the pinned SHA-256 (got %s), so the relay did not sign in; somebody else can be at this address: compare it with the certificate on the device itself before you change pin_sha256", e.got)
}

const sha1Size = 20 // bytes of the shorter fingerprint that Windows and others show

// ParsePin normalises a SHA-256 pin written as hex, with or without colons.
func ParsePin(s string) (string, error) {
	p := strings.ToLower(strings.NewReplacer(":", "", " ", "").Replace(s))
	b, err := hex.DecodeString(p)
	if err == nil && len(b) == sha1Size {
		return "", errors.New("pin_sha256 has 40 digits and letters, as the thumbprint that Windows shows. The relay needs the longer fingerprint: \"besfort fingerprint\" with the address shows it")
	}
	if err != nil || len(b) != sha256.Size {
		return "", errors.New("pin_sha256 must be the fingerprint of the certificate, 64 digits and letters from A to F: \"besfort fingerprint\" with the address shows it")
	}
	return p, nil
}

// FormatPin prints a SHA-256 sum as colon-separated uppercase hex, the way
// browsers and FortiOS show certificate fingerprints.
func FormatPin(sum []byte) string {
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = strings.ToUpper(hex.EncodeToString([]byte{b}))
	}
	return strings.Join(parts, ":")
}

var ports = map[string]string{"https": "443", "ldaps": "636"}

// FetchPin connects to a TLS server and returns the SHA-256 of its leaf
// certificate, for the admin to compare with the device itself before pinning.
func FetchPin(ctx context.Context, rawURL string) (string, *x509.Certificate, error) {
	u, err := url.Parse(rawURL)
	if err != nil || ports[u.Scheme] == "" || u.Host == "" {
		return "", nil, errors.New("url must look like https://host[:port] or ldaps://host[:port]")
	}
	host := u.Host
	if u.Port() == "" {
		host = net.JoinHostPort(u.Hostname(), ports[u.Scheme])
	}
	d := tls.Dialer{Config: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}} //nolint:gosec // only reads the certificate to show its fingerprint
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, err := d.DialContext(ctx, "tcp", host)
	if err != nil && u.Scheme == "ldaps" {
		return "", nil, ErrorLDAPS(err)
	}
	if err != nil {
		return "", nil, Error(err)
	}
	defer conn.Close()
	certs := conn.(*tls.Conn).ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return "", nil, errors.New("server sent no certificate")
	}
	sum := sha256.Sum256(certs[0].Raw)
	return FormatPin(sum[:]), certs[0], nil
}

// errBrokenAnswer stands for errors in which Go quotes what the device sent.
var (
	errBrokenAnswer      = errors.New("the device did not send a valid answer; check that the address and the port are right")
	errBrokenCertificate = errors.New("the device's certificate is broken and can't be read; install a new one on the device")
)

// helped is an error with a text that tells the admin what to do.
type helped struct {
	text string
	error
}

func (e helped) Error() string { return e.text }
func (e helped) Unwrap() error { return e.error }

// Error tells the admin what to fix when a device can't be reached. An error that can quote
// pieces of the device's answer or certificate gets a fixed text instead. known names errors of the connector itself, which it returns as they are.
func Error(err error, known ...error) error {
	if errors.Is(err, context.Canceled) { // somebody stopped it, and nothing is wrong with the device
		return context.Canceled
	}
	// Do not echo the URL with a query that might one day hold secrets.
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	var network *net.OpError
	var lookup *net.DNSError
	var slow net.Error
	var pin *pinError
	var certificate *tls.CertificateVerificationError
	if errors.As(err, &certificate) {
		return certificateError(certificate)
	}
	if errors.As(err, &lookup) {
		if lookup.IsNotFound {
			return helped{fmt.Sprintf("the name %s is not known in the relay's network; check the address, or use the IP address", shownHost(lookup.Name, "in the address")), lookup}
		}
		return helped{fmt.Sprintf("the name server of the relay's computer could not say where %s is; check that name server, or use the IP address", shownHost(lookup.Name, "this name")), lookup}
	}
	if errors.As(err, &network) {
		if network.Op == "dial" && network.Addr == nil {
			return helped{fmt.Sprintf("the address in the settings can't be used (%v); check the address and the port", network.Err), network}
		}
		if network.Op == "remote error" { // Go's name for an alert of the other side, with a fixed text
			return helped{fmt.Sprintf("the device refused the encrypted connection (%v); check the TLS settings of the device: the relay needs TLS 1.2 or newer and has no client certificate", network.Err), network}
		}
		if network.Op == "dial" {
			return helped{fmt.Sprintf("the relay can't reach %s (%v); check that the device is on, that the address and the port are right, and that no firewall is in between", network.Addr, network.Err), network}
		}
		return helped{fmt.Sprintf("the connection to the device broke off (%v); try again, and check the device if it happens again", network.Err), network}
	}
	// Go can put a piece of the answer into its timeout error, so this one is ours.
	if errors.As(err, &slow) && slow.Timeout() {
		return timeoutError{}
	}
	if errors.As(err, &pin) {
		return pin
	}
	for _, k := range known {
		if errors.Is(err, k) {
			return k
		}
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return errBrokeOff
	}
	if errors.Is(err, http.ErrSchemeMismatch) {
		return errNoHTTPS
	}
	// Go has no type for this one, and its text can quote the certificate.
	if strings.HasPrefix(err.Error(), "tls: failed to parse certificate") {
		return errBrokenCertificate
	}
	return errBrokenAnswer
}

// ErrorLDAPS is [Error] for a domain controller to which the connection didn't come about.
func ErrorLDAPS(err error) error {
	var lookup *net.DNSError
	var network *net.OpError
	switch {
	case errors.Is(err, context.Canceled):
		return context.Canceled
	// The IP address would not help with a name, because the certificate is made for the name.
	case errors.As(err, &lookup) && lookup.IsNotFound:
		return helped{fmt.Sprintf("the name %s is not known in the relay's network; check it, and that this computer asks a name server that knows the domain", shownHost(lookup.Name, "in the address")), lookup}
	case lookup != nil:
		return helped{fmt.Sprintf("the name server of the relay's computer could not say where %s is; check that name server", shownHost(lookup.Name, "this name")), lookup}
	case errors.Is(err, io.EOF), errors.As(err, &network) && (network.Op == "read" || network.Op == "write") && !network.Timeout():
		return helped{"the connection broke off before it was encrypted. Check the port in url first: LDAPS uses 636. If it is right, the domain controller probably has no certificate for LDAPS yet: the guide for Active Directory says more, in step 2", err}
	}
	return Error(err)
}

var (
	errBrokeOff = errors.New("the device ended the connection before its answer was complete; try again, and check the device if it happens again")
	errNoHTTPS  = errors.New("there is no HTTPS at this address; check the port")
)

// timeoutError is a net.Error for a device that is too slow.
type timeoutError struct{}

func (timeoutError) Error() string {
	return "the device did not answer in time; try again, and check the device if it happens again"
}
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }

// Dial is for a transport whose questions have this much time as a whole. A connection gets a bit less.
// Otherwise a name server that says nothing would look like a device that is too slow.
func Dial(whole time.Duration) func(ctx context.Context, network, address string) (net.Conn, error) {
	return (&net.Dialer{Timeout: forConnection(whole)}).DialContext
}

func forConnection(whole time.Duration) time.Duration { return min(10*time.Second, whole/10*9) }

// OutOfDate says in which direction a certificate is out of date, and what the clock of the relay's computer
// shows. It is empty for every other error. now is the time at which the certificate was looked at.
// above says that it is the certificate of an authority and not the one of the other end.
func OutOfDate(err error, now time.Time) (text string, above bool) {
	var invalid x509.CertificateInvalidError
	if !errors.As(err, &invalid) || invalid.Reason != x509.Expired || invalid.Cert == nil {
		return "", false
	}
	const minutes = "2006-01-02 15:04"
	var chain *tls.CertificateVerificationError
	if errors.As(err, &chain) && len(chain.UnverifiedCertificates) > 0 {
		above = !chain.UnverifiedCertificates[0].Equal(invalid.Cert)
	}
	switch c := invalid.Cert; {
	case now.Before(c.NotBefore):
		text = "is not valid before " + c.NotBefore.Local().Format(minutes)
	case now.After(c.NotAfter):
		text = "expired on " + c.NotAfter.Local().Format(minutes)
	default:
		// Windows and macOS name the certificate of the other end, also when only an authority is out of date.
		text, above = "is out of date", true
	}
	if above {
		text = "is signed by an authority whose own certificate " + text
	}
	return text + ", and the clock of the relay's computer shows " + now.Local().Format(minutes), above
}

// certificateError says why a certificate is refused. It quotes nothing of it but a date:
// at this point nobody knows who sent it.
func certificateError(err error) error {
	var name x509.HostnameError
	var authority x509.UnknownAuthorityError
	switch old, above := OutOfDate(err, time.Now()); {
	case above:
		return fmt.Errorf("the device's certificate %s. If the clock is wrong, set it. If not, the authority needs a new certificate, and ca_file has to hold that one", old)
	case old != "":
		return fmt.Errorf("the device's certificate %s. If the clock is wrong, set it. If not, the device needs a new certificate", old)
	case errors.As(err, &name):
		return fmt.Errorf("the device's certificate is not made for %s; use an address it is made for, or set pin_sha256", name.Host)
	case errors.As(err, &authority):
		return errors.New("the device's certificate is not signed by an authority this relay trusts; set ca_file or pin_sha256")
	}
	return errors.New("the device's certificate is refused; check it on the device, or set pin_sha256")
}

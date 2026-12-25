package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/besfort-ai/besfort/web/views"
)

// Admins hear it when only a sixth of its life is left, and at most 30 days before. The web server renews its own when a
// third is left, be that 90 days or 12 hours. So with 15 days of 90, something is in the way.
const (
	lastPart  = 6
	atMostFor = 30 * 24 * time.Hour
)

// Certificate knows until when the certificate of the web server in front is good.
type Certificate struct {
	seen atomic.Pointer[x509.Certificate] // nil while nobody knows
}

// Watch asks the web server at from for the certificate of name, now and then every so often until ctx ends.
func (c *Certificate) Watch(ctx context.Context, from, name string, every time.Duration, log *slog.Logger) {
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		if seen, err := certificateOf(ctx, from, name); err == nil {
			c.seen.Store(seen)
		} else if ctx.Err() == nil {
			// The web server starts after the app, so the first try is often too early.
			log.InfoContext(ctx, "the certificate could not be looked at", "from", from, "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// certificateOf returns the certificate that a web server shows. It is about the dates only, so one that is over or that
// this program doesn't trust counts too. Nothing is sent there.
func certificateOf(ctx context.Context, from, name string) (*x509.Certificate, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	d := tls.Dialer{Config: &tls.Config{ServerName: name, MinVersion: tls.VersionTLS12}}
	conn, err := d.DialContext(ctx, "tcp", from)
	var refused *tls.CertificateVerificationError
	if errors.As(err, &refused) && len(refused.UnverifiedCertificates) > 0 {
		return refused.UnverifiedCertificates[0], nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	return conn.(*tls.Conn).ConnectionState().PeerCertificates[0], nil
}

// WithCertificate lets the start page tell admins when the certificate ends soon. Call it before Handler.
func (s *Server) WithCertificate(c *Certificate) *Server {
	s.certificate = c
	return s
}

// certificateLook is what an admin sees shortly before the certificate ends, or nil.
func (s *Server) certificateLook(now time.Time) *views.Look {
	if s.certificate == nil {
		return nil
	}
	c := s.certificate.seen.Load()
	if c == nil {
		return nil
	}
	if c.NotAfter.Sub(now) > min(c.NotAfter.Sub(c.NotBefore)/lastPart, atMostFor) {
		return nil
	}
	return views.CertificateEnds(c.NotAfter, now)
}

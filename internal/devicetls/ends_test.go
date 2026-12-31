// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package devicetls_test

import (
	"crypto/tls"
	"crypto/x509"
	"strings"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/internal/devicetls"
)

func TestWhenACertificateEnds(t *testing.T) {
	const day = 24 * time.Hour
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		left       time.Duration
		ends, note string
	}{
		{31 * day, "2027-01-26", ""},
		{30*day + time.Second, "2027-01-25", ""},
		{30 * day, "2027-01-25", "The certificate of the device ends on 2027-01-25, in 30 days."},
		{2*day - time.Second, "2026-12-28", "The certificate of the device ends on 2026-12-28, in 1 day."},
		{time.Hour, "2026-12-26", "The certificate of the device ends on 2026-12-26, in 0 days."},
		{-time.Second, "2026-12-26", "The certificate of the device ended on 2026-12-26."},
		{-400 * day, "2025-11-21", "The certificate of the device ended on 2025-11-21."},
	} {
		for pinned, more := range map[bool]string{true: "put that one into pin_sha256", false: "needs a new one"} {
			shown := &devicetls.Shown{}
			if got := shown.Certificate(now, pinned); got != (devicetls.Certificate{}) {
				t.Errorf("before the first connection: %+v", got)
			}
			zone := time.FixedZone("far", 14*60*60) // the day is the one in UTC, wherever the relay runs
			shown.Saw(&tls.ConnectionState{HandshakeComplete: true, PeerCertificates: []*x509.Certificate{{NotAfter: now.Add(c.left).In(zone)}, {NotAfter: now}}})
			got := shown.Certificate(now, pinned)
			if got.CertificateEnds != c.ends || !strings.HasPrefix(got.CertificateNote, c.note) || (c.note == "") != (got.CertificateNote == "") || c.note != "" && !strings.Contains(got.CertificateNote, more) {
				t.Errorf("%s, pinned %v: %+v", c.left, pinned, got)
			}
		}
	}
}

// One for 90 days is mostly renewed when 30 are left, so a note then would come each time.
func TestShortCertificate(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		whole, left int
		note        bool
	}{{90, 30, false}, {90, 23, false}, {90, 22, true}, {8, 3, false}, {8, 2, true}, {365, 31, false}, {365, 30, true}, {365, -30, true}, {-400, -30, true}, {-400, 5, true}} {
		shown := &devicetls.Shown{}
		end := now.AddDate(0, 0, c.left)
		shown.Saw(&tls.ConnectionState{HandshakeComplete: true, PeerCertificates: []*x509.Certificate{{NotBefore: end.AddDate(0, 0, -c.whole), NotAfter: end}}})
		if got := shown.Certificate(now, true); (got.CertificateNote != "") != c.note || got.CertificateEnds == "" {
			t.Errorf("%d of %d days left: %+v", c.left, c.whole, got)
		}
	}
}

// A server can show a certificate whose key it doesn't have. The handshake fails then, and the date of it must not count.
func TestOnlyAConnectionCounts(t *testing.T) {
	shown := &devicetls.Shown{}
	state := func(year int, done bool) *tls.ConnectionState {
		return &tls.ConnectionState{HandshakeComplete: done, PeerCertificates: []*x509.Certificate{{NotAfter: time.Date(year, 1, 1, 0, 0, 0, 0, time.UTC)}}}
	}
	for i, c := range []struct {
		state *tls.ConnectionState
		want  string
	}{{state(2030, false), ""}, {state(2031, true), "2031-01-01"}, {state(2032, false), "2031-01-01"}, {nil, "2031-01-01"}, {&tls.ConnectionState{HandshakeComplete: true}, "2031-01-01"}, {state(2033, true), "2033-01-01"}} {
		shown.Saw(c.state)
		if got := shown.Certificate(time.Now(), true); got.CertificateEnds != c.want {
			t.Errorf("%d: %+v, want %q", i, got, c.want)
		}
	}
	devicetls.Saw(t.Context(), state(2034, true)) // nobody looks
	ctx, one := devicetls.Look(t.Context())
	_, other := devicetls.Look(ctx)
	devicetls.Saw(ctx, state(2035, true))
	if got := one.Certificate(time.Now(), false); got.CertificateEnds != "2035-01-01" || other.Certificate(time.Now(), false) != (devicetls.Certificate{}) {
		t.Errorf("each question has its own: %+v", got)
	}
}

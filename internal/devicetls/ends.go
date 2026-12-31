// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package devicetls

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/besfort-ai/besfort/pkg/sdk"
)

// soon is how long before the end of a certificate the relay says so: 30 days, and less for one that is made for a short
// time. Many programs renew such a one when a third of its time is left, so a quarter means that this did not happen.
func soon(c *x509.Certificate) time.Duration {
	const most = 30 * 24 * time.Hour
	if whole := c.NotAfter.Sub(c.NotBefore); whole > 0 { // some begin after their end
		return min(most, whole/4)
	}
	return most
}

// ForTools is what the description of a tool says about these two fields.
const ForTools = "certificate_ends is the last day of the certificate that the device showed, in UTC. When certificate_note is there, tell the user."

// Certificate is what an answer says about the certificate that the device showed.
type Certificate struct {
	CertificateEnds string `json:"certificate_ends,omitempty"` // the day in UTC
	CertificateNote string `json:"certificate_note,omitempty"`
}

// Shown is the certificate of the last connection that somebody looked at. Several devices can stand behind one address, each
// with its own, so it belongs to one question and never to all of them.
type Shown struct {
	last atomic.Pointer[x509.Certificate]
}

type lookKey struct{}

// Look lets [Saw] put the certificate of each answer to a question with this context into shown.
func Look(ctx context.Context) (_ context.Context, shown *Shown) {
	shown = &Shown{}
	return context.WithValue(ctx, lookKey{}, shown), shown
}

// Saw is for the connection of an answer. When nobody looks, it does nothing.
func Saw(ctx context.Context, state *tls.ConnectionState) {
	if s, ok := ctx.Value(lookKey{}).(*Shown); ok {
		s.Saw(state)
	}
}

// Saw remembers the certificate of a connection. Only one whose handshake is over counts: before that, nobody knows whether
// the other side has the key of the certificate that it showed.
func (s *Shown) Saw(state *tls.ConnectionState) {
	if state != nil && state.HandshakeComplete && len(state.PeerCertificates) > 0 {
		s.last.Store(state.PeerCertificates[0])
	}
}

// Certificate says when it ends, with a note when that is soon. It is empty without a connection. pinned means that the relay
// knows the device by its fingerprint.
func (s *Shown) Certificate(now time.Time, pinned bool) Certificate {
	if s.last.Load() == nil {
		return Certificate{}
	}
	c := s.last.Load()
	out := Certificate{CertificateEnds: c.NotAfter.UTC().Format(time.DateOnly)}
	left := c.NotAfter.Sub(now)
	switch days := int(left / (24 * time.Hour)); {
	case left < 0:
		out.CertificateNote = fmt.Sprintf("The certificate of the device ended on %s.", out.CertificateEnds)
		if pinned {
			out.CertificateNote += " The relay knows it by its fingerprint and still connects, but other programs may not." + newPin
		} else {
			out.CertificateNote += " The relay no longer connects with it, so the device needs a new one."
		}
		return out
	case left > soon(c):
		return out
	case days == 1:
		out.CertificateNote = fmt.Sprintf("The certificate of the device ends on %s, in 1 day.", out.CertificateEnds)
	default:
		out.CertificateNote = fmt.Sprintf("The certificate of the device ends on %s, in %d days.", out.CertificateEnds, days)
	}
	if pinned {
		out.CertificateNote += " The relay knows it by its fingerprint and still connects afterwards, but other programs may not." + newPin
	} else {
		out.CertificateNote += " Once it has ended, the relay no longer connects, so the device needs a new one before."
	}
	return out
}

// End is the same for the list of all devices.
func (c Certificate) End() sdk.End { return sdk.End{Day: c.CertificateEnds, Note: c.CertificateNote} }

const newPin = " A new certificate has another fingerprint: then put that one into pin_sha256."

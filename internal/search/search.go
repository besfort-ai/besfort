// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package search looks for devices in a range of private addresses that an administrator typed in. It reads only what a
// device says by itself: its certificate, the first line of SSH, and its SNMPv3 id. It signs in nowhere and tries no
// password, no community and no page.
package search

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/besfort-ai/besfort/internal/snmp"
)

// Most is how many addresses one search has.
const Most = 4096

// Range reads a range such as 192.168.1.0/24. It takes only private IPv4 addresses.
func Range(text string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(text)
	if err != nil {
		return netip.Prefix{}, errors.New("a range looks like 192.168.1.0/24")
	}
	p = p.Masked()
	switch {
	case !p.Addr().Is4() || !private(p):
		return netip.Prefix{}, errors.New("the relay searches only private IPv4 addresses: inside 10.0.0.0/8, 172.16.0.0/12 or 192.168.0.0/16")
	case p.Bits() < 20:
		return netip.Prefix{}, fmt.Errorf("this range is too large: at most %d addresses at once, so /20 or smaller", Most)
	}
	return p, nil
}

func private(p netip.Prefix) bool {
	for _, all := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"} {
		if in := netip.MustParsePrefix(all); p.Bits() >= in.Bits() && in.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

// addresses are those that a device can have: not the first and the last one, which mean the whole network.
func addresses(p netip.Prefix) (all []netip.Addr) {
	for a := p.Addr(); p.Contains(a); a = a.Next() {
		all = append(all, a)
	}
	if len(all) > 2 {
		all = all[1 : len(all)-1]
	}
	return all
}

// Count is how many addresses a search of this range asks.
func Count(p netip.Prefix) int { return len(addresses(p)) }

// State is what the relay can do with a device.
type State string

// The three states.
const (
	Recognized    State = "Full support"
	General       State = "General support"
	NotRecognized State = "Not recognized"
)

// Found is a device that answered.
type Found struct {
	Address netip.Addr
	State   State
	What    string // maker and kind in our own words, or empty
	Says    string // the name in its certificate. It comes from the device, so clean it before you show it
	Guide   string // the file in docs for the next step, or empty
}

// Search is one search. The zero value of the ports means the usual ones.
type Search struct {
	HTTPS, SSH, SNMP []string
	Wait             time.Duration // for one answer
	Pause            time.Duration // between two addresses
}

// Usual is slow on purpose: about 20 addresses a second, and 4 questions for each.
var Usual = Search{HTTPS: []string{"443", "8443"}, SSH: []string{"22"}, SNMP: []string{"161"}, Wait: 2 * time.Second, Pause: 50 * time.Millisecond}

// Run looks at every address of the range, and returns what answered in the order of the addresses.
func (s Search) Run(ctx context.Context, p netip.Prefix) ([]Found, error) {
	var (
		mu    sync.Mutex
		found []Found
		wg    sync.WaitGroup
	)
	next := time.NewTicker(s.Pause)
	defer next.Stop()
	for _, a := range addresses(p) {
		select {
		case <-ctx.Done():
		case <-next.C:
			wg.Go(func() {
				if f, ok := s.look(ctx, a); ok {
					mu.Lock()
					defer mu.Unlock()
					found = append(found, f)
				}
			})
		}
	}
	wg.Wait()
	slices.SortFunc(found, func(a, b Found) int { return a.Address.Compare(b.Address) })
	return found, ctx.Err()
}

// heard is what an address says by itself.
type heard struct {
	certificates []*x509.Certificate
	greeting     string // of SSH
	maker        uint32
	snmp         bool
}

func (s Search) look(ctx context.Context, a netip.Addr) (Found, bool) {
	var h heard
	answers := false
	for _, port := range s.HTTPS {
		cert, open := s.certificate(ctx, net.JoinHostPort(a.String(), port))
		answers = answers || open
		if cert != nil {
			h.certificates = append(h.certificates, cert)
		}
	}
	for _, port := range s.SSH {
		text, open := s.greeting(ctx, net.JoinHostPort(a.String(), port))
		answers = answers || open
		h.greeting += text
	}
	for _, port := range s.SNMP {
		if maker, ok := snmp.AskMaker(ctx, net.JoinHostPort(a.String(), port), s.Wait); ok {
			h.maker, h.snmp, answers = maker, true, true
		}
	}
	if !answers {
		return Found{}, false
	}
	f := h.judge()
	f.Address = a
	return f, true
}

func (s Search) dial(ctx context.Context, address string) net.Conn {
	conn, err := (&net.Dialer{Timeout: s.Wait}).DialContext(ctx, "tcp", address)
	if err != nil {
		return nil
	}
	_ = conn.SetDeadline(time.Now().Add(s.Wait))
	return conn
}

// certificate reads the certificate and hangs up. Nothing is asked over the connection.
func (s Search) certificate(ctx context.Context, address string) (cert *x509.Certificate, open bool) {
	conn := s.dial(ctx, address)
	if conn == nil {
		return nil, false
	}
	defer func() { _ = conn.Close() }()
	t := tls.Client(conn, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}) //nolint:gosec // only reads the certificate, and sends nothing afterwards
	if t.HandshakeContext(ctx) != nil || len(t.ConnectionState().PeerCertificates) == 0 {
		return nil, true
	}
	return t.ConnectionState().PeerCertificates[0], true
}

// greeting reads the first line that an SSH server sends, and says nothing to it.
func (s Search) greeting(ctx context.Context, address string) (text string, open bool) {
	conn := s.dial(ctx, address)
	if conn == nil {
		return "", false
	}
	defer func() { _ = conn.Close() }()
	line, _ := bufio.NewReader(io.LimitReader(conn, 255)).ReadString('\n') // RFC 4253, section 4.2
	if !strings.HasPrefix(line, "SSH-") {
		return "", true
	}
	return line, true
}

// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package link

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/besfort-ai/besfort/internal/devicetls"
)

// Network says how a relay reaches the server.
type Network struct {
	// Proxy is the company proxy. Nil takes HTTPS_PROXY and NO_PROXY from the environment.
	Proxy *url.URL
	// RootCAs replaces the certificate authorities of the computer, for a company's own one.
	RootCAs *x509.CertPool
}

func (n Network) client() *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			Proxy:               n.proxy,
			DialContext:         devicetls.Dial(normal.first),
			TLSClientConfig:     &tls.Config{RootCAs: n.RootCAs, MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout: 10 * time.Second,
			DisableKeepAlives:   true,
			OnProxyConnectResponse: func(_ context.Context, _ *url.URL, _ *http.Request, res *http.Response) error {
				if res.StatusCode != http.StatusOK {
					return proxyNo(res.StatusCode)
				}
				return nil
			},
		},
		// A redirect could lead the code or the relay to another server.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// errProxyAddress quotes nothing, because the address can hold a password.
var errProxyAddress = errors.New("HTTPS_PROXY is not written as http://NAME:PASSWORD@proxy.example.com:8080. In NAME and PASSWORD, everything but the letters a to z, digits and - . _ ~ has to be written with %, for example %40 for @")

// proxy returns the way to the server, nil for the direct one.
func (n Network) proxy(r *http.Request) (*url.URL, error) {
	proxy := n.Proxy
	if proxy == nil {
		var err error
		if proxy, err = http.ProxyFromEnvironment(r); err != nil {
			return nil, errProxyAddress
		}
	}
	if proxy == nil || r.URL.Scheme != "https" { // a server on this computer, and the code would be readable
		return nil, nil
	}
	// With a ? or / in the password, the name would count as the computer to ask, and the rest as a path.
	if proxy.Host == "" || strings.Contains(proxy.Path+proxy.RawQuery+proxy.Fragment, "@") {
		return nil, errProxyAddress
	}
	return proxy, nil
}

// unreadable says whether HTTPS_PROXY holds something that Go passes over without a word.
func unreadable() bool {
	value := os.Getenv("HTTPS_PROXY")
	if value == "" {
		value = os.Getenv("https_proxy")
	}
	_, err := url.Parse(value)
	_, short := url.Parse("http://" + value)
	return err != nil && short != nil
}

// proxyNo is the status with which a proxy refused the way to the server. Its text could say anything.
type proxyNo int

func (status proxyNo) Error() string {
	switch status {
	case http.StatusProxyAuthRequired:
		return "the proxy wants a sign-in, and HTTPS_PROXY has none or a wrong one"
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return fmt.Sprintf("the proxy did not reach the server either (status %d): look whether the server runs and whether its address is right", int(status))
	}
	return fmt.Sprintf("the proxy does not let the relay through to the server (status %d): the server's address has to be allowed there", int(status))
}

// problem has a text of our own. The error behind it can quote what somebody on the way sent, or a
// piece of the password in HTTPS_PROXY. It is there for errors.As, never to be shown.
type problem struct {
	text   string
	behind error
}

func (p problem) Error() string { return p.text }
func (p problem) Unwrap() error { return p.behind }

// notReached says why there is no connection to the server at address, and names the proxy when it is
// the one.
func (n Network) notReached(address string, err error) error {
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	why := reason(err)
	var viaProxy bool
	if u, bad := url.Parse(address); bad == nil {
		proxy, bad := n.proxy(&http.Request{URL: u})
		viaProxy = proxy != nil && bad == nil
	}
	var no proxyNo
	op, dialed := errors.AsType[*net.OpError](err)
	switch {
	case errors.Is(err, errProxyAddress):
		why = errProxyAddress.Error()
	case errors.As(err, &no):
		why = no.Error()
	case dialed && op.Op == "proxyconnect":
		why = "no connection to the proxy in HTTPS_PROXY: " + reason(op.Err)
	case viaProxy && slow(err):
		why = "neither the server nor the proxy in HTTPS_PROXY answered in time"
	case n.Proxy == nil && unreadable():
		why += ". The relay used no proxy, because " + errProxyAddress.Error()
	}
	return problem{"the server cannot be reached: " + why, err}
}

func slow(err error) bool {
	timeout, ok := errors.AsType[net.Error](err)
	return ok && timeout.Timeout() || errors.Is(err, context.DeadlineExceeded)
}

// reason has its own words for every kind of error, because Go's can quote the other end.
func reason(err error) string {
	var unknown x509.UnknownAuthorityError
	var other x509.HostnameError
	var invalid x509.CertificateInvalidError
	var certificate *tls.CertificateVerificationError
	var lookup *net.DNSError
	var network *net.OpError
	var system syscall.Errno
	switch old, _ := devicetls.OutOfDate(err, time.Now()); {
	case errors.As(err, &unknown):
		return "certificate signed by unknown authority" + issuer(unknown.Cert)
	case errors.As(err, &other):
		return "the certificate is made for another name than " + other.Host
	case old != "":
		return "its certificate " + old
	case errors.As(err, &certificate), errors.As(err, &invalid):
		return "the certificate is not valid"
	case errors.As(err, &lookup) && lookup.IsNotFound:
		return "its name is not known in this network (DNS)"
	case errors.As(err, &lookup):
		return "this computer could not look up its name (DNS). Look at the name server that is set here"
	case slow(err):
		return "it did not answer in time"
	case errors.As(err, &network) && network.Op == "remote error":
		return "the other end refused the encrypted connection"
	case ended(err):
		return errCut.Error()
	case errors.As(err, &system):
		return system.Error() // a text of this computer
	case errors.Is(err, http.ErrSchemeMismatch), errors.As(err, new(tls.RecordHeaderError)):
		return "there is no HTTPS at this address"
	}
	return "the answer is not one of a Besfort server"
}

// issuer says who made a certificate that nobody here knows. So people see whether it is their own
// authority, a company proxy, or somebody else. The name comes from outside and proves nothing.
func issuer(cert *x509.Certificate) string {
	if cert == nil {
		return ""
	}
	return fmt.Sprintf(". The certificate names %q as its authority", cut(cert.Issuer.String()))
}

// errCut is a connection that is over without a farewell.
var errCut = errors.New("the other end stopped, or something on the way cut the connection")

func ended(err error) bool {
	// Go has no name for a connection that is cut before the first request went out, only this text.
	if u, ok := errors.AsType[*url.Error](err); ok && u.Err != nil && u.Err.Error() == "http: server closed idle connection" {
		return true
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) {
		return true
	}
	// A reset has another number on each system.
	network, ok := errors.AsType[*net.OpError](err)
	return ok && (network.Op == "read" || network.Op == "write") && !network.Timeout()
}

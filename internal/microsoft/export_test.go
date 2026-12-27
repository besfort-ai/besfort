// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package microsoft

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

func (c *Client[R]) transport() *http.Transport {
	return c.http.Transport.(gate).next.(*http.Transport)
}

// SwapForTest connects the client with a simulation on this computer. The relay still asks for Microsoft's hosts, and a
// connection to anywhere else fails. Without tlsConfig, the client checks certificates as it always does.
func (c *Client[R]) SwapForTest(simulation string, tlsConfig *tls.Config) {
	if !strings.HasPrefix(simulation, "127.0.0.1:") {
		panic("a simulation is on this computer")
	}
	if tlsConfig != nil {
		c.transport().TLSClientConfig = tlsConfig
	}
	c.transport().DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != signInHost+":443" && address != c.service.Host+":443" {
			return nil, errors.New("a test wants to go to " + address)
		}
		return (&net.Dialer{}).DialContext(ctx, network, simulation)
	}
}

// AllowForTest puts one more address on the list of those that the relay may read. It returns how many there were.
func (c *Client[R]) AllowForTest(path, query string) int {
	g := c.http.Transport.(gate)
	g.reads = append(slices.Clone(g.reads), Address{Path: regexp.MustCompile(path), Query: regexp.MustCompile(query)})
	c.http.Transport = g
	return len(g.reads) - 1
}

// GetForTest reads an address the way a tool does.
func (c *Client[R]) GetForTest(ctx context.Context, path string, query url.Values, into any) error {
	_, _, err := c.Get(ctx, path, query, maxAnswer, into)
	return err
}

// SignInForTest signs in when that is necessary.
func (c *Client[R]) SignInForTest(ctx context.Context) error {
	_, err := c.SignedIn(ctx, nil)
	return err
}

// SendForTest sends any request through the client's own transport.
func (c *Client[R]) SendForTest(req *http.Request) error {
	_, err := c.http.Do(req)
	return err
}

// AssertionForTest is a signed text as the relay sends it.
func (c *Client[R]) AssertionForTest() string { text, _ := c.assertion(c.now()); return text }

// WaysForTest says whether something could send the token to a proxy, and how the relay checks certificates.
func (c *Client[R]) WaysForTest() (proxy bool, check *tls.Config) {
	return c.transport().Proxy != nil, c.transport().TLSClientConfig
}

func (c *Client[R]) SetNowForTest(now func() time.Time) { c.now = now }

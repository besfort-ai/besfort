// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package entra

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

func (c *Client) transport() *http.Transport { return c.http.Transport.(gate).next.(*http.Transport) }

// SwapForTest connects the client with a simulation on this computer. The relay still asks for Microsoft's hosts, and a
// connection to anywhere else fails. Without tlsConfig, the client checks certificates as it always does.
func (c *Client) SwapForTest(simulation string, tlsConfig *tls.Config) {
	if !strings.HasPrefix(simulation, "127.0.0.1:") {
		panic("a simulation is on this computer")
	}
	if tlsConfig != nil {
		c.transport().TLSClientConfig = tlsConfig
	}
	c.transport().DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != signInHost+":443" && address != readHost+":443" {
			return nil, errors.New("a test wants to go to " + address)
		}
		return (&net.Dialer{}).DialContext(ctx, network, simulation)
	}
}

// AllowForTest puts one more address on the list of those that the relay may read. It returns how many there were.
func (c *Client) AllowForTest(path, query string) int {
	g := c.http.Transport.(gate)
	g.reads = append(slices.Clone(g.reads), address{regexp.MustCompile(path), regexp.MustCompile(query), false})
	c.http.Transport = g
	return len(g.reads) - 1
}

// GetForTest reads an address the way a tool does.
func (c *Client) GetForTest(ctx context.Context, path string, query url.Values, into any) error {
	_, _, err := c.get(ctx, path, query, maxAnswer, into)
	return err
}

// NoteForTest reads an address and returns what the answer has to say about the rights.
func (c *Client) NoteForTest(ctx context.Context, path string) (string, error) {
	_, s, err := c.get(ctx, path, nil, maxAnswer, &struct{}{})
	if err != nil {
		return "", err
	}
	return c.about(s).RightsNote, nil
}

// SignInForTest signs in when that is necessary.
func (c *Client) SignInForTest(ctx context.Context) error { _, err := c.signedIn(ctx, nil); return err }

// SendForTest sends any request through the client's own transport.
func (c *Client) SendForTest(req *http.Request) error {
	_, err := c.http.Do(req)
	return err
}

// AssertionForTest is a signed text as the relay sends it.
func (c *Client) AssertionForTest() string { text, _ := c.assertion(c.now()); return text }

// WaysForTest says whether something could send the token to a proxy, and how the relay checks certificates.
func (c *Client) WaysForTest() (proxy bool, check *tls.Config) {
	return c.transport().Proxy != nil, c.transport().TLSClientConfig
}

func (c *Client) SetNowForTest(now func() time.Time) { c.now = now }

// IncompleteForTest looks for groups with somebody missing, in a list with one entry.
func IncompleteForTest(ctx context.Context) error {
	_, err := (&inside{}).incomplete(ctx, []Admin{{}}, nil)
	return err
}

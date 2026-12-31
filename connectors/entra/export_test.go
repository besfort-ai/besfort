// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package entra

import (
	"context"
	"net/http"
	"regexp"
	"slices"

	"github.com/besfort-ai/besfort/internal/microsoft"
)

// NewClientForTest is NewClient with one more address on the list of those that the relay may read. It also returns how
// many there were.
func NewClientForTest(cfg DeviceConfig, path, query string) (*Client, int, error) {
	service := graph
	service.Readable = append(slices.Clone(graph.Readable), microsoft.Address{Path: regexp.MustCompile(path), Query: regexp.MustCompile(query)})
	c, err := newClient(service, cfg)
	return c, len(graph.Readable), err
}

// NoteForTest reads an address and returns what the answer has to say about the rights.
func (c *Client) NoteForTest(ctx context.Context, path string) (string, error) {
	_, s, err := c.Get(ctx, path, nil, 1<<20, &struct{}{})
	if err != nil {
		return "", err
	}
	return c.about(s).RightsNote, nil
}

// SignInForTest signs in when that is necessary.
func (c *Client) SignInForTest(ctx context.Context) error { _, err := c.SignedIn(ctx, nil); return err }

// SendForTest sends any request through the client's own transport.
func (c *Client) SendForTest(req *http.Request) error {
	_, err := (&http.Client{Transport: c.Transport()}).Do(req)
	return err
}

// IncompleteForTest looks for groups with somebody missing, in a list with one entry.
func IncompleteForTest(ctx context.Context) error {
	_, err := (&inside{}).incomplete(ctx, []Admin{{}}, nil)
	return err
}

// RefusedForTest says whether an answer is Microsoft's last word about a list.
func RefusedForTest(status int) int { return refused(microsoft.SaysNo{Status: status}) }

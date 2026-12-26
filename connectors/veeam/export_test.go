// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package veeam

import (
	"io"
	"net/http"
	"time"
)

// SendForTest sends any request through the client's own transport.
func (c *Client) SendForTest(method, address string, body io.Reader, change func(*http.Request)) error {
	req, err := http.NewRequest(method, address, body)
	if err != nil {
		return err
	}
	if change != nil {
		change(req)
	}
	res, err := c.http.Do(req)
	if err == nil {
		_ = res.Body.Close()
	}
	return err
}

func (c *Client) SetNowForTest(now func() time.Time) { c.now = now }

func (c *Client) SetReviewTimeForTest(d time.Duration) { c.reviewFor = d }

const (
	ReviewTimeForTest = reviewTime
	AskTimeForTest    = askTime
)

// WhenForTest gives a time out that has to be over, some time after the relay has read the server's clock.
func WhenForTest(clockSaid time.Time, ago time.Duration, s string) string {
	shown, _ := (&clock{at: clockSaid, read: time.Now().Add(-ago)}).when(s, true)
	return shown
}

func (c *Client) SetNameForTest(name string) { c.name = name }

// UsesProxyForTest reports whether something could send the secret to a proxy.
func (c *Client) UsesProxyForTest() bool {
	return c.http.Transport.(gate).next.(*http.Transport).Proxy != nil
}

func (c *Client) SetHideForTest(cfg DeviceConfig) { c.hide = cfg.hide() }

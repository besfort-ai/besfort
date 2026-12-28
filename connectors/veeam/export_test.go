// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package veeam

import (
	"context"
	"fmt"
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

// PlacesForTest gives the titles about n machines with one name and one storage.
func PlacesForTest(n int) (titles []string) {
	r := &Report{labels: map[string]int{}, places: []repository{{ID: "p", Name: "Cellar"}}, backups: map[string]string{"b": "p"}}
	all, found, machines := make([]object, n), make([]Machine, n), make([]machine, n)
	for i := range n {
		all[i], found[i] = object{Backup: "b"}, Machine{State: goodCopy}
		machines[i] = machine{shown: "mail", name: "mail", id: fmt.Sprint(i), entries: []int{i}}
	}
	r.reviewPlaces(&clock{at: time.Now()}, all, found, machines)
	for _, f := range r.Findings {
		titles = append(titles, f.Title)
	}
	return titles
}

// NewestOfForTest asks for the newest copies of so many machines and says how many answers there are.
func (c *Client) NewestOfForTest(ctx context.Context, many int) (int, error) {
	all := make([]object, many)
	for i := range all {
		all[i].ID, all[i].Backup = "00000000-0000-4000-8000-000000000001", "00000000-0000-4000-8000-000000000002"
	}
	out, err := c.newestOf(ctx, &clock{}, all, nil, time.Minute, false)
	return len(out), err
}

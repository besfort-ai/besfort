// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/besfort-ai/besfort/pkg/sdk"
)

// soonOver is how long before the end of a license or a certificate the relay says so.
const soonOver = 30 * 24 * time.Hour

// inside says when the licenses of the FortiGate end, and the certificates that somebody put there. What can't be read
// is an error of its own, so that nobody takes silence for "all fine".
func (c *Client) inside(ctx context.Context) (all []sdk.NamedEnd, unread []error) {
	licenses, err := c.licenses(ctx)
	if err != nil {
		unread = append(unread, fmt.Errorf("licenses and support contract: %w", err))
	}
	certificates, err := c.certificates(ctx)
	if err != nil {
		unread = append(unread, fmt.Errorf("certificates in the FortiGate: %w", err))
	}
	return append(licenses, certificates...), unread
}

// licenses has one entry for each day, because most of them end together.
func (c *Client) licenses(ctx context.Context) ([]sdk.NamedEnd, error) {
	var services map[string]json.RawMessage
	if _, err := c.get(ctx, PathLicenses, &services); err != nil {
		return nil, err
	}
	ends := map[int64][]string{}
	if err := expiries(services, nil, ends); err != nil {
		return nil, err
	}
	if len(ends) == 0 {
		return nil, errors.New("the FortiGate named none with an end date. That doesn't mean that they are fine")
	}
	var out []sdk.NamedEnd
	for _, at := range slices.Sorted(maps.Keys(ends)) {
		slices.Sort(ends[at])
		out = append(out, sdk.NamedEnd{What: "license: " + strings.Join(ends[at], ", "), End: endAt(at, soonOver, c.now())})
	}
	return out, nil
}

// expiries collects each part that has a field expires, in Unix seconds. The support contract stands two steps deeper than
// the other licenses, and other lines of FortiOS can have more parts.
func expiries(parts map[string]json.RawMessage, path []string, ends map[int64][]string) error {
	const deepest = 5
	if len(path) >= deepest {
		return errors.New("the answer goes deeper than the relay reads")
	}
	for name, raw := range parts {
		if name == "expires" && len(path) > 0 {
			var at flexInt
			if err := json.Unmarshal(raw, &at); err != nil {
				return fmt.Errorf("an end date: %w", errNotNumber)
			}
			if at > 0 {
				ends[int64(at)] = append(ends[int64(at)], strings.Join(path, " "))
			}
			continue
		}
		var inner map[string]json.RawMessage
		if len(raw) == 0 || raw[0] != '{' {
			continue
		}
		if err := json.Unmarshal(raw, &inner); err != nil {
			return jsonError(err)
		}
		if err := expiries(inner, append(slices.Clone(path), name), ends); err != nil {
			return err
		}
	}
	return nil
}

// certificates are those that somebody put into the FortiGate. The ones that it came with nobody can renew.
func (c *Client) certificates(ctx context.Context) ([]sdk.NamedEnd, error) {
	var list []struct {
		Name    string  `json:"name"`
		Source  string  `json:"source"`
		BuiltIn bool    `json:"is_built_in"`
		Status  string  `json:"status"`
		From    flexInt `json:"valid_from"`
		To      flexInt `json:"valid_to"`
	}
	if _, err := c.get(ctx, PathCertificates, &list); err != nil {
		return nil, err
	}
	var out []sdk.NamedEnd
	var without int
	for _, one := range list {
		switch {
		case one.BuiltIn || one.Source == "factory" || one.Source == "bundle":
		case one.To > 0:
			near := soonOver
			if whole := time.Duration(one.To-one.From) * time.Second; whole > 0 {
				near = min(near, whole/4) // as for the certificate at the address
			}
			out = append(out, sdk.NamedEnd{What: "certificate " + one.Name, End: endAt(int64(one.To), near, c.now())})
		case one.Status != "pending": // a request that nobody has signed yet has no end
			without++
		}
	}
	if without > 0 {
		return out, fmt.Errorf("%d came without an end date", without)
	}
	return out, nil
}

// endAt is the day of a moment in Unix seconds, with a note when it is near or over.
func endAt(seconds int64, near time.Duration, now time.Time) sdk.End {
	at := time.Unix(seconds, 0).UTC()
	out := sdk.End{Day: at.Format(time.DateOnly)}
	switch left := at.Sub(now); {
	case left < 0:
		out.Note = "It ended on " + out.Day + "."
	case left <= near:
		out.Note = fmt.Sprintf("It ends on %s, days left: %d.", out.Day, int(left/(24*time.Hour)))
	}
	return out
}

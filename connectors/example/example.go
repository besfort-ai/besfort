// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package example is the smallest connector that passes the shared safety checks. Copy it to
// begin a new one. The device is made up, so the besfort program does not use this package.
package example

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/besfort-ai/besfort/internal/devicejson"
	"github.com/besfort-ai/besfort/internal/devicetls"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

// maxAnswer is the most the relay reads from the device for one request.
const maxAnswer = 1 << 20

// Connector reads one device.
type Connector struct {
	name, host, token string
	http              *http.Client
}

// New builds the connector. It does not contact the device.
func New(name, address, token, pin string, timeout time.Duration) (*Connector, error) {
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || strings.Trim(u.Path, "/") != "" || u.RawQuery != "" || u.Fragment != "" {
		// Without https the credential would go over the network for everybody to read. The
		// address itself stays out of the error, because somebody may have put a password in it.
		return nil, fmt.Errorf("%s: the url must be just https://host[:port]", name)
	}
	if token == "" {
		return nil, fmt.Errorf("%s: no token", name)
	}
	tls, err := devicetls.Config(pin, "")
	if err != nil {
		return nil, err
	}
	return &Connector{name: name, host: u.Host, token: token, http: &http.Client{
		Timeout: timeout,
		// Without Proxy the credential goes to the device and to nobody else.
		Transport:     &http.Transport{TLSClientConfig: tls},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

// Name implements [sdk.Connector].
func (c *Connector) Name() string { return "example" }

// Port is one port of the device. Only fields that stand here reach the AI client, so leave
// out everything that is secret.
type Port struct {
	Name    string `json:"name"`
	Up      *bool  `json:"up,omitempty"` // nil when the device doesn't say: unknown is not "down"
	Comment string `json:"comment,omitempty"`
}

type portArgs struct {
	OnlyUp bool `json:"only_up,omitempty" jsonschema:"Return only ports that are up."`
}

// Tools implements [sdk.Connector].
func (c *Connector) Tools() []*sdk.Tool {
	return []*sdk.Tool{
		sdk.MustTool("list_ports", "Ports", "The ports of the device and whether they are up.", sdk.Read, c.ports),
	}
}

func (c *Connector) ports(ctx context.Context, a portArgs) (any, error) {
	var answer struct {
		Ports *[]Port `json:"ports"`
	}
	sdk.Asks(ctx, c.name) // first of all, so that the audit file names the device also when it fails
	if err := c.get(ctx, "/api/ports", &answer); err != nil {
		return nil, err
	}
	if answer.Ports == nil { // never take a missing list for an empty one
		return nil, fmt.Errorf("%s: the answer holds no list of ports", c.name)
	}
	found := []Port{}
	for _, p := range *answer.Ports {
		if !a.OnlyUp || p.Up != nil && *p.Up {
			found = append(found, p)
		}
	}
	return map[string]any{"device": c.name, "ports": found}, nil
}

// Devices implements [sdk.DeviceLister]. The tool list_devices names the device, and a Besfort
// server shows it.
func (c *Connector) Devices() []sdk.Device {
	return []sdk.Device{{Name: c.name, Type: "Example", Kind: "example device", Address: c.host, URL: "https://" + c.host, Check: c.version}}
}

// version also tells whether the device answers.
func (c *Connector) version(ctx context.Context) (string, error) {
	var answer struct {
		Version string `json:"version"`
	}
	if err := c.get(ctx, "/api/status", &answer); err != nil {
		return "", err
	}
	if answer.Version == "" {
		return "", fmt.Errorf("%s: the answer holds no version", c.name)
	}
	return answer.Version, nil
}

// get is the only place that talks to the device, and it can only read.
func (c *Connector) get(ctx context.Context, path string, into any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+c.host+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	res, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("%s: %w", c.name, devicetls.Error(err)) // Go's own error can quote the device
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: HTTP %d", c.name, res.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, maxAnswer+1))
	if err != nil {
		return fmt.Errorf("%s: %w", c.name, devicetls.Error(err))
	}
	if len(body) > maxAnswer {
		return fmt.Errorf("%s: the answer is too large", c.name)
	}
	if err := devicejson.Read(ctx, body, into); err != nil { // not json.Unmarshal: this one has the limits of the relay
		return fmt.Errorf("%s: %w", c.name, err)
	}
	return nil
}

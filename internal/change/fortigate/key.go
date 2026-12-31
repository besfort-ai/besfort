// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	reader "github.com/besfort-ai/besfort/connectors/fortigate"
	"github.com/besfort-ai/besfort/internal/change"
	"github.com/besfort-ai/besfort/internal/devicetls"
)

// Rights are what a FortiGate says about a key for changes, as far as reading shows it. Whether the key may also write shows only
// when it writes, and nothing here does.
type Rights struct {
	Missing []string // needed, and the key may not even read there
	More    []string // not needed, and the key may read there
}

// CheckKey asks with the key for changes what it may read, one area after the other, and only with GET. Without Objects, only rules
// are needed. After a key that the FortiGate refuses it asks nothing more: a FortiGate blocks an address after a few of them.
func CheckKey(ctx context.Context, cfg Config) (r Rights, err error) {
	c, err := New(cfg)
	if err != nil {
		return r, err
	}
	trust, err := devicetls.Config(cfg.PinSHA256, cfg.CAFile)
	if err != nil {
		return r, err
	}
	const wait = 15 * time.Second
	client := &http.Client{
		Timeout:       wait,
		Transport:     &http.Transport{DialContext: devicetls.Dial(wait), TLSClientConfig: trust, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	for _, a := range []struct {
		path, field, name string // the name is the one of the right on the FortiGate
		needed            bool
	}{
		{paths[change.RuleObject], "policyid", "Firewall: Policy", true},
		{"/api/v2/cmdb/firewall/address", "name", "Firewall: Address", cfg.Objects},
		{"/api/v2/cmdb/firewall.service/custom", "name", "Firewall: Service", cfg.Objects},
		{"/api/v2/cmdb/system/admin", "name", "System: Administrator Users", false},
		{"/api/v2/cmdb/router/static", "seq-num", "Network: Router", false},
		{"/api/v2/cmdb/user/group", "name", "User & Device", false},
		{"/api/v2/cmdb/vpn.ipsec/phase2-interface", "name", "VPN", false},
		{"/api/v2/cmdb/antivirus/profile", "name", "Security Profile: Antivirus", false},
	} {
		at := *c.base // only one field is asked for, so that nothing else leaves the device
		at.Path, at.RawQuery = a.path, url.Values{"vdom": {cfg.VDOM}, "format": {a.field}}.Encode()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, at.String(), nil)
		if err != nil {
			return r, err
		}
		req.Header.Set("Authorization", "Bearer "+c.change)
		res, err := client.Do(req)
		if err != nil {
			return r, change.Broken(err, false)
		}
		b, err := io.ReadAll(io.LimitReader(res.Body, 32<<20))
		_ = res.Body.Close()
		if err != nil {
			return r, change.Broken(err, false)
		}
		reads := res.StatusCode == http.StatusOK && !reader.Limited(b)
		switch {
		case res.StatusCode == http.StatusUnauthorized && a.needed:
			return r, errors.New("the device refused this key (HTTP 401). Look whether it is whole, whether its admin is switched on, and whether the address of the relay's computer is allowed for it")
		case res.StatusCode == http.StatusTooManyRequests:
			return r, errors.New("the device blocks the relay's address for a while. Wait a few minutes, then try again")
		case !a.needed && reads:
			r.More = append(r.More, a.name)
		case !a.needed:
		case res.StatusCode == http.StatusForbidden, res.StatusCode == http.StatusOK && !reads:
			r.Missing = append(r.Missing, a.name)
		case !reads || !json.Valid(b):
			return r, fmt.Errorf("the device doesn't answer as expected (HTTP %d). Look at its address, its version and its virtual domain in the config", res.StatusCode)
		}
	}
	return r, nil
}

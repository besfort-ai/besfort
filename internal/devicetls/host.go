// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package devicetls

import (
	"net/url"
	"strconv"
)

// Host reads the address of a device from the config: the host, with its port when there is one. The
// address has to be https://host[:port] and nothing else, see also [Usable]. For everything else Host gives nothing.
func Host(address string) string {
	u, err := url.Parse(address)
	if err != nil || !Usable(u) || u.Scheme != "https" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return ""
	}
	return u.Host
}

// Usable reports whether an address has a host, and a port that exists when there is one. url.Parse takes
// every number for a port.
func Usable(u *url.URL) bool {
	port, err := strconv.ParseUint(u.Port(), 10, 16)
	return u.Hostname() != "" && (u.Port() == "" || err == nil && port != 0)
}

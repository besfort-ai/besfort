// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package devicetls_test

import (
	"net"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/internal/devicetls"
)

func TestHost(t *testing.T) {
	for address, want := range map[string]string{
		"https://fw1.example.lan:8443": "fw1.example.lan:8443", "https://192.0.2.1/": "192.0.2.1", "https://[2001:db8::1]:8006": "[2001:db8::1]:8006",
		"https://admin:hunter22@192.0.2.1": "", "https://admin:4815/x@192.0.2.1": "", "https://admin:4815?x@192.0.2.1": "", "https://admin:4815#x@192.0.2.1": "",
		"https://Hunter2/x@192.0.2.1": "", "https://192.0.2.1/ui": "", "http://192.0.2.1": "", "192.0.2.1": "", "https://a:hunter%zz@192.0.2.1": "", "https://": "", "": "",
		"https://192.0.2.1:1": "192.0.2.1:1", "https://192.0.2.1:65535": "192.0.2.1:65535", "https://192.0.2.1:65536": "", "https://192.0.2.1:0": "", "https://192.0.2.1:": "192.0.2.1:", "https://:443": "", "https://[]:443": "",
	} {
		if got := devicetls.Host(address); got != want {
			t.Errorf("%q: %q", address, got)
		}
	}
}

// The part of a server with keys can still have a port that doesn't exist.
func TestNoSuchPort(t *testing.T) {
	conn, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", "127.0.0.1:70000")
	if err == nil {
		conn.Close()
		t.Fatal("it connected")
	}
	if got := devicetls.Error(err).Error(); !strings.HasPrefix(got, "the address in the settings can't be used (") || !strings.HasSuffix(got, "; check the address and the port") {
		t.Error(got)
	}
}

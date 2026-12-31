// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/internal/devicetls"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

// Only a large answer waits for room. When there is none in time, nothing is held against the FortiGate.
func TestRoomBeforeALargeAnswer(t *testing.T) {
	names := 1
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, `{"status":"success","version":"v7.4.14","results":[%s{"name":"last"}]}`, strings.Repeat(`{"name":"an address"},`, names-1))
	}))
	t.Cleanup(ts.Close)
	sum := sha256.Sum256(ts.Certificate().Raw)
	c, err := NewClient(DeviceConfig{Name: "fw1", URL: ts.URL, Token: "made-up", PinSHA256: devicetls.FormatPin(sum[:])})
	if err != nil {
		t.Fatal(err)
	}
	waited, full := 0, error(nil)
	ctx := sdk.OnRoom(t.Context(), func() error { waited++; return full })
	ask := func(ctx context.Context) error {
		var got []struct{ Name string }
		_, err := c.get(ctx, PathAddresses, &got)
		if err == nil && len(got) != names {
			t.Errorf("%d names, want %d", len(got), names)
		}
		return err
	}
	if err := ask(ctx); err != nil || waited != 0 {
		t.Errorf("a small answer waited %d times: %v", waited, err)
	}
	names = 5000
	if err := ask(ctx); err != nil || waited != 1 {
		t.Errorf("a large answer waited %d times: %v", waited, err)
	}
	c.key.last = errors.New("it was busy") // from now on, the next question decides whether the relay goes on asking
	full = context.DeadlineExceeded
	if err := ask(ctx); !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), PathAddresses) {
		t.Errorf("no room: %v", err)
	}
	if err := ask(t.Context()); err != nil {
		t.Errorf("without a limit, and after a wait that failed: %v", err)
	}
}

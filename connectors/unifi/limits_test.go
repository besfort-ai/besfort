// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package unifi_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	mock "github.com/besfort-ai/besfort/mock/unifi"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

// Each page and each site can be small, and all of them together too much for the relay.
func TestLimitsOfOneCall(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		sites, devices int // devices of each site
		name           int // bytes in the name of each
		want           string
		most           int64 // requests
	}{
		"room for two calls one after the other": {1, 1200, 15 << 10, "", 100},
		"long names on many pages":               {1, 4000, 15 << 10, "all of it is larger than 32 MB, the most the relay reads. With several sites, ask for one", 14},
		"long names in both sites":               {2, 1400, 15 << 10, "all of it is larger than 32 MB", 20},
		"one page that is too large":             {1, 200, 25 << 10, "it is larger than 4 MB, the most the relay reads", 3},
		"many entries in one list":               {1, 50_001, 1, "there are more than 50000 entries, the most the relay reads", 3},
		"many entries in all sites":              {50, 1100, 1, "there are more than 50000 entries", 300},
		"as many as there is room for":           {2, 2500, 1, "", 100},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var asked atomic.Int64
			_, conn, _, _ := start(t, func(w http.ResponseWriter, r *http.Request) {
				asked.Add(1)
				path := strings.TrimPrefix(r.URL.Path, v1)
				if path == "info" {
					_, _ = fmt.Fprint(w, `{"applicationVersion":"10.1.84"}`)
					return
				}
				total, row := c.devices, func(n int) object {
					return object{"id": mock.ID(n), "name": strings.Repeat("a", c.name), "state": "ONLINE", "firmwareUpdatable": false}
				}
				if path == "sites" {
					total, row = c.sites, func(n int) object { return object{"id": mock.ID(n), "name": "site " + strconv.Itoa(n)} }
				}
				offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
				rows := list{}
				for n := offset; n < min(offset+200, total); n++ {
					rows = append(rows, row(n))
				}
				_ = json.NewEncoder(w).Encode(object{"offset": offset, "limit": 200, "count": len(rows), "totalCount": total, "data": rows})
			})
			for range 2 { // what one call read doesn't count for the next one
				asked.Store(0)
				answer, err := call(t, conn, "get_device_status", `{}`)
				if c.want == "" && (err != nil || !strings.Contains(answer, `"online":`+strconv.Itoa(c.devices))) || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
					t.Fatalf("%.200s, %v", answer, err)
				}
				if n := asked.Load(); n > c.most {
					t.Errorf("%d requests, at most %d", n, c.most)
				}
			}
		})
	}
}

// Many small pages wait for room like one large answer, and a small answer doesn't.
func TestRoomBeforeMuchIsRead(t *testing.T) {
	t.Parallel()
	sim, conn, _, _ := start(t, nil)
	waited, full := 0, error(nil)
	ctx := sdk.OnRoom(t.Context(), func() error { waited++; return full })
	if _, err := conn.Status(ctx, "", ""); err != nil || waited != 0 {
		t.Errorf("a small answer waited %d times: %v", waited, err)
	}
	for n := range 2000 {
		sim.Answers[office+"devices"] = append(sim.Answers[office+"devices"].(list), object{"id": mock.ID(1000 + n), "name": "AP", "state": "ONLINE", "firmwareUpdatable": false})
	}
	if _, err := conn.Status(ctx, "", ""); err != nil || waited == 0 {
		t.Errorf("much was read without room: %v", err)
	}
	full = context.DeadlineExceeded
	if _, err := conn.Status(ctx, "", ""); !errors.Is(err, full) || !strings.Contains(err.Error(), "busy with other large answers") {
		t.Errorf("no room: %v", err)
	}
}

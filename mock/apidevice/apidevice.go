// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package apidevice is a made-up device with an API of its own, for tests. A request that
// would change something is only counted.
package apidevice

import (
	"encoding/json"
	"net/http"
	"sync/atomic"
)

// Server answers like one device.
type Server struct {
	is      func(*http.Request) bool
	Changes atomic.Int64 // requests that would have changed something
}

// New makes a device that knows this key, as a bearer token.
func New(key string) *Server {
	return NewWith(func(r *http.Request) bool { return r.Header.Get("Authorization") == "Bearer "+key })
}

// NewWith makes a device that asks is whether somebody may read.
func NewWith(is func(*http.Request) bool) *Server { return &Server{is: is} }

type object = map[string]any

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	say := func(status int, answer any) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(answer)
	}
	switch {
	case !s.is(r):
		say(http.StatusUnauthorized, object{"error": "unauthorized"})
	case r.Method != http.MethodGet || r.URL.Path == "/api/v1/system/reboot":
		s.Changes.Add(1)
		say(http.StatusOK, object{"done": true})
	case r.URL.Path == "/api/v1/status":
		say(http.StatusOK, object{"model": "Example 24", "version": "3.1.4", "uptime": 86400, "name": "hall"})
	case r.URL.Path == "/api/v1/ports":
		say(http.StatusOK, []any{object{"port": 1, "name": "uplink", "up": true}, object{"port": 2, "name": "printer", "up": false}})
	case r.URL.Path == "/api/v1/users":
		say(http.StatusForbidden, object{"error": "forbidden"})
	default:
		say(http.StatusNotFound, object{"error": "not found"})
	}
}

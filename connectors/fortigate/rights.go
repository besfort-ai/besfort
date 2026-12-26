// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// RightError says that the API admin's profile lacks a right, although the FortiGate answered.
// It then leaves values out or sends others, for example no admin access on any interface.
type RightError struct{ Device, Path string }

func (e *RightError) Error() string {
	return fmt.Sprintf("FortiGate %s: GET %s: the FortiGate sent only a part of the values, and some of them wrong, because the API admin's profile may not read %s. "+
		"The relay passes none of them on. Give the profile read access to %[3]s under System > Admin Profiles, then ask again", e.Device, e.Path, area(e.Path))
}

// noRight reports whether err is about a missing right.
func noRight(err error) bool {
	var missing *RightError
	var refused *APIError
	return errors.As(err, &missing) || errors.As(err, &refused) && refused.Status == http.StatusForbidden
}

// area is the name of the right for a path, as the FortiGate shows it in an admin profile.
func area(path string) string {
	switch {
	case path == PathSystemStatus, path == PathAdminRules, path == PathSettings:
		return "System"
	case strings.Contains(path, "/firewall"):
		return "Firewall"
	case strings.Contains(path, "/vpn/"):
		return "VPN"
	}
	return "Network"
}

const limitedMark = "q_limited_permission"

// limited reports whether the FortiGate marked an answer, or a part of it, as limited by the
// rights of the key.
func limited(body []byte) bool {
	if !bytes.Contains(body, []byte(limitedMark)) {
		return false
	}
	var answer any
	return json.Unmarshal(body, &answer) != nil || marked(answer)
}

func marked(v any) bool {
	switch x := v.(type) {
	case map[string]any:
		for k, y := range x {
			if k == limitedMark && y != false || marked(y) {
				return true
			}
		}
	case []any:
		for _, y := range x {
			if marked(y) {
				return true
			}
		}
	}
	return false
}

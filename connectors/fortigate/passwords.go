// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"context"
	"slices"
	"strings"

	"github.com/besfort-ai/besfort/internal/checks"
)

// PasswordPolicy is the part of FortiOS's password policy that says whether there are rules for
// the passwords of the admins. No password is in it.
type PasswordPolicy struct {
	Status  *string `json:"status"`   // enable or disable, nil when the FortiGate left it out
	ApplyTo *string `json:"apply-to"` // for whose passwords it counts
}

// PasswordPolicy reads the rules for passwords, which belong to the whole device.
func (c *Client) PasswordPolicy(ctx context.Context) (*PasswordPolicy, error) {
	var p PasswordPolicy
	if _, err := c.get(ctx, PathAdminRules, &p); err != nil {
		return nil, err
	}
	return &p, nil
}

// passwords adds what the review says about them: a finding, a gap or nothing.
func (r *Report) passwords(p *PasswordPolicy, unread error) (f checks.Finding, found bool) {
	c, reason := noPasswordRules, ""
	switch {
	case unread != nil:
		r.Notes = append(r.Notes, "The password policy could not be read, so the review doesn't know whether there are rules for the passwords of the admins. The reason: "+unread.Error()+".")
		reason = "The password policy could not be read."
	case p == nil:
		reason = "The password policy was not read."
	case p.Status == nil:
		reason = "The FortiGate left out whether the password policy is on."
	case *p.Status == "disable":
		return c.Found("password policy", "The FortiGate has no rules for the passwords of its admins",
			"The password policy is switched off."), true
	case *p.Status != "enable":
		reason = "Not judged: the relay doesn't know this state of the password policy."
	case p.ApplyTo == nil:
		reason = "The FortiGate left out for which passwords the password policy counts."
	case slices.Contains(strings.Fields(*p.ApplyTo), "admin-password"):
	case strings.TrimSpace(*p.ApplyTo) == "ipsec-preshared-key":
		return c.Found("password policy", "The password policy doesn't count for the admins",
			"The password policy is on, but only for the pre-shared keys of IPsec."), true
	default:
		reason = "Not judged: the relay doesn't know for which passwords the password policy counts."
	}
	if reason != "" {
		r.gap(reason, c)
	}
	return checks.Finding{}, false
}

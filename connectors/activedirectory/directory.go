// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package activedirectory

import (
	"fmt"
	"math"
	"strconv"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/besfort-ai/besfort/internal/devicetls"
)

// Domain is the overview of a domain with its password rules.
type Domain struct {
	Device     string `json:"device"`
	Domain     string `json:"domain"`
	DN         string `json:"dn"`
	Controller string `json:"answered_by"`
	Level      string `json:"functional_level"`
	devicetls.Certificate
	MinLength   int64    `json:"pwd_min_length"`
	History     int64    `json:"pwd_history_length"`
	Complex     bool     `json:"pwd_must_be_complex"`
	Reversible  bool     `json:"pwd_stored_reversibly"`
	MaxAgeDays  float64  `json:"pwd_max_age_days"`     // 0: never expires
	MinAgeDays  float64  `json:"pwd_min_age_days"`     //
	LockAfter   int64    `json:"lock_after_attempts"`  // 0: never locks
	LockMinutes float64  `json:"lock_minutes"`         // 0: until an admin unlocks it
	LockWindow  float64  `json:"lock_counter_minutes"` //
	Notes       []string `json:"notes"`
}

// broken names an attribute that can't be read. It does not quote it.
func broken(attribute string) error {
	return fmt.Errorf("%w: %s of an object can't be read", ErrIncomplete, attribute)
}

// number reads a whole number. ok is false when the attribute is not there.
func number(e *ldap.Entry, attribute string) (n int64, ok bool, err error) {
	v := e.GetEqualFoldAttributeValue(attribute)
	if v == "" {
		return 0, false, nil
	}
	if n, err = strconv.ParseInt(v, 10, 64); err != nil {
		return 0, false, broken(attribute)
	}
	return n, true, nil
}

// domain reads the domain itself.
func (s *session) domain() (*Domain, error) {
	var e *ldap.Entry
	numbers := []string{"minPwdLength", "pwdHistoryLength", "pwdProperties", "maxPwdAge", "minPwdAge", "lockoutThreshold", "lockoutDuration", "lockOutObservationWindow"}
	err := s.search(s.base, ldap.ScopeBaseObject, "(objectClass=*)", append([]string{"name"}, numbers...), func(found *ldap.Entry) error { e = found; return nil })
	if err != nil {
		return nil, err
	}
	v := map[string]int64{}
	for _, n := range numbers {
		ok := false
		if e != nil {
			v[n], ok, err = number(e, n)
		}
		if err != nil || !ok {
			return nil, fmt.Errorf("%s %s: %w", product, s.c.cfg.Name, broken(n))
		}
	}
	// Ages are negative, in steps of 100 nanoseconds. The smallest number means never. Parts of a
	// day or minute stay, because 0 has a meaning of its own.
	span := func(name string, unit time.Duration) float64 {
		if v[name] == math.MinInt64 {
			return 0
		}
		return float64(-v[name]) / float64(unit/100) // the whole number first, or 0 becomes -0
	}
	return &Domain{
		Certificate: s.shown.Certificate(s.c.now(), s.c.tls.InsecureSkipVerify),
		Device:      s.c.cfg.Name, Domain: e.GetEqualFoldAttributeValue("name"), DN: s.base,
		Controller: s.root.GetEqualFoldAttributeValue("dnsHostName"), Level: level(s.root.GetEqualFoldAttributeValue("domainFunctionality")),
		MinLength: v["minPwdLength"], History: v["pwdHistoryLength"], Complex: v["pwdProperties"]&1 != 0, Reversible: v["pwdProperties"]&16 != 0,
		MaxAgeDays: span("maxPwdAge", 24*time.Hour), MinAgeDays: span("minPwdAge", 24*time.Hour),
		LockAfter: v["lockoutThreshold"], LockMinutes: span("lockoutDuration", time.Minute), LockWindow: span("lockOutObservationWindow", time.Minute),
		Notes: []string{
			"pwd_max_age_days 0 means that passwords never expire, lock_after_attempts 0 that accounts are never locked, lock_minutes 0 that only an admin unlocks them.",
			"These are the rules for the whole domain. Single groups can have other rules, which only admins can read.",
		},
	}, nil
}

func level(n string) string {
	names := map[string]string{"0": "2000", "2": "2003", "3": "2008", "4": "2008 R2", "5": "2012", "6": "2012 R2", "7": "2016", "10": "2025"}
	if name := names[n]; name != "" {
		return "Windows Server " + name
	}
	return "unknown"
}

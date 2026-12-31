// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense

import (
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/internal/anysetting"
)

type wentOut struct{ paths []string }

func (s *wentOut) RoundTrip(r *http.Request) (*http.Response, error) {
	s.paths = append(s.paths, r.URL.Path)
	return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
}

// Every address only reads, and every field with a name like a secret is hidden or somebody has decided that it is none.
func TestKinds(t *testing.T) {
	like := regexp.MustCompile(`(?i)pass|secret|psk|key|priv|prv|seed|token|credential`)
	if len(kinds) < 90 {
		t.Errorf("only %d kinds", len(kinds))
	}
	for name, k := range kinds {
		if !onlyReads.MatchString(k.path) {
			t.Errorf("%s asks %s", name, k.path)
		}
		if len(k.right) < 5 {
			t.Errorf("%s needs a right without a name", name)
		}
		if len(k.Fields) < 2 && !k.Single || len(k.Fields) == 0 {
			t.Errorf("%s has no fields", name)
		}
		for _, f := range k.Fields {
			if like.MatchString(f.Name) && !f.Hidden() && !f.Harmless && !strings.Contains(" boolean integer number option reference port network ", " "+f.Type+" ") {
				t.Errorf("%s: %s (%s) would be shown", name, f.Name, f.Type)
			}
		}
	}
}

// These names sound like a secret, and the values are what somebody asks for.
func TestNoSecrets(t *testing.T) {
	for kind, name := range map[string]string{"kea/dhcpv4/option": "code", "kea/dhcpv6/option": "code", "captiveportal/zone": "authEnforceGroup"} {
		k := kinds[kind]
		if k == nil || !slices.ContainsFunc(k.Fields, func(f anysetting.Field) bool { return f.Name == name && !f.Hidden() }) {
			t.Errorf("%s: %s is hidden or missing", kind, name)
		}
	}
}

// An address goes out only when its last part is a word for reading, also when the list holds it.
func TestOnlyReadingGoesOut(t *testing.T) {
	next := &wentOut{}
	g := gate{host: "192.0.2.1", next: next}
	ask := func(path string) error {
		r, err := http.NewRequest(http.MethodGet, "https://192.0.2.1"+base+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		r.URL.RawQuery = readPaths[path].query
		_, err = g.RoundTrip(r)
		return err
	}
	for path := range readPaths {
		if err := ask(path); err != nil {
			t.Errorf("%s: %v", path, err)
		}
	}
	all := len(next.paths)
	for _, path := range []string{
		"firewall/filter/apply", "unbound/service/reconfigure", "unbound/service/restart", "unbound/service/start", "unbound/service/stop",
		"core/system/reboot", "core/system/halt", "firewall/filter/savepoint", "firewall/alias/set", "firewall/alias/set_item",
		"firewall/alias/add_item", "firewall/alias/del_item", "firewall/alias/toggle_item", "firewall/alias/reconfigure", "cron/service/reconfigure",
		"core/firmware/update", "firewall/alias/get/../set", "firewall/alias/search_item/apply/now",
	} {
		readPaths[path] = struct{ query, right string }{}
		if err := ask(path); !errors.Is(err, ErrNotReadOnly) {
			t.Errorf("%s went out", path)
		}
		delete(readPaths, path)
	}
	if len(next.paths) != all {
		t.Errorf("%d requests went out", len(next.paths)-all)
	}
}

// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense

import (
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
)

// Changeable is a firewall with a second key that may switch its rules. Like OPNsense since 26.7, it saves first and
// loads the rules only with apply.
type Changeable struct {
	*Server
	Key, Secret string // for changes
	// Before is called ahead of each request, also of those that read. When it returns false, the line breaks there.
	Before func(r *http.Request) bool
	// After is called when a change is done and not yet answered. When it returns false, nobody gets the answer.
	After func(path string) bool
	// Refuse is the status that a change gets in place of being done.
	Refuse int

	// Says replaces the answer to a request whose address ends like this.
	Says map[string]Reply

	// Keeps means that the counters stay as they were until Fresh, as in the 5 minutes in which OPNsense keeps them.
	Keeps bool

	mu   sync.Mutex
	sent []string
}

// Reply is an answer that a test makes up. Does says that the firewall still does what was asked.
type Reply struct {
	Status int // 200 when it is 0
	Body   string
	Does   bool
}

const rulesAt = "firewall/filter/search_rule"

func (c *Changeable) row(id string) object {
	for _, r := range c.Answers[rulesAt].(list) {
		if r := r.(object); r["uuid"] == id {
			return r
		}
	}
	return nil
}

// Edit changes a rule as another admin would who does not apply it. nil takes a field out.
func (c *Changeable) Edit(id string, fields map[string]any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	row := c.row(id)
	maps.Copy(row, fields)
	maps.DeleteFunc(row, func(_ string, v any) bool { return v == nil })
}

// Rule is a copy of a rule as it is saved.
func (c *Changeable) Rule(id string) map[string]any {
	c.mu.Lock()
	defer c.mu.Unlock()
	return maps.Clone(c.row(id))
}

// Sent are the addresses of the changes that arrived.
func (c *Changeable) Sent() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.sent)
}

// Apply loads the saved rules.
func (c *Changeable) Apply() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.apply()
}

// Fresh is Apply after the time in which the counters stay.
func (c *Changeable) Fresh() { c.Apply() }

func (c *Changeable) apply() {
	for _, r := range c.Answers[rulesAt].(list) {
		r := r.(object)
		if r["legacy"] == true {
			continue
		}
		if r["enabled"] == "1" && r["prio_group"] != "600000" {
			if r["pf_rules"] == nil {
				maps.Copy(r, object{"evaluations": 0, "packets": 0, "bytes": 0, "states": 0, "pf_rules": 1})
			}
			continue
		}
		for _, k := range []string{"evaluations", "packets", "bytes", "states", "pf_rules"} {
			delete(r, k)
		}
	}
}

// ServeHTTP implements http.Handler.
func (c *Changeable) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if c.Before != nil && !c.Before(r) {
		panic(http.ErrAbortHandler)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for end, a := range c.Says {
		if !strings.HasSuffix(r.URL.Path, end) {
			continue
		}
		if a.Does {
			c.answer(httptest.NewRecorder(), r)
		} else if r.Method == http.MethodPost {
			c.sent = append(c.sent, strings.TrimPrefix(r.URL.Path, "/api/"))
		}
		w.Header().Set("Content-Type", "application/json; charset=UTF-8")
		w.WriteHeader(max(a.Status, http.StatusOK))
		_, _ = w.Write([]byte(a.Body))
		return
	}
	c.answer(w, r)
}

func (c *Changeable) answer(w http.ResponseWriter, r *http.Request) {
	key, secret, _ := r.BasicAuth()
	if r.Method != http.MethodPost || key != c.Key || secret != c.Secret {
		c.Server.ServeHTTP(w, r)
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/api/")
	c.sent = append(c.sent, path)
	w.Header().Set("Content-Type", "application/json; charset=UTF-8")
	if c.Refuse != 0 {
		w.WriteHeader(c.Refuse)
		_ = json.NewEncoder(w).Encode(object{"status": c.Refuse, "message": "User relay denied for write access (user-config-readonly set)"})
		return
	}
	answer := object{"status": "OK\n\n"}
	if toggle, ok := strings.CutPrefix(path, "firewall/filter/toggle_rule/"); ok {
		id, to, _ := strings.Cut(toggle, "/")
		rule := c.row(id)
		if rule == nil {
			answer = object{"result": "failed"}
		} else {
			answer = object{"result": map[string]string{"0": "Disabled", "1": "Enabled"}[to], "changed": rule["enabled"] != to}
			rule["enabled"] = to
		}
	} else if toggle, ok := strings.CutPrefix(path, "firewall/filter/toggle_rule_log/"); ok {
		id, to, _ := strings.Cut(toggle, "/")
		answer = object{"status": "ok"}
		c.row(id)["log"] = to
	} else if path == "firewall/filter/apply" {
		if !c.Keeps {
			c.apply()
		}
	} else {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if c.After != nil && !c.After(path) {
		panic(http.ErrAbortHandler)
	}
	_ = json.NewEncoder(w).Encode(answer)
}

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/go-retryablehttp"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/besfort-ai/besfort/internal/store"
)

// The database goes away while the firewall is asked. The answer is there then, but nobody can write
// down that somebody got it. So nobody gets it, and everything works again when the database is back.
func TestTheDatabaseGoesAwayDuringACall(t *testing.T) {
	var up, silent atomic.Bool
	up.Store(true)
	var log lockedBuffer
	r := startRunWith(t, &log, func(a *app, onThisComputer *retryablehttp.Client) {
		a.documents = onThisComputer
		direct := a.pool // only for the tables
		t.Cleanup(direct.Close)
		cfg := a.cfg
		u, err := url.Parse(cfg.DatabaseURL)
		if err != nil {
			t.Fatal(err)
		}
		u.Host = switchTo(t, u.Host, &up, &silent)
		cfg.DatabaseURL = u.String()
		if a.pool, err = openPool(t.Context(), cfg); err != nil {
			t.Fatal(err)
		}
		a.store = store.New(a.pool)
	})
	owner, _ := r.signIn(t, r.Owner, r.Owner.OneTimeCode(time.Now()))
	s := r.newSite(t)
	r.connectRelay(t, owner, s)
	client := r.connect(t, owner, "my laptop")

	for name, away := range map[string]func(bool){
		"it ends":         func(b bool) { up.Store(!b) },
		"it stays silent": silent.Store,
	} {
		if answer, failed := ask(t, client, "list_firewall_rules"); failed || !strings.Contains(answer, s.Rules[0]) {
			t.Fatalf("%s: before that: %s", name, answer)
		}
		var questions atomic.Int32
		goes := func() { questions.Add(1); away(true) }
		s.asked.Store(&goes)
		before := len(log.String())
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		res, err := client.CallTool(ctx, &mcp.CallToolParams{Name: "list_firewall_rules", Arguments: map[string]any{"device": "office"}})
		cancel()
		s.asked.Store(nil)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		all, err := json.Marshal(res) // everything that the AI client gets
		if err != nil {
			t.Fatal(err)
		}
		answer := string(all)
		if questions.Load() == 0 {
			t.Fatalf("%s: nobody asked the firewall: %s", name, answer)
		}
		if !res.IsError || !strings.Contains(answer, "could not write this call into the audit trail, so it holds the answer back") ||
			slices.ContainsFunc(s.Rules, func(rule string) bool { return strings.Contains(answer, rule) }) {
			t.Errorf("%s: %s", name, answer)
		}
		if !strings.Contains(log.String()[before:], "a call was not recorded, so its answer is held back") {
			t.Errorf("%s: the log does not say it", name)
		}
		if _, page := r.open(t, owner, r.App+"/audit", nil); !strings.Contains(page, "Not available right now") {
			t.Errorf("%s: the page says %s", name, page)
		}

		away(false)
		back := time.Now()
		for failed := true; failed; {
			if answer, failed = ask(t, client, "get_device_status"); failed && time.Since(back) > 20*time.Second {
				t.Fatalf("%s: the database is back, and still: %s", name, answer)
			}
		}
		t.Logf("%s: the next answer came %s after the database was back", name, time.Since(back).Round(time.Millisecond))
	}

	// Connecting the relay, and two calls with an answer in each round.
	var chains bytes.Buffer
	if err := auditVerify(t.Context(), &chains); err != nil || !strings.Contains(chains.String(), "ok, 5 records") {
		t.Errorf("the check of the records: %v %s", err, chains.String())
	}
}

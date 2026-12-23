package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/config"
	"github.com/besfort-ai/besfort/internal/store"
)

func auditVerify(ctx context.Context, w io.Writer) error {
	cfg, err := config.FromEnv()
	if err != nil {
		return err
	}
	pool, err := openPool(ctx, cfg)
	if err != nil {
		return err
	}
	defer pool.Close()
	return verifyChains(ctx, store.New(pool), w)
}

// verifyChains checks every organization's chain and writes one line for each. It returns
// an error when one is broken or could not be checked, so the command ends with exit code 1.
func verifyChains(ctx context.Context, s *store.Store, w io.Writer) error {
	tenants, err := s.Tenants(ctx)
	if err != nil {
		return err
	}
	log := audit.New(s)
	bad := 0
	for _, t := range tenants {
		n, err := log.Verify(ctx, t.ID)
		result := fmt.Sprintf("ok, %d records", n)
		if n == 1 {
			result = "ok, 1 record"
		}
		if b := (*audit.BrokenError)(nil); errors.As(err, &b) {
			bad++
			result = "BROKEN at " + b.Error()
		} else if err != nil {
			bad++
			result = "NOT CHECKED: " + err.Error()
		}
		_, _ = fmt.Fprintf(w, "%s %q: %s\n", t.ID, t.Name, result)
	}
	if bad > 0 {
		return fmt.Errorf("%d of %d chains are broken or not checked", bad, len(tenants))
	}
	return nil
}

// cleanUp deletes records older than 7 days and sessions that ended, now and again after every
// cleanUpEvery, until ctx ends.
func (a *app) cleanUp(ctx context.Context) {
	s := store.New(a.pool)
	log := audit.New(s)
	tick := time.NewTicker(a.cleanUpEvery)
	defer tick.Stop()
	for {
		if n, err := s.DeleteOldSessions(ctx); err != nil && ctx.Err() == nil {
			a.log.Warn("clean-up of sessions failed", "err", err)
		} else if n > 0 {
			a.log.Info("clean-up of sessions", "deleted", n)
		}
		tenants, err := s.Tenants(ctx)
		if err != nil && ctx.Err() == nil {
			a.log.Warn("audit clean-up did not run", "err", err)
		}
		for _, t := range tenants {
			n, err := log.Cut(ctx, t.ID)
			if err != nil && ctx.Err() == nil {
				a.log.Warn("audit clean-up failed", "organization", t.ID, "err", err)
			}
			if n > 0 {
				a.log.Info("audit clean-up", "organization", t.ID, "deleted", n)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

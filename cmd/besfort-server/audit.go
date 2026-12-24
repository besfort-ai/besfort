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

// wrongBy is how far the clock of the database may be off before it says too little about the age of a
// record.
const wrongBy = 10 * time.Minute

// checkClock returns an error when the clock of the database is wrong, or nobody could tell. With a clock
// that runs days ahead, every record would look old enough to be deleted.
func (a *app) checkClock(ctx context.Context) error {
	var ask []func(context.Context) (time.Time, error)
	if a.entra != nil {
		ask = append(ask, a.entra.Time)
	}
	if a.google != nil {
		ask = append(ask, a.google.Time)
	}
	if ask == nil {
		return nil // the simulated sign-in, only for a test on your own computer
	}
	within := func(do func(ctx context.Context) error) error {
		ctx, cancel := context.WithTimeout(ctx, discoveryTimeout)
		defer cancel()
		return do(ctx)
	}
	var right, now time.Time
	var err error
	for _, timeAt := range ask { // the first one that answers is enough
		if err = within(func(ctx context.Context) (err error) { right, err = timeAt(ctx); return err }); err == nil {
			break
		}
	}
	if err != nil {
		return fmt.Errorf("no answer to compare the clock with: %w", err)
	}
	// The clock that counts is the one of the database, which can be on another computer.
	if err := within(func(ctx context.Context) error {
		return a.pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now)
	}); err != nil {
		return err
	}
	if off := now.Sub(right); off.Abs() > wrongBy {
		return fmt.Errorf("the clock of the database says %s, and it is %s: set the clock of the server",
			now.UTC().Format(time.DateTime), right.UTC().Format(time.DateTime))
	}
	return nil
}

// cleanUp deletes records older than 7 days and sessions that ended, now and again after every
// cleanUpEvery, until ctx ends. It leaves everything as it is while the clock may be wrong.
func (a *app) cleanUp(ctx context.Context) {
	tick := time.NewTicker(a.cleanUpEvery)
	defer tick.Stop()
	for {
		if err := a.checkClock(ctx); err == nil {
			a.deleteOld(ctx)
		} else if ctx.Err() == nil {
			a.log.Warn("nothing old was deleted", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (a *app) deleteOld(ctx context.Context) {
	s := store.New(a.pool)
	log := audit.New(s)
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
}

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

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

// errNoTables is what a person reads when the app's role finds no tables. They can be there all the same,
// when the role may not see them or the address leads to another schema.
var errNoTables = errors.New("the app's database role sees no tables of Besfort: it never started with this database, the address or the rights of the role are wrong, or the tables are gone. " +
	"First check that the address of the database (BESFORT_DATABASE_URL) is right, then run \"besfort-server migrate\"")

func noTables(err error) bool {
	e, ok := errors.AsType[*pgconn.PgError](err)
	return ok && e.Code == "42P01"
}

// verifyChains checks every organization's chain and writes one line for each. It returns
// an error when one is broken or could not be checked, so the command ends with exit code 1.
func verifyChains(ctx context.Context, s *store.Store, w io.Writer) error {
	tenants, err := s.Tenants(ctx)
	if noTables(err) {
		return errNoTables
	}
	if err != nil {
		return err
	}
	if len(tenants) == 0 {
		// Not a good result: a database that lost everything looks the same, and so does a wrong one.
		return errors.New("there are no records to check, because nobody has signed in to this database yet; if somebody has, " +
			"check that its address (BESFORT_DATABASE_URL) is right, before you put a backup back")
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
		return fmt.Errorf("the records of %d of %d organizations are broken or not checked, see the lines above", bad, len(tenants))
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

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/config"
	"github.com/besfort-ai/besfort/internal/people"
	"github.com/besfort-ai/besfort/internal/store"
)

func makeAdmin(ctx context.Context, w io.Writer, who string) error {
	cfg, err := config.FromEnv()
	if err != nil {
		return err
	}
	pool, err := openPool(ctx, cfg)
	if err != nil {
		return err
	}
	defer pool.Close()
	return makeAdminIn(ctx, store.New(pool), w, who)
}

// found is a person, with the organization they belong to.
type found struct {
	people.Person
	in store.Tenant
}

// makeAdminIn makes the person with this address or id an admin and says so. When more than one person
// has the address, it changes nobody and lists them.
func makeAdminIn(ctx context.Context, s *store.Store, w io.Writer, who string) error {
	tenants, err := s.Tenants(ctx)
	if e, ok := errors.AsType[*pgconn.PgError](err); ok && e.Code == "42P01" { // there are no tables yet
		return errors.New("the database is still empty: start Besfort first, and let the person sign in once")
	}
	if err != nil {
		return err
	}
	all := people.New(s, audit.New(s))
	var everybody, matches []found
	who = strings.TrimSpace(who)
	for _, in := range tenants {
		list, err := all.List(ctx, in.ID)
		if err != nil {
			return err
		}
		for _, p := range list {
			if p.Removed {
				continue
			}
			f := found{p, in}
			everybody = append(everybody, f)
			if p.ID == who || sameAddress(p.Email, who) {
				matches = append(matches, f)
			}
		}
	}
	switch {
	case len(everybody) == 0:
		return errors.New("nobody has signed in yet: the person has to sign in once first")
	case len(matches) == 0:
		show(w, everybody)
		return fmt.Errorf("nobody was changed: nobody above has the address %q, so they never signed in, or an admin removed them", who)
	case len(matches) > 1:
		show(w, matches)
		return fmt.Errorf("nobody was changed: %d people have this address, so run it again with the ID from the first column in place of the address", len(matches))
	}
	m := matches[0]
	if m.Role == store.Admin {
		_, _ = fmt.Fprintf(w, "%q (%q) is an admin of %q already. Nothing was changed.\n", m.Name, m.Email, m.in.Name)
	} else {
		if err := all.MakeAdmin(ctx, m.in.ID, m.ID); errors.Is(err, people.ErrNoPerson) {
			return errors.New("nobody was changed: an admin removed this person a moment ago")
		} else if err != nil {
			return fmt.Errorf("nobody was changed: %w", err)
		}
		_, _ = fmt.Fprintf(w, "%q (%q) is an admin of %q now. This stands in the audit trail.\n", m.Name, m.Email, m.in.Name)
	}
	var others []found
	for _, f := range everybody {
		if f.in.ID == m.in.ID && f.ID != m.ID && f.Role == store.Admin {
			others = append(others, f)
		}
	}
	if len(others) > 0 {
		_, _ = fmt.Fprintln(w, "These are admins too. Has one of them left? Then remove them on the page \"Users\".")
		show(w, others)
	}
	return nil
}

// sameAddress says whether both are the same address, in upper or lower case. EqualFold alone also takes
// a few special letters for plain ones. Those need more bytes, so the length tells them apart.
func sameAddress(a, b string) bool {
	return a != "" && len(a) == len(b) && strings.EqualFold(a, b)
}

func show(w io.Writer, list []found) {
	for _, f := range list {
		_, _ = fmt.Fprintf(w, "  %s  %q  %q  %s of %q, last signed in on %s\n", f.ID, f.Name, f.Email, f.Role, f.in.Name, f.LastSignIn.UTC().Format("2 January 2006"))
	}
}

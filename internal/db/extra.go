package db

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"

	"github.com/besfort-ai/besfort/internal/extra"
)

// CheckParts finds what is wrong with parts before anything changes in the database: also a part
// whose tables could be those of the app.
func CheckParts(parts []extra.Part) error {
	if err := extra.Check(parts); err != nil {
		return err
	}
	for _, p := range parts {
		for table := range rights {
			if strings.HasPrefix(table, p.Name+"_") {
				return fmt.Errorf("added part %q: the app has the table %s already, so the part needs another name", p.Name, table)
			}
		}
	}
	return nil
}

// migrateParts brings the tables of parts up to date, each with versions of its own. Then it refuses
// a table that could show one organization the rows of another. It looks at the tables after all
// migrations, because one part can make a table with the name of another, and only in the schema of
// the app.
func migrateParts(ctx context.Context, pool *pgxpool.Pool, parts []extra.Part, log *slog.Logger) error {
	for _, p := range parts {
		if p.Migrations == nil {
			continue
		}
		sqlDB := stdlib.OpenDBFromPool(pool)
		err := migrate(ctx, sqlDB, p.Migrations, p.VersionTable(), log.With("part", p.Name))
		_ = sqlDB.Close()
		if err != nil {
			return fmt.Errorf("added part %q: %w", p.Name, err)
		}
	}
	if len(parts) == 0 {
		return nil
	}
	if err := checkOwn(ctx, pool); err != nil {
		return err
	}
	for _, p := range parts {
		if p.Migrations == nil {
			continue
		}
		if err := checkPart(ctx, pool, p); err != nil {
			return fmt.Errorf("added part %q: %w", p.Name, err)
		}
	}
	return checkOthers(ctx, pool)
}

// free are the tables of the app without rows of one organization, and sessions: the app looks one up
// before it knows the organization.
var free = []string{"goose_db_version", "tenants", "sessions", "login_states", "app_copies"}

// checkOwn refuses to go on when a part has weakened the protection of a table of the app.
func checkOwn(ctx context.Context, pool *pgxpool.Pool) error {
	ours := make([]string, 0, len(rights))
	for table := range rights {
		ours = append(ours, table)
	}
	var name string
	err := pool.QueryRow(ctx, `
		WITH `+own+`
		SELECT c.relname FROM pg_class c
		 WHERE c.relname = ANY ($1) AND c.relname <> ALL ($2) AND c.relnamespace = current_schema()::regnamespace
		       AND NOT `+apart+`
		 ORDER BY c.relname LIMIT 1`, ours, free).Scan(&name)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return fmt.Errorf("the table %s belongs to the app, and its protection was changed, probably by an added part: a new migration has to put back "+
		"ENABLE and FORCE ROW LEVEL SECURITY and the app's own policy, without another one", name)
}

// apart is true for a table c that keeps organizations apart: each of its policies has to compare the
// rows exactly as the app does it, for reading and for writing.
const apart = `(c.relrowsecurity AND c.relforcerowsecurity
	AND EXISTS (SELECT 1 FROM pg_policy WHERE polrelid = c.oid)
	AND NOT EXISTS (SELECT 1 FROM pg_policy WHERE polrelid = c.oid
	                 AND (coalesce(pg_get_expr(polqual, polrelid) NOT IN (SELECT rule FROM own), false)
	                      OR coalesce(pg_get_expr(polwithcheck, polrelid) NOT IN (SELECT rule FROM own), false))))`

// own is the rule of the app, for apart, as PostgreSQL 16 to 18 write it. It stands here and is not
// taken from a table, because a part could change that one too.
const own = `own AS (SELECT '(tenant_id = (NULLIF(current_setting(''besfort.tenant_id''::text, true), ''''::text))::uuid)' AS rule)`

// notApart is what is wrong with a table that is not.
const notApart = "the table %s does not keep organizations apart: it needs ENABLE and FORCE ROW LEVEL SECURITY, and only policies like that of the table users"

// checkPart looks at every table of p.
func checkPart(ctx context.Context, pool *pgxpool.Pool, p extra.Part) error {
	rows, err := pool.Query(ctx, `
		WITH `+own+`
		SELECT c.relname, c.relkind IN ('r', 'p'), `+apart+`
		  FROM pg_class c
		 WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f') AND c.relnamespace = current_schema()::regnamespace
		       AND starts_with(c.relname, $1) AND c.relname <> $2`, p.Name+"_", p.VersionTable())
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	var name string
	var table, safe bool
	if _, err := pgx.ForEachRow(rows, []any{&name, &table, &safe}, func() error {
		seen[name] = true
		switch {
		case !table:
			return fmt.Errorf("%s is not a table, and only tables keep organizations apart", name)
		case p.Rights[name] == "":
			return fmt.Errorf("the table %s has no rights", name)
		case !safe:
			return fmt.Errorf(notApart, name)
		}
		return nil
	}); err != nil {
		return err
	}
	for name := range p.Rights {
		if !seen[name] {
			return fmt.Errorf("the table %s does not exist", name)
		}
	}
	return nil
}

// checkOthers looks at every table that belongs neither to the app nor to an extension of PostgreSQL.
// It has to begin with the name of a part, now or earlier, and has to keep organizations apart: a
// part can also make a table with the name of a part that is no longer in the build.
func checkOthers(ctx context.Context, pool *pgxpool.Pool) error {
	ours := make([]string, 0, len(rights))
	for table := range rights {
		ours = append(ours, table)
	}
	var name string
	var owned bool
	// A table of versions is known by its name and its columns. It has no rows of an organization.
	err := pool.QueryRow(ctx, `
		WITH `+own+`,
		     here AS (SELECT c.oid, c.relname::text AS name, c.relkind AS kind, c.relkind IN ('r', 'p') AND `+apart+` AS safe FROM pg_class c
		               WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f') AND c.relnamespace = current_schema()::regnamespace),
		     versions AS (SELECT name FROM here WHERE name <> 'goose_db_version' AND kind = 'r' AND name ~ '^[a-z][a-z0-9]*_db_version$'
		                   AND (SELECT array_agg(attname || ' ' || format_type(atttypid, atttypmod) ORDER BY attnum) FROM pg_attribute WHERE attrelid = here.oid AND attnum > 0 AND NOT attisdropped)
		                       = '{id integer,version_id bigint,is_applied boolean,tstamp timestamp without time zone}'),
		     others AS (SELECT name, safe, EXISTS (SELECT 1 FROM versions v WHERE starts_with(here.name, left(v.name, -length('db_version')))) AS owned
		                  FROM here
		                 WHERE name <> ALL ($1) AND name NOT IN (SELECT name FROM versions)
		                       AND NOT EXISTS (SELECT 1 FROM pg_depend WHERE classid = 'pg_class'::regclass AND objid = here.oid AND deptype = 'e'))
		SELECT name, owned FROM others WHERE NOT owned OR NOT safe
		 ORDER BY owned, name LIMIT 1`, ours).Scan(&name, &owned)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if owned {
		return fmt.Errorf(notApart, name)
	}
	return fmt.Errorf("the table %s belongs neither to the app nor to an added part: the name of a table has to begin with the name of its part", name)
}

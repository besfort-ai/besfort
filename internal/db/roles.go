package db

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/besfort-ai/besfort/internal/config"
	"github.com/besfort-ai/besfort/internal/extra"
	"github.com/besfort-ai/besfort/migrations"
)

// rights is everything the app does with each table. A new table needs a line here.
// Nobody may change a record of the audit trail or empty a table, and the triggers refuse to
// delete a record before its time.
var rights = map[string]string{ //nolint:gosec // names of tables, no secrets
	"goose_db_version":  "SELECT",
	"tenants":           "SELECT, INSERT, UPDATE",
	"users":             "SELECT, INSERT, UPDATE",
	"sessions":          "SELECT, INSERT, UPDATE, DELETE",
	"login_states":      "SELECT, INSERT, DELETE",
	"audit_chains":      "SELECT, INSERT, UPDATE",
	"audit_records":     "SELECT, INSERT, DELETE",
	"ai_connections":    "SELECT, INSERT, UPDATE, DELETE",
	"ai_tokens":         "SELECT, INSERT, UPDATE, DELETE",
	"ai_challenges":     "SELECT, INSERT, UPDATE, DELETE",
	"ai_client_limits":  "SELECT, INSERT, UPDATE, DELETE",
	"ai_pauses":         "SELECT, INSERT, DELETE",
	"relays":            "SELECT, INSERT, UPDATE, DELETE",
	"relay_codes":       "SELECT, INSERT, UPDATE, DELETE",
	"accepted_findings": "SELECT, INSERT, DELETE",
	"device_names":      "SELECT, INSERT, UPDATE, DELETE",
	"app_copies":        "SELECT, INSERT, UPDATE, DELETE",
}

// Prepare brings the database up to date. With cfg.MigrateDatabaseURL the role in that address
// owns the tables, and the role of pool, which the app works with, gets only the rights in the
// list above.
//
// parts are what a build adds. Their tables come after those of the app.
func Prepare(ctx context.Context, cfg config.Config, pool *pgxpool.Pool, log *slog.Logger, parts ...extra.Part) error {
	if err := CheckParts(parts); err != nil {
		return err
	}
	if cfg.MigrateDatabaseURL != "" {
		owner, err := OpenOwner(ctx, cfg)
		if err != nil {
			return err
		}
		defer owner.Close()
		var app string
		if err := pool.QueryRow(ctx, "SELECT current_user").Scan(&app); err != nil {
			return fmt.Errorf("db: %w", err)
		}
		if err := checkApp(ctx, owner, app); err != nil {
			return err
		}
		if err := Migrate(ctx, owner, migrations.FS, log); err != nil {
			return err
		}
		if err := migrateParts(ctx, owner, parts, log); err != nil {
			return err
		}
		return Grant(ctx, owner, app, parts...)
	}
	owns, err := ownsTables(ctx, pool)
	if err != nil {
		return err
	}
	if owns {
		log.Warn("the app works with a database role that owns its tables, so the app could switch off the protection of the audit trail; docs/setup-other.md shows how to use two roles")
	}
	if err = Migrate(ctx, pool, migrations.FS, log); err == nil {
		err = migrateParts(ctx, pool, parts, log)
	}
	// No right to do it, no tables at all, or no schema that this role may use.
	if e, ok := errors.AsType[*pgconn.PgError](err); ok && !owns && slices.Contains([]string{"42501", "42P01", "3F000"}, e.Code) {
		return fmt.Errorf("this version needs changes in the database: run \"besfort-server migrate\" with BESFORT_MIGRATE_DATABASE_URL first: %w", err)
	}
	return err
}

// OpenOwner opens a pool for the role that owns the tables.
func OpenOwner(ctx context.Context, cfg config.Config) (*pgxpool.Pool, error) {
	pc, err := pgxpool.ParseConfig(cfg.MigrateDatabaseURL)
	if err != nil {
		return nil, fmt.Errorf("db: parse BESFORT_MIGRATE_DATABASE_URL: %w", err)
	}
	return open(ctx, pc, 0)
}

// checkApp refuses a role for the app that has a way around the protection of the tables. It comes
// before everything else that the owner does, and uses only what is part of PostgreSQL itself, so
// that nothing the app may have left in the database runs with the owner's rights.
func checkApp(ctx context.Context, owner *pgxpool.Pool, role string) error {
	var database string
	var schemas []string
	var alone, creates bool
	err := pgx.BeginFunc(ctx, owner, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT current_database(), current_schemas(false)::text[]`).Scan(&database, &schemas); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SET LOCAL search_path = pg_catalog, pg_temp`); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `
			SELECT NOT (r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolreplication)
			       AND NOT EXISTS (SELECT 1 FROM pg_auth_members WHERE member = r.oid)
			       AND NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = $2 AND datdba = r.oid)
			       AND NOT EXISTS (SELECT 1 FROM pg_shdepend s JOIN pg_database d ON d.oid = s.dbid
			                        WHERE d.datname = $2 AND s.refclassid = 'pg_authid'::regclass AND s.refobjid = r.oid AND s.deptype = 'o'),
			       has_database_privilege(r.oid, $2, 'CREATE')
			       OR EXISTS (SELECT 1 FROM unnest($3::text[]) AS s (name) WHERE has_schema_privilege(r.oid, s.name, 'CREATE'))
			  FROM pg_roles r WHERE r.rolname = $1`, role, database, schemas).Scan(&alone, &creates)
	})
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return fmt.Errorf("db: the role %q in BESFORT_DATABASE_URL does not exist", role)
	case err != nil:
		return fmt.Errorf("db: %w", err)
	case !alone:
		return fmt.Errorf("db: the role %q in BESFORT_DATABASE_URL owns something in this database, belongs to another role or is an administrator: use a role of its own for the app", role)
	case creates:
		var in []string
		for _, s := range schemas {
			in = append(in, pgx.Identifier{s}.Sanitize())
		}
		from := " FROM PUBLIC, " + pgx.Identifier{role}.Sanitize() + ";"
		return fmt.Errorf("db: the role %q in BESFORT_DATABASE_URL may create things in this database, and the app must not: see \"Two database roles\" in docs/setup-other.md, or run this as an administrator: REVOKE CREATE ON SCHEMA %s%s REVOKE CREATE ON DATABASE %s%s",
			role, strings.Join(in, ", "), from, pgx.Identifier{database}.Sanitize(), from)
	}
	return nil
}

// Grant gives the app's role the rights it needs and takes back all others on our tables. At the
// end it looks whether that worked. A right can also come from somewhere else, like PUBLIC.
func Grant(ctx context.Context, pool *pgxpool.Pool, role string, parts ...extra.Part) error {
	rights := maps.Clone(rights)
	for _, p := range parts {
		if p.Migrations != nil {
			maps.Copy(rights, p.Rights)
			rights[p.VersionTable()] = "SELECT"
		}
	}
	to := pgx.Identifier{role}.Sanitize()
	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		var schema string
		if err := tx.QueryRow(ctx, `SELECT current_schema() FROM pg_advisory_xact_lock(hashtextextended('besfort rights', 0))`).Scan(&schema); err != nil {
			return err
		}
		in := pgx.Identifier{schema}.Sanitize()
		sql := []string{"REVOKE ALL ON SCHEMA " + in + " FROM " + to, "GRANT USAGE ON SCHEMA " + in + " TO " + to}
		tables := slices.Sorted(maps.Keys(rights)) // others may have tables here too, like an extension
		for _, table := range tables {
			name := pgx.Identifier{schema, table}.Sanitize()
			sql = append(sql, "REVOKE ALL ON "+name+" FROM "+to, "GRANT "+rights[table]+" ON "+name+" TO "+to)
		}
		if _, err := tx.Exec(ctx, strings.Join(sql, ";\n")); err != nil {
			return err
		}
		for _, table := range tables {
			var has string
			if err := tx.QueryRow(ctx, `
				SELECT concat_ws(', ',
				       CASE WHEN has_any_column_privilege($1, t.id, 'SELECT') THEN 'SELECT' END,
				       CASE WHEN has_any_column_privilege($1, t.id, 'INSERT') THEN 'INSERT' END,
				       CASE WHEN has_any_column_privilege($1, t.id, 'UPDATE') THEN 'UPDATE' END,
				       CASE WHEN has_table_privilege($1, t.id, 'DELETE') THEN 'DELETE' END,
				       CASE WHEN has_table_privilege($1, t.id, 'TRUNCATE') THEN 'TRUNCATE' END,
				       CASE WHEN has_table_privilege($1, t.id, 'TRIGGER') THEN 'TRIGGER' END,
				       CASE WHEN has_any_column_privilege($1, t.id, 'REFERENCES') THEN 'REFERENCES' END,
				       CASE WHEN current_setting('server_version_num')::int >= 170000 AND has_table_privilege($1, t.id, 'MAINTAIN') THEN 'MAINTAIN' END)
				  FROM (SELECT $2::regclass::oid AS id) t`, role, pgx.Identifier{schema, table}.Sanitize()).Scan(&has); err != nil {
				return err
			}
			if has != rights[table] {
				return fmt.Errorf("the role %q has %q on the table %s and should have %q: correct that as an administrator, also what it gets from PUBLIC", role, has, table, rights[table])
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("db: rights of the app: %w", err)
	}
	return nil
}

// ownsTables reports whether the role of pool can take the protection off the tables: because it
// owns them, their schema or the database, may become a role that does, or is an administrator.
func ownsTables(ctx context.Context, pool *pgxpool.Pool) (yes bool, err error) {
	err = pool.QueryRow(ctx, `
		SELECT r.rolsuper OR r.rolbypassrls OR EXISTS (
		       SELECT 1 FROM (
		              SELECT datdba FROM pg_database WHERE datname = current_database()
		              UNION SELECT nspowner FROM pg_namespace WHERE nspname = current_schema()
		              UNION SELECT relowner FROM pg_class WHERE relnamespace = current_schema()::regnamespace AND relkind IN ('r', 'p')
		       ) AS o (id) WHERE pg_has_role(r.oid, o.id, 'MEMBER'))
		  FROM pg_roles r WHERE r.rolname = current_user`).Scan(&yes)
	if err != nil {
		return false, fmt.Errorf("db: %w", err)
	}
	return yes, nil
}

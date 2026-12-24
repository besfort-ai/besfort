// Package db opens the Postgres pool and runs the migrations.
package db

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/pressly/goose/v3/lock"

	"github.com/besfort-ai/besfort/internal/config"
)

// TokenSource returns a short-lived password, for example an Entra access token.
type TokenSource func(ctx context.Context) (string, error)

// connectTimeout limits getting a token and, separately, opening a connection. A stopped
// Azure server swallows packets, and pgxpool finishes a connect in the background even when
// the caller gave up, so without a short limit hung connects would use up the small pool.
const connectTimeout = 10 * time.Second

// Open sets up the pool. It does not connect yet, so an error means wrong settings.
// With cfg.DBAuth "azure", tokens supplies the password for every new connection, so
// nothing secret is stored anywhere.
func Open(ctx context.Context, cfg config.Config, tokens TokenSource) (*pgxpool.Pool, error) {
	var pc *pgxpool.Config
	var err error
	switch cfg.DBAuth {
	case "azure":
		if tokens == nil {
			return nil, errors.New("db: azure auth needs a token source")
		}
		pc, err = pgxpool.ParseConfig(fmt.Sprintf("host=%s dbname=%s user=%s sslmode=verify-full",
			quote(cfg.PGHost), quote(cfg.PGDatabase), quote(cfg.PGUser)))
		if err != nil {
			return nil, fmt.Errorf("db: %w", err)
		}
		pc.BeforeConnect = func(ctx context.Context, cc *pgx.ConnConfig) error {
			ctx, cancel := context.WithTimeout(ctx, connectTimeout)
			defer cancel()
			tok, err := tokens(ctx)
			if err != nil {
				return fmt.Errorf("db: get token: %w", err)
			}
			cc.Password = tok
			return nil
		}
	default:
		pc, err = pgxpool.ParseConfig(cfg.DatabaseURL)
		if err != nil {
			return nil, fmt.Errorf("db: parse BESFORT_DATABASE_URL: %w", err)
		}
	}
	return open(ctx, pc, cfg.DBConnections)
}

func open(ctx context.Context, pc *pgxpool.Config, connections int) (*pgxpool.Pool, error) {
	if pc.ConnConfig.ConnectTimeout == 0 {
		pc.ConnConfig.ConnectTimeout = connectTimeout
	}
	// Few by default, because small Postgres servers allow few connections.
	pc.MaxConns = int32(cmp.Or(connections, 5)) //nolint:gosec // 100 at most
	pc.MaxConnIdleTime = 5 * time.Minute
	pc.MaxConnLifetime = 50 * time.Minute // Entra tokens live about an hour.
	return pgxpool.NewWithConfig(ctx, pc)
}

// ErrNewer says that the database is ahead of this program. An older program would work with rules
// that it does not know, for example let a person in again who was removed.
var ErrNewer = errors.New("db: a newer version of Besfort has already changed this database: start that version again, or go back with the backup from before the update")

// Migrate applies every pending migration under one Postgres advisory lock, so two
// replicas starting at once do not race.
func Migrate(ctx context.Context, pool *pgxpool.Pool, migrations fs.FS, log *slog.Logger) error {
	sqlDB := stdlib.OpenDBFromPool(pool)
	defer func() { _ = sqlDB.Close() }()
	return migrate(ctx, sqlDB, migrations, goose.DefaultTablename, log)
}

func migrate(ctx context.Context, sqlDB *sql.DB, migrations fs.FS, versions string, log *slog.Logger) error {
	locker, err := lock.NewPostgresSessionLocker()
	if err != nil {
		return err
	}
	p, err := goose.NewProvider(goose.DialectPostgres, sqlDB, migrations, goose.WithSessionLocker(locker), goose.WithTableName(versions))
	if err != nil {
		return fmt.Errorf("db: migrations: %w", err)
	}
	res, err := p.Up(ctx)
	for _, r := range res {
		log.Info("migration applied", "migration", r.Source.Version, "file", r.Source.Path, "took", r.Duration.String())
	}
	if err != nil {
		return fmt.Errorf("db: migrate: %w", err)
	}
	has, knows, err := p.GetVersions(ctx)
	if err != nil {
		return fmt.Errorf("db: migrate: %w", err)
	}
	if has > knows {
		return ErrNewer
	}
	return nil
}

func quote(s string) string {
	b := []byte{'\''}
	for _, r := range []byte(s) {
		if r == '\'' || r == '\\' {
			b = append(b, '\\')
		}
		b = append(b, r)
	}
	return string(append(b, '\''))
}

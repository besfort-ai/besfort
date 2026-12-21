// Command besfort-server runs the Besfort app: portal and sign-in.
//
//	besfort-server serve     serve, and run migrations as soon as the database answers
//	                         (the default)
//	besfort-server migrate   run migrations and exit
//	besfort-server version   print the version
package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/besfort-ai/besfort/internal/config"
	"github.com/besfort-ai/besfort/internal/db"
	"github.com/besfort-ai/besfort/migrations"
)

// version is set at build time with -ldflags "-X main.version=<commit>".
var version = ""

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	cmd := "serve"
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var err error
	switch cmd {
	case "serve":
		err = serve(ctx, log)
	case "migrate":
		err = migrateOnly(ctx, log)
	case "version":
		fmt.Println(buildVersion())
	default:
		err = fmt.Errorf("unknown command %q (serve, migrate, version)", cmd)
	}
	if err != nil {
		log.Error("stopped", "err", err)
		os.Exit(1)
	}
}

func buildVersion() string {
	if version != "" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, s := range bi.Settings {
			if s.Key == "vcs.revision" && len(s.Value) >= 12 {
				return s.Value[:12]
			}
		}
	}
	return "dev"
}

func openPool(ctx context.Context, cfg config.Config) (*pgxpool.Pool, error) {
	var tokens db.TokenSource
	if cfg.DBAuth == "azure" {
		var err error
		if tokens, err = db.AzureTokens(cfg.AzureClientID); err != nil {
			return nil, err
		}
	}
	return db.Open(ctx, cfg, tokens)
}

func migrateOnly(ctx context.Context, log *slog.Logger) error {
	cfg, err := config.FromEnv()
	if err != nil {
		return err
	}
	pool, err := openPool(ctx, cfg)
	if err != nil {
		return err
	}
	defer pool.Close()
	return db.Migrate(ctx, pool, migrations.FS, log)
}

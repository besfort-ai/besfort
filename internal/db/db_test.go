package db

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/internal/config"
)

// A connect that hangs must end on its own, or a few of them use up the pool for good.
func TestConnectHasTimeLimits(t *testing.T) {
	var limited bool
	noToken := errors.New("no token")
	pool, err := Open(context.Background(), config.Config{DBAuth: "azure", PGHost: "db.invalid", PGDatabase: "d", PGUser: "u"},
		func(ctx context.Context) (string, error) {
			end, ok := ctx.Deadline()
			limited = ok && time.Until(end) <= connectTimeout
			return "", noToken
		})
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if err := pool.Ping(context.Background()); !errors.Is(err, noToken) {
		t.Fatalf("ping = %v", err)
	}
	if !limited {
		t.Error("getting a token needs a time limit")
	}
	if got := pool.Config().ConnConfig.ConnectTimeout; got != connectTimeout {
		t.Errorf("connect timeout = %s", got)
	}

	own, err := Open(context.Background(), config.Config{DBAuth: "url", DatabaseURL: "postgres://u@127.0.0.1/d?connect_timeout=3"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer own.Close()
	if got := own.Config().ConnConfig.ConnectTimeout; got != 3*time.Second {
		t.Errorf("connect_timeout from the URL must win, got %s", got)
	}
}

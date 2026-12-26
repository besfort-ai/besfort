package main

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/hashicorp/go-retryablehttp"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/auth"
	"github.com/besfort-ai/besfort/internal/config"
	"github.com/besfort-ai/besfort/internal/db"
	"github.com/besfort-ai/besfort/internal/extra"
	"github.com/besfort-ai/besfort/internal/findings"
	"github.com/besfort-ai/besfort/internal/gateway"
	"github.com/besfort-ai/besfort/internal/names"
	"github.com/besfort-ai/besfort/internal/oauth"
	"github.com/besfort-ai/besfort/internal/people"
	"github.com/besfort-ai/besfort/internal/relays"
	"github.com/besfort-ai/besfort/internal/server"
	"github.com/besfort-ai/besfort/internal/store"
)

// Every try during start has a time limit, so a database or sign-in host that swallows
// packets cannot hold the start forever. The next try comes after a pause that doubles.
const (
	pingTimeout      = 25 * time.Second // longer than the token and connect limits in internal/db
	migrateTimeout   = 10 * time.Minute // longer than goose waits for another replica's lock
	discoveryTimeout = 15 * time.Second
	cleanUpEvery     = time.Hour
	firstPause       = time.Second
	maxPause         = 30 * time.Second
	shutdownTimeout  = 13 * time.Second
	numbersTimeout   = 4 * time.Second
	closeTimeout     = 2 * time.Second
)

// A stop takes 20 seconds at most, because many systems end a program soon after 30. This line does
// not compile when the three limits together are longer.
const _ = uint64(20*time.Second - shutdownTimeout - numbersTimeout - closeTimeout)

// app is the service between reading the settings and the end of the process.
type app struct {
	cfg     config.Config
	log     *slog.Logger
	pool    *pgxpool.Pool
	store   server.Store
	entra   *auth.EntraConfig  // nil when Microsoft sign-in is off
	google  *auth.GoogleConfig // nil when Google sign-in is off
	hub     *relays.Hub        // set by prepare, like gateway
	gateway *gateway.Gateway
	parts   []extra.Part // what this build adds

	migrate              func(context.Context) error // tests replace it
	documents            *retryablehttp.Client       // only tests set it, see oauth.New
	firstPause, maxPause time.Duration
	cleanUpEvery         time.Duration
	shutdownTimeout      time.Duration
}

func serve(ctx context.Context, log *slog.Logger) error {
	cfg, err := config.FromEnv()
	if err != nil {
		return err
	}
	a, err := newApp(ctx, cfg, log.With("stage", cfg.Stage, "version", buildVersion()))
	if err != nil {
		return err
	}
	ln, err := new(net.ListenConfig).Listen(ctx, "tcp", cfg.Addr)
	if err != nil {
		a.pool.Close()
		return err
	}
	return a.run(ctx, ln)
}

// registered returns what this build adds. A test puts other parts here.
var registered = extra.Registered

// newApp does everything that needs no network. An error here is a wrong setting that
// waiting cannot heal, so the process stops at once.
func newApp(ctx context.Context, cfg config.Config, log *slog.Logger) (*app, error) {
	a := &app{cfg: cfg, log: log, firstPause: firstPause, maxPause: maxPause, cleanUpEvery: cleanUpEvery, shutdownTimeout: shutdownTimeout, parts: registered()}
	if err := db.CheckParts(a.parts); err != nil {
		return nil, err
	}
	if cfg.InactiveMenuIgnored {
		log.Warn("BESFORT_INACTIVE_MENU is ignored on the prod stage")
	}
	if cfg.EntraClientID != "" {
		ecfg := auth.EntraConfig{
			ClientID:     cfg.EntraClientID,
			RedirectURL:  cfg.PublicURL.JoinPath("/auth/callback/microsoft").String(),
			ClientSecret: cfg.EntraClientSecret,
			Allowed:      cfg.TenantAllowed,
		}
		proof := "client secret"
		if cfg.EntraClientSecret == "" {
			proof = "managed identity"
			var err error
			if ecfg.Assertion, err = auth.ManagedIdentityAssertion(cfg.AzureClientID); err != nil {
				return nil, err
			}
		}
		if err := ecfg.Validate(); err != nil {
			return nil, err
		}
		log.Info("microsoft sign-in", "proof", proof) // never the secret itself
		a.entra = &ecfg
	}
	if cfg.GoogleClientID != "" {
		a.google = &auth.GoogleConfig{
			ClientID:     cfg.GoogleClientID,
			ClientSecret: cfg.GoogleClientSecret,
			RedirectURL:  cfg.PublicURL.JoinPath("/auth/callback/google").String(),
			Allowed:      cfg.GoogleAllowed,
		}
		if len(cfg.GoogleDomains) == 1 && cfg.GoogleDomains[0] != config.AnyTenant {
			a.google.Domain = cfg.GoogleDomains[0]
		}
		log.Info("google sign-in")
	}
	pool, err := openPool(ctx, cfg)
	if err != nil {
		return nil, err
	}
	if cfg.MigrateDatabaseURL != "" {
		owner, err := db.OpenOwner(ctx, cfg) // only to find a wrong address now
		if err != nil {
			pool.Close()
			return nil, err
		}
		owner.Close()
	}
	a.pool = pool
	a.store = store.New(pool)
	a.migrate = func(ctx context.Context) error {
		pctx, cancel := context.WithTimeout(ctx, pingTimeout)
		defer cancel()
		if err := pool.Ping(pctx); err != nil {
			return err
		}
		mctx, cancel := context.WithTimeout(ctx, migrateTimeout)
		defer cancel()
		return db.Prepare(mctx, cfg, pool, log, a.parts...)
	}
	return a, nil
}

// run serves on ln until ctx ends. It answers at once through a closed gate and opens the
// gate when prepare is done.
func (a *app) run(ctx context.Context, ln net.Listener) error {
	gate, err := server.NewGate(a.cfg, a.log, buildVersion())
	if err != nil {
		return err
	}
	hs := &http.Server{
		Handler:           gate,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	failed := make(chan error, 2) // the server and prepare can each send once
	go func() {
		a.log.Info("listening", "addr", ln.Addr().String(), "public_url", a.cfg.PublicURL.String())
		failed <- hs.Serve(ln)
	}()

	pctx, stopPrepare := context.WithCancel(ctx)
	defer stopPrepare()
	prepared := make(chan struct{})
	var added sync.WaitGroup // the work of added parts
	go func() {
		defer close(prepared)
		h, err := a.prepare(pctx)
		switch {
		case err == nil:
			gate.Open(h)
			a.log.Info("ready")
			a.hub.Ready() // not before: a copy that never gets ready must not take the relays
			added.Go(func() { extra.Run(pctx, a.parts, store.New(a.pool), a.log, a.maxPause) })
			a.cleanUp(pctx)
		case pctx.Err() == nil:
			failed <- err
		}
	}()

	var cause error
	select {
	case cause = <-failed:
	case <-ctx.Done():
	}
	a.log.Info("shutting down")
	stopPrepare()
	sctx, cancel := context.WithTimeout(context.Background(), a.shutdownTimeout)
	defer cancel()
	err = hs.Shutdown(sctx)
	a.writeNumbers(prepared)
	select {
	case <-prepared:
		if a.hub != nil {
			if err := a.hub.Wait(sctx); err != nil {
				a.log.Warn("a relay's connection did not end in time", "err", err)
				break // the pool would wait too
			}
		}
		ended := make(chan struct{})
		go func() { added.Wait(); close(ended) }()
		select {
		case <-ended:
			if err == nil {
				a.closePool()
			}
		case <-sctx.Done():
			a.log.Warn("the work of an added part did not end in time")
		}
	case <-sctx.Done():
		// Closing the pool would wait for the stuck connection. The process ends anyway.
		a.log.Warn("start-up work did not stop in time")
	}
	if cause != nil {
		return cause
	}
	return err
}

// writeNumbers writes down the refused calls that are only counted. It has a time of its own, because
// one slow request can use up the time for the others.
func (a *app) writeNumbers(prepared <-chan struct{}) {
	ctx, cancel := context.WithTimeout(context.Background(), numbersTimeout)
	defer cancel()
	select {
	case <-prepared:
	case <-ctx.Done():
		return // start-up work or the hourly clean-up hangs, and run says so
	}
	if a.gateway == nil {
		return
	}
	if err := a.gateway.Close(ctx); err != nil {
		a.log.Error("the number of refused calls was not recorded", "err", err)
	}
}

// closePool closes the connections to the database. A database that does not answer any more
// must not keep the process: all requests are finished, and the process ends anyway.
func (a *app) closePool() {
	closed := make(chan struct{})
	go func() {
		a.pool.Close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(closeTimeout):
		a.log.Warn("the database did not answer while closing its connections")
	}
}

// prepare waits for the database, applies the migrations (they also set up Row-Level
// Security), sets up sign-in and returns the real handler. It retries until ctx ends.
func (a *app) prepare(ctx context.Context) (http.Handler, error) {
	if err := a.retry(ctx, "database and migrations", a.migrate); err != nil {
		return nil, err
	}
	var providers []auth.Provider
	if a.entra != nil {
		var entra *auth.Entra
		err := a.retry(ctx, "microsoft sign-in", func(ctx context.Context) (err error) {
			ctx, cancel := context.WithTimeout(ctx, discoveryTimeout)
			defer cancel()
			entra, err = auth.NewEntra(ctx, *a.entra)
			return err
		})
		if err != nil {
			return nil, err
		}
		providers = append(providers, entra)
	}
	if a.google != nil {
		var google *auth.Google
		err := a.retry(ctx, "google sign-in", func(ctx context.Context) (err error) {
			ctx, cancel := context.WithTimeout(ctx, discoveryTimeout)
			defer cancel()
			google, err = auth.NewGoogle(ctx, *a.google)
			return err
		})
		if err != nil {
			return nil, err
		}
		providers = append(providers, google)
	}
	if a.cfg.DevSignIn {
		a.log.Warn("dev sign-in is on: anyone who reaches this server can sign in as anyone")
		providers = append(providers, &auth.Dev{})
	}
	trail := audit.New(store.New(a.pool))
	srv, err := server.New(a.cfg, a.store, trail, a.log, buildVersion(), providers...)
	if err != nil {
		return nil, err
	}
	// ctx ends first when the process stops, so every relay connects to its successor soon.
	hub, err := relays.New(ctx, store.New(a.pool), trail, a.cfg.PublicURL.String(), a.log)
	if err != nil {
		return nil, err
	}
	a.hub = hub
	a.gateway = gateway.New(hub, trail, store.New(a.pool), a.log, buildVersion())
	clients, err := oauth.New(ctx, a.cfg.PublicURL, store.New(a.pool), a.log, a.cfg.StillAllowed, a.documents)
	if err != nil {
		return nil, err
	}
	srv.WithRelays(hub).WithAIAccess(a.gateway).WithPeople(people.New(store.New(a.pool), trail)).WithFindings(findings.New(store.New(a.pool), trail)).WithNames(names.New(store.New(a.pool), trail)).ConnectClients(clients)
	srv.WithSecretEnds(a.cfg.EntraSecretEnds)
	if a.cfg.CertificateFrom != "" {
		c := &server.Certificate{}
		go c.Watch(ctx, a.cfg.CertificateFrom, a.cfg.PublicURL.Hostname(), time.Hour, a.log)
		srv.WithCertificate(c)
	}
	if err := srv.WithExtra(a.parts, store.New(a.pool)); err != nil {
		return nil, err
	}
	return srv.Handler(), nil
}

// retry calls try until it works. It returns an error only when ctx ends.
func (a *app) retry(ctx context.Context, what string, try func(context.Context) error) error {
	pause := a.firstPause
	for n := 1; ; n++ {
		err := try(ctx)
		if err == nil {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		a.log.Warn("not ready yet", "waiting_for", what, "try", n, "next_try_in", pause.String(), "err", err)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(pause):
		}
		pause = min(pause*2, a.maxPause)
	}
}

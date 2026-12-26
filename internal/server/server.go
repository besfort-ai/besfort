// Package server wires the portal's HTTP routes and middleware.
package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/a-h/templ"

	"github.com/besfort-ai/relay/pkg/link"

	"github.com/besfort-ai/besfort/internal/auth"
	"github.com/besfort-ai/besfort/internal/config"
	"github.com/besfort-ai/besfort/internal/extra"
	"github.com/besfort-ai/besfort/internal/oauth"
	"github.com/besfort-ai/besfort/internal/release"
	"github.com/besfort-ai/besfort/internal/store"
	"github.com/besfort-ai/besfort/web"
	"github.com/besfort-ai/besfort/web/views"
)

// Store is what the handlers need from the database.
type Store interface {
	Ping(ctx context.Context) error
	UpsertUser(ctx context.Context, id store.Identity) (store.User, error)
	CreateSession(ctx context.Context, u store.User) (string, time.Time, error)
	UserBySession(ctx context.Context, token string) (store.User, error)
	RevokeSession(ctx context.Context, token string) error
	SignIns(ctx context.Context, u store.User, token string) ([]store.SignIn, error)
	EndSignIns(ctx context.Context, u store.User, keep string) (int64, error)
	SaveLoginState(ctx context.Context, ls store.LoginState) (string, error)
	TakeLoginState(ctx context.Context, state string) (store.LoginState, error)
}

// Server is the portal.
type Server struct {
	cfg         config.Config
	store       Store
	audit       AuditLog
	relays      Relays       // nil until WithRelays
	ai          AIAccess     // nil until WithAIAccess
	people      People       // nil until WithPeople
	findings    Findings     // nil until WithFindings
	names       DeviceNames  // nil until WithNames
	certificate *Certificate // nil until WithCertificate
	secretEnds  time.Time    // zero until WithSecretEnds
	chains      sync.Map     // organization id to *chainCheck
	providers   map[string]auth.Provider
	order       []string
	log         *slog.Logger
	visitors    *visitors
	crowd       *crowd
	assets      views.Assets
	static      http.Handler
	version     string
	release     release.Version
	oauth       *oauth.Server // nil when AI clients can't connect
	extra       []extra.Part  // see WithExtra
	extraDB     Tenants

	// How long a page may wait for the database and the identity provider, and how long the check
	// of a whole chain may take. Both end before the server stops writing an answer, so a database
	// that went silent still leads to a page that says so.
	pageLimit, chainLimit time.Duration
	chainPart             time.Duration // how long the check of a chain goes on before the page says how far it is
}

// New builds the server. providers are shown in the given order.
func New(cfg config.Config, st Store, trail AuditLog, log *slog.Logger, version string, providers ...auth.Provider) (*Server, error) {
	sub, err := fs.Sub(web.Static, "static")
	if err != nil {
		return nil, err
	}
	is, err := release.Of(version)
	if err != nil {
		return nil, err
	}
	s := &Server{
		cfg:       cfg,
		store:     st,
		audit:     trail,
		providers: map[string]auth.Provider{},
		log:       log,
		visitors:  newVisitors(cfg.Proxies),
		crowd:     newCrowd(),
		static:    http.StripPrefix("/static/", http.FileServerFS(sub)),
		version:   version,
		release:   is,

		pageLimit:  15 * time.Second,
		chainLimit: 20 * time.Second,
		chainPart:  2 * time.Second,
	}
	for _, p := range providers {
		s.providers[p.ID()] = p
		s.order = append(s.order, p.ID())
	}
	s.assets = views.Assets{
		CSS:  assetURL(sub, "app.css"),
		HTMX: assetURL(sub, "htmx-2.0.11.min.js"),
		App:  assetURL(sub, "app.js"),
	}
	return s, nil
}

func limited(limit time.Duration, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), limit)
		defer cancel()
		h(w, r.WithContext(ctx))
	}
}

// Handler returns the full handler with middleware.
func (s *Server) Handler() http.Handler {
	mux := s.routes()
	s.extraRoutes(mux)

	// Go's own cross-origin check on every unsafe method: blocks login CSRF
	// and any cross-site form post, without tokens in every form.
	cop := http.NewCrossOriginProtection()
	h := s.smallForms(cop.Handler(mux))
	h = s.fewAtOnce(h)
	h = s.securityHeaders(h)
	h = s.recoverer(h)
	h = s.accessLog(h)
	return h
}

// routes has the addresses of the app itself.
func (s *Server) routes() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.healthz)
	mux.HandleFunc("GET /readyz", s.readyz)
	mux.Handle("GET /static/", s.cacheStatic(s.static))

	mux.HandleFunc("GET /{$}", limited(s.pageLimit, s.home))
	mux.HandleFunc("GET /audit", limited(s.pageLimit, s.auditList))
	mux.HandleFunc("GET /audit/{number}", limited(s.pageLimit, s.auditRecord))
	mux.HandleFunc("GET /audit/{number}/chain", limited(s.chainLimit*5/4, s.auditRecord))
	mux.HandleFunc("GET /signin", limited(s.pageLimit, s.signInPage))
	mux.HandleFunc("POST /signin/{provider}", limited(s.pageLimit, s.startSignIn))
	mux.HandleFunc("GET /auth/callback/{provider}", limited(s.pageLimit, s.callback))
	mux.HandleFunc("POST /signout", limited(s.pageLimit, s.signOut))
	mux.HandleFunc("GET /sign-ins", limited(s.pageLimit, s.signInsPage))
	mux.HandleFunc("POST /sign-ins/end", limited(s.pageLimit, s.signInsEnd))
	if s.oauth != nil {
		s.clientRoutes(mux)
	}
	if s.relays != nil {
		mux.Handle(link.EnrollPath, s.relays)
		mux.Handle(link.LinkPath, s.relays)
		mux.HandleFunc("GET /devices", limited(s.pageLimit, s.devicesPage))
		mux.HandleFunc("GET /devices/device", limited(s.pageLimit, s.devicePage))
		if s.names != nil {
			mux.HandleFunc("POST /devices/device/name", limited(s.pageLimit, s.nameDevice))
		}
		mux.HandleFunc("GET /questions", limited(s.pageLimit, s.askPage))
		mux.HandleFunc("GET /relay", limited(s.pageLimit, s.relayPage))
		mux.HandleFunc("POST /relay/code", limited(s.pageLimit, s.relayCode))
		mux.HandleFunc("POST /relay/disconnect", limited(s.pageLimit, s.relayDisconnect))
	}
	if s.people != nil {
		mux.HandleFunc("GET /users", limited(s.pageLimit, s.usersPage))
		mux.HandleFunc("POST /users/{id}/role", limited(s.pageLimit, s.userRole))
		mux.HandleFunc("POST /users/{id}/remove", limited(s.pageLimit, s.userRemove))
		mux.HandleFunc("POST /users/{id}/restore", limited(s.pageLimit, s.userRestore))
		mux.HandleFunc("POST /users/{id}/signout", limited(s.pageLimit, s.userSignOut))
	}
	if s.ai != nil {
		mux.HandleFunc("POST /relay/pause", limited(s.pageLimit, s.pauseAI))
		mux.HandleFunc("POST /relay/resume", limited(s.pageLimit, s.resumeAI))
		mux.HandleFunc("POST "+reviewPath, s.reviewDevice)
		mux.HandleFunc("POST "+decidePath, s.decideRule)
		mux.Handle("GET "+decidePath, http.RedirectHandler("/devices", http.StatusSeeOther)) // the answer has no address
		if s.findings != nil {
			mux.HandleFunc("GET /devices/findings", limited(s.pageLimit, s.findingsPage))
			mux.HandleFunc("POST "+acceptPath, limited(s.pageLimit, s.findingAccept))
			mux.HandleFunc("POST /devices/findings/{id}/open", limited(s.pageLimit, s.findingOpen))
			mux.HandleFunc("POST /devices/findings/open", limited(s.pageLimit, s.findingsOpen))
		}
		mux.Handle("GET /devices/review", http.RedirectHandler("/devices", http.StatusSeeOther)) // the result has no address
	}
	if _, ok := s.providers["dev"]; ok {
		mux.HandleFunc("GET /dev/signin", s.devSignInPage)
		mux.HandleFunc("POST /dev/signin", s.devSignInPost)
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		s.problem(w, r, http.StatusNotFound, "Not found", "There is no page at this address. Is it typed right? The start page leads to every other one.")
	})
	return mux
}

func (s *Server) page(title string) views.Page {
	p := views.Page{Title: title, Stage: s.cfg.Stage, Assets: s.assets, Inside: s.cfg.OnlyInside, Version: s.release}
	for _, e := range s.cfg.InactiveMenu {
		p.Inactive = append(p.Inactive, views.MenuEntry(e))
	}
	return p
}

func (s *Server) render(w http.ResponseWriter, r *http.Request, status int, c templ.Component) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	// The time for the database may be over, and the page that says so must still be drawn.
	if err := c.Render(context.WithoutCancel(r.Context()), w); err != nil {
		s.log.ErrorContext(r.Context(), "render failed", "err", err)
	}
}

func (s *Server) problem(w http.ResponseWriter, r *http.Request, status int, title, msg string) {
	way := views.Way{URL: "/", Text: "Back to the start"}
	switch status {
	case http.StatusServiceUnavailable, http.StatusTooManyRequests:
		if again := ownPage(r.URL.RequestURI()); r.Method == http.MethodGet && again != "/" {
			way = views.Way{URL: again, Text: "Try again"}
		}
	}
	s.problemWay(w, r, status, title, msg, way)
}

// problemWay is problem with a way on that fits better than the start page.
func (s *Server) problemWay(w http.ResponseWriter, r *http.Request, status int, title, msg string, way views.Way) {
	// A missing page or a wrong click has nothing to do with the server's setup.
	help := status == http.StatusServiceUnavailable || status == http.StatusInternalServerError || title == noClient
	s.render(w, r, status, views.Problem(s.page(title), title, msg, way, help))
}

// back is the way to the form that somebody has to fill in differently. With what they typed, see app.js.
func back(r *http.Request) views.Way { return views.Way{URL: pageOf(r), Text: "Go back", Back: true} }

func (s *Server) healthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	says := "ok\n"
	if s.cfg.ShowVersion {
		says = "ok " + s.version + "\n"
	}
	_, _ = w.Write([]byte(says))
}

// readyz also checks the database, so it can say 503 while healthz says ok.
func (s *Server) readyz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if err := s.store.Ping(ctx); err != nil {
		s.log.WarnContext(r.Context(), "database not ready", "err", err)
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("database not reachable\n"))
		return
	}
	_, _ = w.Write([]byte("ready\n"))
}

func (s *Server) cacheStatic(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("v") != "" {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			w.Header().Set("Cache-Control", "public, max-age=300")
		}
		h.ServeHTTP(w, r)
	})
}

// assetURL adds a content hash, so a new release never serves a stale file from cache.
func assetURL(fsys fs.FS, name string) string {
	b, err := fs.ReadFile(fsys, name)
	if err != nil {
		return "/static/" + name
	}
	sum := sha256.Sum256(b)
	return "/static/" + name + "?v=" + hex.EncodeToString(sum[:6])
}

// isRefusal tells sign-in failures we explain from real errors.
func isRefusal(provider string, err error) (string, bool) {
	google := provider == "google"
	switch {
	case errors.Is(err, auth.ErrPrivateAccount):
		return "This is a private Google account. Sign in with the account of your organization.", true
	case google && errors.Is(err, auth.ErrNoMFA):
		return "Google does not say that you signed in with multi-factor authentication. Turn on 2-Step Verification in your Google account. Then open a private browser window and sign in with your password and the second step. A passkey alone may not be enough.", true
	case google && errors.Is(err, auth.ErrMFAUnknown):
		return "Google did not say whether you used multi-factor authentication. Open a private browser window and sign in again. If this page comes back, whoever runs the server has to verify the app at Google and turn on \"Authentication strength claims\" there.", true
	case errors.Is(err, auth.ErrTenantNotAllowed):
		return "Your organization may not sign in to Besfort. Did you choose the right account? If yes, ask whoever runs the server to allow your organization.", true
	case errors.Is(err, auth.ErrNoMFA):
		return "Microsoft signed you in without multi-factor authentication. Open a private browser window and sign in with a passkey or the Microsoft Authenticator app. If that does not help, ask whoever manages Microsoft 365 in your organization to require MFA for Besfort.", true
	case errors.Is(err, auth.ErrMFAUnknown):
		return "Microsoft did not say whether you used multi-factor authentication. Whoever runs the server has to add the \"amr\" claim to the app registration of Besfort.", true
	}
	return "", false
}

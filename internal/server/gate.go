package server

import (
	"log/slog"
	"net/http"
	"sync/atomic"

	"github.com/besfort-ai/besfort/internal/config"
	"github.com/besfort-ai/besfort/internal/oauth"
)

// Gate answers from the first second, while the database and the sign-in setup are still
// on their way. Until Open it only knows /healthz (ok), /readyz (503) and one "starting"
// page (503) for everything else, for AI clients as plain text. It holds no store and no sign-in provider, so nothing can
// sign in, use a session or read data before the real handler is there.
type Gate struct {
	starting http.Handler
	ready    atomic.Pointer[http.Handler]
}

// NewGate returns a closed gate.
func NewGate(cfg config.Config, log *slog.Logger, version string) (*Gate, error) {
	// No store and no providers on purpose: startingHandler has no route that needs them.
	s, err := New(cfg, nil, nil, log, version)
	if err != nil {
		return nil, err
	}
	return &Gate{starting: s.startingHandler()}, nil
}

// Open switches every new request to h. The gate never closes again.
func (g *Gate) Open(h http.Handler) { g.ready.Store(&h) }

// ServeHTTP implements http.Handler.
func (g *Gate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h := g.ready.Load(); h != nil {
		(*h).ServeHTTP(w, r)
		return
	}
	g.starting.ServeHTTP(w, r)
}

func (s *Server) startingHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.healthz)
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("starting\n"))
	})
	// An AI client shows people the text that it gets, so it gets no page. These are the addresses that only a client asks.
	for _, path := range []string{oauth.MCPPath, oauth.TokenPath, oauth.RevokePath, oauth.ServerMetadataPath, oauth.ResourceMetadataPath} {
		mux.HandleFunc(path, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Retry-After", "60")
			http.Error(w, "Besfort is starting. Try again in a minute. If it stays like this, tell whoever runs this server.", http.StatusServiceUnavailable)
		})
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		h := w.Header()
		h.Set("Content-Type", "text/html; charset=utf-8")
		h.Set("Cache-Control", "no-store")
		h.Set("Retry-After", "60")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(startingPage))
	})
	return s.accessLog(s.recoverer(s.securityHeaders(s.fewAtOnce(mux))))
}

// startingPage loads nothing else, because static files also answer 503 until Open.
const startingPage = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Starting · Besfort</title>
</head>
<body>
<h1>Besfort is starting</h1>
<p>Try again in a minute.</p>
</body>
</html>
`

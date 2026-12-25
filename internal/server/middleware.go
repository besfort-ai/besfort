package server

import (
	"errors"
	"log/slog"
	"net/http"
	"runtime/debug"
	"strings"
	"time"

	"github.com/besfort-ai/relay/pkg/link"

	"github.com/besfort-ai/besfort/internal/oauth"
)

// securityHeaders sets a strict policy on every response.
func (s *Server) securityHeaders(next http.Handler) http.Handler {
	formAction := "'self'"
	if _, ok := s.providers["microsoft"]; ok {
		// Chrome applies form-action to the redirect after a form post, and the sign-in
		// button posts to us and is redirected to Microsoft.
		formAction += " https://login.microsoftonline.com"
	}
	if _, ok := s.providers["google"]; ok {
		formAction += " https://accounts.google.com"
	}
	csp := strings.Join([]string{
		"default-src 'none'",
		"script-src 'self'",
		"style-src 'self'",
		"img-src 'self' data:",
		"connect-src 'self'",
		"font-src 'self'",
		"form-action " + formAction,
		"frame-ancestors 'none'",
		"base-uri 'none'",
	}, "; ")
	secure := s.cfg.SecureCookies()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
		if secure {
			h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		}
		next.ServeHTTP(w, r)
	})
}

// maxForm is the largest form of a page, in bytes. The largest one is the request of an AI client.
const maxForm = 16 << 10

// maxDeviceForm is the same for the two forms with a choice of up to 500 devices, and for the one that accepts a
// finding about many rules. All are read only for a person who is signed in.
const maxDeviceForm = 512 << 10

// smallForms gives every request a size. The addresses for relays and for the calls of AI clients
// carry more than a form and have a limit of their own.
func (s *Server) smallForms(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case oauth.MCPPath, link.EnrollPath, link.LinkPath:
		default:
			most := int64(maxForm)
			if r.URL.Path == oauth.AuthorizePath || r.URL.Path == acceptPath || strings.HasPrefix(r.URL.Path, clientsPath+"/") && strings.HasSuffix(r.URL.Path, "/devices") {
				most = maxDeviceForm
			}
			if r.URL.Path == reviewPath {
				most = maxReviewForm
			}
			r.Body = http.MaxBytesReader(w, r.Body, most)
		}
		next.ServeHTTP(w, r)
	})
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// accessLog writes one line per request. It never logs query strings, because sign-in
// callbacks carry codes and state there.
func (s *Server) accessLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w}
		next.ServeHTTP(sw, r)
		if r.URL.Path == "/healthz" {
			return
		}
		s.log.LogAttrs(r.Context(), slog.LevelInfo, "request",
			slog.String("method", short(r.Method)),
			slog.String("path", short(r.URL.Path)),
			slog.Int("status", sw.status),
			slog.Duration("took", time.Since(start)),
			slog.String("ip", s.visitors.address(r)),
		)
	})
}

// short cuts a text from outside for the log.
func short(s string) string {
	if len(s) > 300 {
		return s[:300] + "..."
	}
	return s
}

// crashed answers after a panic. A program gets one line, and so does a browser when the page itself is what fails.
func (s *Server) crashed(w http.ResponseWriter, r *http.Request) {
	const what = "Go back and try again. If it happens again, whoever runs the server finds the cause in its log."
	plain := func() { http.Error(w, "Something went wrong in Besfort. "+what, http.StatusInternalServerError) }
	if !strings.Contains(r.Header.Get("Accept"), "text/html") {
		plain()
		return
	}
	defer func() {
		if recover() != nil {
			plain()
		}
	}()
	s.problem(w, r, http.StatusInternalServerError, "Something went wrong", what)
}

func (s *Server) recoverer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil {
				if err, ok := v.(error); ok && errors.Is(err, http.ErrAbortHandler) {
					panic(v)
				}
				s.log.ErrorContext(r.Context(), "panic", "value", v, "stack", string(debug.Stack()))
				s.crashed(w, r)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

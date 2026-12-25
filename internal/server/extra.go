package server

import (
	"context"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/besfort-ai/besfort/internal/extra"
	"github.com/besfort-ai/besfort/internal/store"
	"github.com/besfort-ai/besfort/web/views"
)

// Tenants runs fn in a transaction that sees only one organization. *store.Store implements it.
type Tenants interface {
	InTenant(ctx context.Context, tenantID string, fn func(tx pgx.Tx) error) error
}

// WithExtra adds the pages of parts. Call it after all others and before Handler. It refuses a page
// at an address that is taken.
func (s *Server) WithExtra(parts []extra.Part, db Tenants) (err error) {
	if err := extra.Check(parts); err != nil {
		return err
	}
	mux := s.routes()
	for _, p := range parts {
		paths := []string{"/" + p.Name, "/" + p.Name + "/x"}
		for _, g := range p.Pages {
			_, pattern, _ := strings.Cut(g.Pattern, " ")
			paths = append(paths, partRE.ReplaceAllString(pattern, "x"))
		}
		// The steps of a sign-in are not whole pages, so asking for one does not find them all.
		taken := ownPage("/"+p.Name) == "/" || p.Name == "oauth"
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			for _, to := range paths {
				_, found := mux.Handler(&http.Request{Method: method, URL: &url.URL{Path: to}})
				taken = taken || found != "/"
			}
		}
		if taken {
			return fmt.Errorf("added part %q: the app has pages at /%s already", p.Name, p.Name)
		}
	}
	defer func() {
		if v := recover(); v != nil { // net/http does that when two addresses mean the same
			err = fmt.Errorf("added pages: %v", v)
		}
	}()
	for _, p := range parts {
		for _, g := range p.Pages {
			mux.HandleFunc(g.Pattern, http.NotFound)
		}
	}
	s.extra, s.extraDB = parts, db
	return nil
}

var partRE = regexp.MustCompile(`\{[^}]*\}`)

func (s *Server) extraRoutes(mux *http.ServeMux) {
	for _, p := range s.extra {
		for _, g := range p.Pages {
			mux.HandleFunc(g.Pattern, limited(s.pageLimit, func(w http.ResponseWriter, r *http.Request) { s.extraPage(w, r, p, g) }))
		}
	}
}

// extraMenu returns the entries that u may open.
func (s *Server) extraMenu(u views.User) (list []views.MenuLink) {
	for _, p := range s.extra {
		for _, g := range p.Pages {
			if g.Menu != "" && (g.Role == store.Viewer || u.Role == store.Admin) {
				_, to, _ := strings.Cut(g.Pattern, " ")
				list = append(list, views.MenuLink{Path: to, Name: g.Menu})
			}
		}
	}
	return list
}

// entry is the address of the menu entry that a page belongs to: its own, or the first one of its part.
func entry(p extra.Part, g extra.Page) string {
	i := slices.IndexFunc(p.Pages, func(x extra.Page) bool { return x.Menu != "" })
	if g.Menu == "" && i >= 0 {
		g = p.Pages[i]
	}
	_, to, _ := strings.Cut(g.Pattern, " ")
	return to
}

// within reports whether an address leads to a page of the part with this name. It can hold
// something that a visitor wrote, so it must not lead anywhere else, also not with "..".
func within(part, to string) bool {
	u, err := url.Parse(to)
	// http.Redirect cleans everything before the "?", also what stands behind a "#". Spaces at the end
	// are cut off when the header is sent.
	sent, _, _ := strings.Cut(to, "?")
	return err == nil && strings.TrimSpace(to) == to && ownPage(to) == to && path.Clean(sent) == sent && path.Clean(u.Path) == u.Path &&
		(u.Path == "/"+part || strings.HasPrefix(u.Path, "/"+part+"/"))
}

func (s *Server) extraPage(w http.ResponseWriter, r *http.Request, part extra.Part, g extra.Page) {
	u := s.needUser(w, r)
	if u == nil {
		return
	}
	// The role in the page is a promise of the part, so everything but "viewer" needs an admin.
	if g.Role != store.Viewer && u.Role != store.Admin {
		s.problem(w, r, http.StatusForbidden, "Only an admin can do this", "Ask an admin of your organization.")
		return
	}
	in := r.Clone(r.Context())
	in.Header.Del("Cookie")
	a, err := g.Serve(r.Context(), extra.Visit{User: *u, Request: in, DB: func(ctx context.Context, fn func(tx pgx.Tx) error) error {
		return s.extraDB.InTenant(ctx, u.TenantID, fn)
	}})
	switch {
	case errors.Is(err, store.ErrNotFound):
		s.problem(w, r, http.StatusNotFound, "Not found", "There is nothing at this address.")
	case err != nil:
		s.log.ErrorContext(r.Context(), "an added page failed", "part", part.Name, "page", g.Pattern, "err", err)
		s.problem(w, r, http.StatusServiceUnavailable, "Not available right now", "This page does not work at the moment. Try again in a minute.")
	case a.File != nil:
		w.Header().Set("Content-Type", a.File.Type)
		w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": a.File.Name}))
		w.Header().Set("Content-Length", strconv.Itoa(len(a.File.Data)))
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(a.File.Data)
	case a.Content != nil:
		if p, ok := s.userPage(w, r, u, g.Title, entry(part, g)); ok {
			s.render(w, r, http.StatusOK, views.ExtraPage(p, viewUser(*u), a.Content))
		}
	case within(part.Name, a.GoTo):
		http.Redirect(w, r, a.GoTo, http.StatusSeeOther)
	default:
		s.log.ErrorContext(r.Context(), "an added page has no answer", "part", part.Name, "page", g.Pattern)
		s.problem(w, r, http.StatusInternalServerError, "Not available right now", "This page does not work. Tell whoever runs the server. The cause is in its log.")
	}
}

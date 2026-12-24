// Package extra lets a build add its own pages to the app, with their tables and background work.
//
// Such a build adds a package that calls Register, and one file in cmd/besfort-server that imports
// it. Without one, the app has only its own pages.
package extra

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/a-h/templ"
	"github.com/jackc/pgx/v5"

	"github.com/besfort-ai/besfort/internal/store"
)

// Part is what a build adds, under one name.
type Part struct {
	// Name is the first part of all its addresses and tables: small letters and digits. The part
	// "stock" has the pages /stock and /stock/..., and the tables stock_...
	Name  string
	Pages []Page

	// Migrations makes and changes its tables (goose, .sql). The versions stand in the table
	// <name>_db_version, so they have nothing to do with those of the app. Every table needs a column
	// tenant_id, ENABLE and FORCE ROW LEVEL SECURITY, and the same policy as the table users. The app
	// checks that, but only in its own schema: never make a table in another one.
	Migrations fs.FS
	// Rights is everything that the app does with each of its tables, like "SELECT, INSERT".
	Rights map[string]string

	// Work runs beside the pages: from when the app is ready until ctx ends. It has to return soon
	// then. When it returns an error or crashes, it starts again after a pause. Several copies of the
	// app can run at the same time, and each one runs it.
	Work func(ctx context.Context, e Env) error
}

// Page is a page, or the target of a form.
type Page struct {
	Pattern string // as in net/http, with the method: "GET /stock", "POST /stock/{id}/order"
	Role    string // who may open it: store.Viewer means everybody in the organization, store.Admin only admins
	Title   string
	Menu    string // the entry in the menu, only for a GET without {}; empty for none
	Serve   func(ctx context.Context, v Visit) (Answer, error)
}

// Visit is a request that has passed the sign-in and the check of the role.
type Visit struct {
	User    store.User
	Request *http.Request // without the cookies
	DB      DB
}

// DB reaches the rows of one organization. *store.Store has the same for the work beside the pages.
type DB func(ctx context.Context, fn func(tx pgx.Tx) error) error

// Env is what the work beside the pages gets.
type Env struct {
	Store *store.Store // InTenant and Tenants
	Log   *slog.Logger
}

// Answer is one of the three below. The headers are always those of the app.
type Answer struct {
	Content templ.Component // drawn in the frame of the app; after new class names run scripts/generate.sh
	GoTo    string          // the address of another page of the same part, after a form
	File    *File           // a download
}

// File is a download.
type File struct {
	Name string
	Type string // like "text/csv; charset=utf-8"
	Data []byte
}

var registered []Part

// Register adds a part. Call it from an init function.
func Register(p Part) { registered = append(registered, p) }

// Registered returns the parts of this build.
func Registered() []Part { return registered }

var (
	nameRE    = regexp.MustCompile(`^[a-z][a-z0-9]{1,19}$`)
	patternRE = regexp.MustCompile(`^(GET|POST) (/[a-z0-9]+)(/[a-zA-Z0-9{}_.-]+)*$`)
)

// Check finds what is wrong with the parts, before the app starts.
func Check(parts []Part) error {
	var errs []error
	names := map[string]bool{}
	for _, p := range parts {
		bad := func(format string, a ...any) {
			errs = append(errs, fmt.Errorf("added part %q: "+format, append([]any{p.Name}, a...)...))
		}
		if !nameRE.MatchString(p.Name) {
			bad("a name has 2 to 20 small letters and digits, and begins with a letter")
			continue
		}
		if names[p.Name] {
			bad("there are two with this name")
		}
		names[p.Name] = true
		for _, g := range p.Pages {
			m := patternRE.FindStringSubmatch(g.Pattern)
			switch {
			case m == nil || m[2] != "/"+p.Name:
				bad("the address %q has to look like \"GET /%s\" or \"POST /%s/...\"", g.Pattern, p.Name, p.Name)
			case g.Role != store.Viewer && g.Role != store.Admin:
				bad("%s does not say who may open it: its role is %q", g.Pattern, g.Role)
			case g.Serve == nil || g.Title == "":
				bad("%s needs a title and a function", g.Pattern)
			case g.Menu != "" && (m[1] != http.MethodGet || strings.Contains(g.Pattern, "{")):
				bad("%s can't be in the menu", g.Pattern)
			}
		}
		if (p.Migrations == nil) != (len(p.Rights) == 0) {
			bad("migrations and rights belong together")
		}
		for table := range p.Rights {
			if !strings.HasPrefix(table, p.Name+"_") || table == p.VersionTable() {
				bad("the name of the table %q has to begin with %s_ and can't be %s", table, p.Name, p.VersionTable())
			}
		}
	}
	return errors.Join(errs...)
}

// VersionTable holds the versions of the migrations of this part.
func (p Part) VersionTable() string { return p.Name + "_db_version" }

// Run runs the work of all parts until ctx ends, and returns when all of it has ended.
func Run(ctx context.Context, parts []Part, s *store.Store, log *slog.Logger, pause time.Duration) {
	done := make(chan struct{})
	n := 0
	for _, p := range parts {
		if p.Work == nil {
			continue
		}
		n++
		go func() {
			defer func() { done <- struct{}{} }()
			log := log.With("part", p.Name)
			for ctx.Err() == nil {
				err := once(ctx, p, Env{Store: s, Log: log})
				if err == nil || ctx.Err() != nil {
					return
				}
				log.Error("the work beside the pages stopped", "err", err, "again_in", pause.String())
				select {
				case <-ctx.Done():
				case <-time.After(pause):
				}
			}
		}()
	}
	for range n {
		<-done
	}
}

func once(ctx context.Context, p Part, e Env) (err error) {
	defer func() {
		if v := recover(); v != nil {
			err = fmt.Errorf("crash: %T", v) // the value itself can hold data of an organization
		}
	}()
	return p.Work(ctx, e)
}

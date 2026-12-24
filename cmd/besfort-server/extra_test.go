package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/a-h/templ"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/besfort-ai/besfort/internal/config"
	"github.com/besfort-ai/besfort/internal/dbtest"
	"github.com/besfort-ai/besfort/internal/extra"
	"github.com/besfort-ai/besfort/internal/store"
)

const stockTable = `-- +goose Up
CREATE TABLE stock_items (tenant_id uuid NOT NULL REFERENCES tenants (id), name text NOT NULL);
ALTER TABLE stock_items ENABLE ROW LEVEL SECURITY;
ALTER TABLE stock_items FORCE ROW LEVEL SECURITY;
CREATE POLICY own ON stock_items USING (tenant_id = NULLIF(current_setting('besfort.tenant_id', true), '')::uuid);
`

// stock is a made-up part: a list that everybody sees and can add to, and a page for admins.
func stock(work func(context.Context, extra.Env) error) extra.Part {
	list := func(ctx context.Context, v extra.Visit) (names []string, err error) {
		err = v.DB(ctx, func(tx pgx.Tx) error {
			rows, err := tx.Query(ctx, `SELECT name FROM stock_items ORDER BY name`)
			if err != nil {
				return err
			}
			names, err = pgx.CollectRows(rows, pgx.RowTo[string])
			return err
		})
		return names, err
	}
	return extra.Part{
		Name:       "stock",
		Migrations: fstest.MapFS{"00001_items.sql": {Data: []byte(stockTable)}},
		Rights:     map[string]string{"stock_items": "SELECT, INSERT"},
		Work:       work,
		Pages: []extra.Page{
			{Pattern: "GET /stock", Role: store.Viewer, Title: "Stock", Menu: "Stock", Serve: func(ctx context.Context, v extra.Visit) (extra.Answer, error) {
				names, err := list(ctx, v)
				return extra.Answer{Content: templ.Raw("<p>Items: " + templ.EscapeString(strings.Join(names, ", ")) + ". Cookie: " + v.Request.Header.Get("Cookie") + ".</p>")}, err
			}},
			{Pattern: "POST /stock/add", Role: store.Viewer, Title: "Add", Serve: func(ctx context.Context, v extra.Visit) (extra.Answer, error) {
				return extra.Answer{GoTo: "/stock"}, v.DB(ctx, func(tx pgx.Tx) error {
					_, err := tx.Exec(ctx, `INSERT INTO stock_items VALUES ($1, $2)`, v.User.TenantID, v.Request.PostFormValue("name"))
					return err
				})
			}},
			{Pattern: "GET /stock/list", Role: store.Viewer, Title: "File", Serve: func(ctx context.Context, v extra.Visit) (extra.Answer, error) {
				names, err := list(ctx, v)
				return extra.Answer{File: &extra.File{Name: "stock.csv", Type: "text/csv; charset=utf-8", Data: []byte(strings.Join(names, "\n"))}}, err
			}},
			{Pattern: "GET /stock/settings", Role: store.Admin, Title: "Stock settings", Menu: "Stock settings", Serve: func(context.Context, extra.Visit) (extra.Answer, error) {
				return extra.Answer{Content: templ.Raw("<p>Only admins read this.</p>")}, nil
			}},
			{Pattern: "GET /stock/away", Role: store.Viewer, Title: "Away", Serve: func(_ context.Context, v extra.Visit) (extra.Answer, error) {
				return extra.Answer{GoTo: v.Request.FormValue("to")}, nil
			}},
			{Pattern: "GET /stock/crash", Role: store.Viewer, Title: "Crash", Serve: func(context.Context, extra.Visit) (extra.Answer, error) { panic("crash of the page") }},
			{Pattern: "GET /stock/{id}/item", Role: store.Viewer, Title: "Item", Serve: func(ctx context.Context, v extra.Visit) (extra.Answer, error) {
				if v.Request.PathValue("id") != "1" {
					return extra.Answer{}, store.ErrNotFound
				}
				if _, ok := ctx.Deadline(); !ok {
					return extra.Answer{}, errors.New("the page has no time limit")
				}
				return extra.Answer{Content: templ.Raw("<p>Item 1</p>")}, nil
			}},
		},
	}
}

func twoRoles(t *testing.T) config.Config {
	t.Helper()
	dsn, _ := dbtest.Schema(t)
	cfg := testConfig(dsn)
	cfg.MigrateDatabaseURL = dsn
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("role", dbtest.AppRole)
	u.RawQuery = q.Encode()
	cfg.DatabaseURL = u.String()
	return cfg
}

func send(t *testing.T, c *http.Client, method, address string, form url.Values) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(method, address, strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	b, err := io.ReadAll(r.Body)
	if err != nil {
		t.Fatal(err)
	}
	return r, string(b)
}

func signInAs(t *testing.T, base, name string) *http.Client {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar, Timeout: 5 * time.Second}
	_, page := send(t, c, "POST", base+"/signin/dev", url.Values{})
	form := url.Values{"name": {name}, "email": {strings.ToLower(name) + "@example.com"}}
	for _, k := range []string{"state", "nonce"} {
		_, rest, _ := strings.Cut(page, `name="`+k+`" value="`)
		v, _, _ := strings.Cut(rest, `"`)
		form.Set(k, v)
	}
	if r, _ := send(t, c, "POST", base+"/dev/signin", form); r.StatusCode != http.StatusOK || r.Request.URL.Path != "/" {
		t.Fatalf("sign-in of %s = %d at %s", name, r.StatusCode, r.Request.URL.Path)
	}
	return c
}

func TestABuildAddsItsOwnPages(t *testing.T) {
	cfg := twoRoles(t)
	var log bytes.Buffer
	var began, ended atomic.Int32
	a := testApp(t, cfg)
	a.log = slog.New(slog.NewTextHandler(&log, nil))
	a.parts = []extra.Part{stock(func(ctx context.Context, e extra.Env) error {
		if began.Add(1) == 1 {
			panic("secret of a customer")
		}
		if _, err := e.Store.Tenants(ctx); err != nil {
			return err
		}
		<-ctx.Done()
		time.Sleep(50 * time.Millisecond)
		_, err := e.Store.Tenants(context.WithoutCancel(ctx)) // the database is still there
		if err == nil {
			ended.Add(1)
		}
		return err
	})}
	var served atomic.Int32
	for i := range a.parts[0].Pages {
		page := &a.parts[0].Pages[i]
		serve := page.Serve
		page.Serve = func(ctx context.Context, v extra.Visit) (extra.Answer, error) {
			served.Add(1)
			return serve(ctx, v)
		}
	}
	base, stop := start(t, a)
	waitReady(t, base, 30*time.Second)

	// Nobody without a sign-in, and after it the way back.
	for _, req := range []string{"GET /stock", "POST /stock/add", "GET /stock/list", "GET /stock/settings", "GET /stock/crash"} {
		method, path, _ := strings.Cut(req, " ")
		r, _ := send(t, noRedirect, method, base+path, nil)
		if to := r.Header.Get("Location"); r.StatusCode != http.StatusSeeOther || !strings.HasPrefix(to, "/signin?next=%2Fstock") {
			t.Errorf("%s without a sign-in = %d to %q", req, r.StatusCode, to)
		}
	}
	if n := served.Load(); n != 0 {
		t.Errorf("%d pages ran without a sign-in", n)
	}
	pat, kim := signInAs(t, base, "Pat"), signInAs(t, base, "Kim") // the first one is the admin

	r, page := send(t, pat, "GET", base+"/stock", nil)
	for _, want := range []string{`<h1 class="font-display text-3xl font-semibold">Stock</h1>`, "<title>Stock · Besfort</title>", "Items: .", "Cookie: .", `href="/stock/settings"`, `href="/users"`} {
		if !strings.Contains(page, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	if n := strings.Count(page, `aria-current="page"`); n != 1 || !strings.Contains(page, `href="/stock" aria-current="page"`) {
		t.Errorf("%d entries of the menu are the current one", n)
	}
	if r, page := send(t, pat, "GET", base+"/devices/findings?device=fw", nil); r.StatusCode != 200 || !strings.Contains(page, "Nothing is accepted for this device") {
		t.Errorf("the accepted findings of the app: %d", r.StatusCode)
	}
	home, _ := send(t, pat, "GET", base+"/", nil)
	for _, h := range []string{"Content-Security-Policy", "X-Content-Type-Options", "Referrer-Policy", "Cache-Control"} {
		if r.Header.Get(h) == "" || r.Header.Get(h) != home.Header.Get(h) {
			t.Errorf("%s is %q, and %q on a page of the app", h, r.Header.Get(h), home.Header.Get(h))
		}
	}

	// Everybody sees the rows of their own organization only.
	other := uuid.NewString()
	owner, err := pgxpool.New(context.Background(), cfg.MigrateDatabaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	if err := store.New(owner).InTenant(context.Background(), other, func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), `INSERT INTO tenants (id, name, idp, idp_tenant_id) VALUES ($1, 'Other', 'dev', 'other')`, other)
		if err == nil {
			_, err = tx.Exec(context.Background(), `INSERT INTO stock_items VALUES ($1, 'theirs')`, other)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if r, page := send(t, kim, "POST", base+"/stock/add", url.Values{"name": {"<b>ours</b>"}}); r.Request.URL.Path != "/stock" || !strings.Contains(page, "Items: &lt;b&gt;ours&lt;/b&gt;.") {
		t.Errorf("after the form: %s\n%s", r.Request.URL, page)
	}
	r, file := send(t, kim, "GET", base+"/stock/list", nil)
	if file != "<b>ours</b>" || r.Header.Get("Content-Type") != "text/csv; charset=utf-8" || r.Header.Get("Content-Disposition") != "attachment; filename=stock.csv" || r.Header.Get("X-Content-Type-Options") != "nosniff" || r.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("file %q %v", file, r.Header)
	}

	for path, want := range map[string]struct {
		status int
		text   string
	}{
		"/stock/settings": {403, "Only an admin can do this"},
		"/stock/crash":    {500, "Something went wrong in Besfort"},
		"/stock/1/item":   {200, "Item 1"},
		"/stock/2/item":   {404, "There is nothing at this address"},
		"/stock/none":     {404, "There is no page at this address"},
	} {
		if r, page := send(t, kim, "GET", base+path, nil); r.StatusCode != want.status || !strings.Contains(page, want.text) {
			t.Errorf("%s = %d\n%s", path, r.StatusCode, page)
		}
	}
	// A page can only lead to other pages of its part, also when a visitor wrote the address.
	for to, ok := range map[string]bool{
		"/stock": true, "/stock/1/item": true, "/stock?name=a": true, "/stock/list#end": true, "/stock?next=/../audit": true, "/stock/list#a/b": true,
		"": false, "/": false, "/audit": false, "/stocks": false, "stock": false, "//example.com/stock": false, "https://example.com/stock": false,
		"/stock/../audit": false, "/stock/%2e%2e/audit": false, `/stock/../\example.com/x`: false, `/stock/\example.com`: false, "/stock/\t/x": false, "/stock//example.com": false,
		"/stock#/../audit": false, "/stock/a#/../../audit?x=1": false, "/stock#/..//example.com": false,
		"/stock/.. ": false, "/stock/%2e. ": false, " /stock": false, "/stock/list ": false,
	} {
		c := &http.Client{Jar: kim.Jar, Timeout: 5 * time.Second, CheckRedirect: noRedirect.CheckRedirect}
		r, _ := send(t, c, "GET", base+"/stock/away?to="+url.QueryEscape(to), nil)
		if got := r.Header.Get("Location"); ok && (r.StatusCode != 303 || got != to) || !ok && (r.StatusCode != 500 || got != "") {
			t.Errorf("a page that leads to %q = %d to %q", to, r.StatusCode, got)
		}
	}
	if _, page := send(t, kim, "GET", base+"/stock/1/item", nil); !strings.Contains(page, `href="/stock" aria-current="page"`) {
		t.Error("a page without an entry belongs to the first one of its part")
	}
	if _, page := send(t, kim, "GET", base+"/devices", nil); !strings.Contains(page, `href="/stock"`) || strings.Contains(page, "/stock/settings") {
		t.Error("the menu of a viewer has to have the first entry and not the one for admins")
	}
	if r, page := send(t, pat, "GET", base+"/stock/settings", nil); r.StatusCode != 200 || !strings.Contains(page, "Only admins read this") {
		t.Errorf("settings for an admin = %d", r.StatusCode)
	}

	stop()
	if began.Load() != 2 || ended.Load() != 1 {
		t.Errorf("the work began %d times and ended %d times", began.Load(), ended.Load())
	}
	if strings.Contains(log.String(), "secret of a customer") || !strings.Contains(log.String(), "the work beside the pages stopped") {
		t.Errorf("log: %s", &log)
	}

	// The same database without the part: nothing of it is there, and its rows stay for the next time.
	plain := testApp(t, cfg)
	base, stop = start(t, plain)
	waitReady(t, base, 30*time.Second)
	kim = signInAs(t, base, "Kim")
	if r, page := send(t, kim, "GET", base+"/stock", nil); r.StatusCode != 404 || strings.Contains(page, "Items") {
		t.Errorf("without the part /stock = %d", r.StatusCode)
	}
	if _, page := send(t, kim, "GET", base+"/", nil); strings.Contains(page, "stock") {
		t.Error("without the part the menu still has it")
	}
	stop()
	again := testApp(t, cfg)
	again.parts = []extra.Part{stock(nil)}
	base, _ = start(t, again)
	waitReady(t, base, 30*time.Second)
	if _, page := send(t, signInAs(t, base, "Kim"), "GET", base+"/stock", nil); !strings.Contains(page, "ours") {
		t.Error("the rows are gone")
	}
}

// What a part can do wrong is found at the start, before anybody sees a page of it.
func TestAWrongPartDoesNotStart(t *testing.T) {
	good := stock(nil)
	table := func(sql string) extra.Part {
		p := good
		p.Migrations = fstest.MapFS{"00001_items.sql": {Data: []byte(sql)}}
		return p
	}
	second := good
	second.Pages = append(slices.Clone(good.Pages), extra.Page{Pattern: "GET /stock/{name}/item", Role: store.Viewer, Title: "Same", Serve: good.Pages[0].Serve})
	page := func(name, pattern string) extra.Part {
		return extra.Part{Name: name, Pages: []extra.Page{{Pattern: pattern, Role: store.Viewer, Title: "More", Serve: good.Pages[0].Serve}}}
	}
	named := func(name, table string) extra.Part {
		return extra.Part{Name: name, Rights: map[string]string{table: "SELECT, INSERT, UPDATE, DELETE"}, Migrations: fstest.MapFS{"20260101000000_items.sql": {Data: []byte("-- +goose Up\nCREATE TABLE goose_items ();")}}}
	}
	policy := func(sql string) extra.Part { return table(strings.Split(stockTable, "CREATE POLICY")[0] + sql) }
	own := "tenant_id = NULLIF(current_setting('besfort.tenant_id', true), '')::uuid"
	missing := good
	missing.Rights = map[string]string{"stock_items": "SELECT", "stock_more": "SELECT"}
	for name, c := range map[string]struct {
		part extra.Part
		want string
	}{
		"no protection of rows": {table(strings.Replace(stockTable, "ALTER TABLE stock_items ENABLE ROW LEVEL SECURITY;", "", 1)), "does not keep organizations apart"},
		"not for the owner":     {table(strings.Replace(stockTable, "ALTER TABLE stock_items FORCE ROW LEVEL SECURITY;", "", 1)), "does not keep organizations apart"},
		"a rule for all":        {table(stockTable + "CREATE POLICY everybody ON stock_items FOR SELECT USING (true);"), "does not keep organizations apart"},
		"no rule":               {table(strings.Split(stockTable, "CREATE POLICY")[0]), "does not keep organizations apart"},
		"a table not named":     {table(stockTable + "CREATE TABLE stock_more ();"), "stock_more has no rights"},
		"a table not made":      {missing, "stock_more does not exist"},
		"an address twice":      {second, "GET /stock/{name}/item"},
		"an address of the app": {page("users", "GET /users/more"), "the app has pages at /users already"},
		"one deep in the app":   {page("oauth", "GET /oauth/authorize"), "the app has pages at /oauth already"},
		"a step for a client":   {page("oauth", "GET /oauth/{name}"), "the app has pages at /oauth already"},
		"a step of the sign-in": {page("auth", "GET /auth/more/of/it"), "the app has pages at /auth already"},
		"a rule with an or":     {policy("CREATE POLICY own ON stock_items USING (" + own + " OR name <> '');"), "does not keep organizations apart"},
		"a rule without a row":  {policy("CREATE POLICY own ON stock_items USING (current_setting('besfort.tenant_id') <> '');"), "does not keep organizations apart"},
		"open for writing":      {policy("CREATE POLICY own ON stock_items USING (" + own + ") WITH CHECK (true);"), "does not keep organizations apart"},
		"a table without name":  {table(stockTable + "CREATE TABLE items (name text);"), "the table items belongs neither to the app nor to an added part"},
		"a table named goose":   {table(stockTable + "CREATE TABLE goose_items (name text);"), "the table goose_items belongs neither to the app nor to an added part"},
		"a view":                {table(stockTable + "CREATE VIEW stock_all AS SELECT * FROM stock_items;"), "stock_all is not a table"},
		"no right name":         {extra.Part{Name: "stock_a"}, "a name has 2 to 20"},
		"tables of the app":     {named("audit", "audit_records"), "the app has the table audit_"},
		"versions of the app":   {named("goose", "goose_items"), "the app has the table goose_db_version"},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := twoRoles(t)
			if strings.HasPrefix(name, "a table without") {
				cfg.DatabaseURL, cfg.MigrateDatabaseURL = cfg.MigrateDatabaseURL, "" // with one role, only this check stands in the way
			}
			a := testApp(t, cfg)
			a.parts = []extra.Part{c.part}
			err := a.migrate(t.Context())
			if err == nil {
				_, err = a.prepare(t.Context())
			}
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("%v", err)
			}
			if again := a.migrate(t.Context()); strings.Contains(c.want, "table") && again == nil {
				t.Error("the second start lets it through")
			}
			a.pool.Close()
		})
	}
}

// The rights of an added part are there when somebody else changed the database before.
func TestAnAddedPartAfterMigrate(t *testing.T) {
	cfg := twoRoles(t)
	first := testApp(t, cfg)
	first.parts = []extra.Part{stock(nil)}
	if err := first.migrate(t.Context()); err != nil {
		t.Fatal(err)
	}
	first.pool.Close()
	cfg.MigrateDatabaseURL = ""
	a := testApp(t, cfg)
	a.parts = []extra.Part{stock(nil)}
	if err := a.migrate(t.Context()); err != nil {
		t.Error(err)
	}
	a.pool.Close()
}

// A part can make a table with the name of another one, whose own tables are fine.
func TestAPartMakesATableOfAnother(t *testing.T) {
	cfg := twoRoles(t)
	a := testApp(t, cfg)
	defer a.pool.Close()
	a.parts = []extra.Part{
		{Name: "shop", Rights: map[string]string{"shop_items": "SELECT"}, Migrations: fstest.MapFS{"00001_items.sql": {Data: []byte(strings.ReplaceAll(stockTable, "stock_", "shop_"))}}},
		{Name: "stock", Rights: map[string]string{"stock_items": "SELECT"}, Migrations: fstest.MapFS{"00001_items.sql": {Data: []byte(stockTable + "CREATE TABLE shop_more (tenant_id uuid, name text);")}}},
	}
	for range 2 {
		if err := a.migrate(t.Context()); err == nil || !strings.Contains(err.Error(), "shop_more") {
			t.Errorf("%v", err)
		}
	}
}

// The same with a part that is no longer in the build. Its own tables stay, and the app starts with
// them.
func TestAPartMakesATableOfAnEarlierOne(t *testing.T) {
	first := []byte(strings.ReplaceAll(stockTable, "stock_", "shop_"))
	for name, c := range map[string]struct{ more, want string }{
		"only its own":        {"", ""},
		"without protection":  {"CREATE TABLE shop_more (tenant_id uuid, name text);", "shop_more"},
		"like the versions":   {"CREATE TABLE shop_x_db_version (tenant_id uuid, name text);", "shop_x_db_version"},
		"named as versions":   {"CREATE TABLE more_db_version (tenant_id uuid, name text);", "more_db_version"},
		"a view as versions":  {"CREATE VIEW more_db_version AS SELECT 1 AS id, 1::bigint AS version_id, true AS is_applied, now()::timestamp AS tstamp;", "more_db_version"},
		"text as versions":    {"CREATE TABLE more_db_version (id integer, version_id text, is_applied boolean, tstamp timestamp);", "more_db_version"},
		"app, switched off":   {"ALTER TABLE audit_records DISABLE ROW LEVEL SECURITY;", "the table audit_records belongs to the app"},
		"app, not forced":     {"ALTER TABLE relays NO FORCE ROW LEVEL SECURITY;", "the table relays belongs to the app"},
		"app, one more rule":  {"CREATE POLICY more ON ai_tokens USING (true);", "the table ai_tokens belongs to the app"},
		"app, renamed column": {"ALTER TABLE relay_codes RENAME COLUMN tenant_id TO org; ALTER TABLE relay_codes DISABLE ROW LEVEL SECURITY;", "the table relay_codes belongs to the app"},
		"users, one more":     {"CREATE POLICY more ON users USING (true);", "the table users belongs to the app"},
		"users, another rule": {"ALTER POLICY users_by_tenant ON users USING (true) WITH CHECK (true);", "the table users belongs to the app"},
		"users, no rule":      {"DROP POLICY users_by_tenant ON users;", "the table users belongs to the app"},
		"users, only writing": {"DROP POLICY users_by_tenant ON users; CREATE POLICY u ON users FOR INSERT WITH CHECK (true);", "the table users belongs to the app"},
		"all in the same way": {`-- +goose StatementBegin
DO $$ DECLARE p record; BEGIN
	FOR p IN SELECT * FROM pg_policies WHERE schemaname = current_schema() LOOP EXECUTE format('ALTER POLICY %I ON %I USING (true) WITH CHECK (true)', p.policyname, p.tablename); END LOOP;
END $$;
-- +goose StatementEnd`, "the table accepted_findings belongs to the app"},
		"a view":              {"CREATE VIEW shop_view AS SELECT * FROM stock_items;", "shop_view"},
		"with the protection": {strings.ReplaceAll(stockTable, "stock_items", "shop_more"), ""},
	} {
		t.Run(name, func(t *testing.T) {
			a := testApp(t, twoRoles(t))
			defer a.pool.Close()
			a.parts = []extra.Part{{Name: "shop", Rights: map[string]string{"shop_items": "SELECT"}, Migrations: fstest.MapFS{"00001_items.sql": {Data: first}}}}
			if err := a.migrate(t.Context()); err != nil {
				t.Fatal(err)
			}
			files := fstest.MapFS{"00001_items.sql": {Data: []byte(stockTable)}}
			if c.more != "" {
				files["00002_more.sql"] = &fstest.MapFile{Data: []byte("-- +goose Up\n" + strings.TrimPrefix(c.more, "-- +goose Up\n"))}
			}
			a.parts = []extra.Part{{Name: "stock", Rights: map[string]string{"stock_items": "SELECT"}, Migrations: files}}
			for range 2 {
				if err := a.migrate(t.Context()); (err == nil) != (c.want == "") || (err != nil && !strings.Contains(err.Error(), c.want)) {
					t.Errorf("%v", err)
				}
			}
		})
	}
}

// With two roles only the command "migrate" makes the tables, so it has to know the parts too.
func TestMigrateMakesTheTablesOfAPart(t *testing.T) {
	was := registered
	defer func() { registered = was }()
	registered = func() []extra.Part { return []extra.Part{stock(nil)} }
	cfg := twoRoles(t)
	for name, value := range map[string]string{
		"BESFORT_STAGE": "local", "BESFORT_PUBLIC_URL": "http://localhost:8080", "BESFORT_DEV_SIGNIN": "1",
		"BESFORT_DATABASE_URL": cfg.DatabaseURL, "BESFORT_MIGRATE_DATABASE_URL": cfg.MigrateDatabaseURL,
	} {
		t.Setenv(name, value)
	}
	if err := migrateOnly(t.Context(), slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	cfg.MigrateDatabaseURL = ""
	a := testApp(t, cfg)
	defer a.pool.Close()
	if err := a.migrate(t.Context()); err != nil {
		t.Errorf("the app is not ready after it: %v", err)
	}
}

// A wrong part ends the start at once, before the app asks for the database.
func TestAWrongPartIsFoundFirst(t *testing.T) {
	was := registered
	defer func() { registered = was }()
	for _, name := range []string{"a wrong name", "audit"} {
		registered = func() []extra.Part { return []extra.Part{{Name: name}} }
		if _, err := newApp(t.Context(), testConfig("postgres://nobody@127.0.0.1:1/none"), slog.New(slog.DiscardHandler)); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

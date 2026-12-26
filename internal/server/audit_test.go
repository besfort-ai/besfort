package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/besfort-ai/relay/pkg/link"
	"github.com/jackc/pgx/v5"

	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/config"
	"github.com/besfort-ai/besfort/internal/dbtest"
	"github.com/besfort-ai/besfort/internal/store"
)

// portal is a server on a real database with two people from two organizations.
type portal struct {
	url          string
	srv          *Server
	st           *store.Store
	own          *store.Store // with the role that owns the tables
	trail        *countingTrail
	alice, carol store.User // acme and globex
	cookies      map[string]*http.Cookie
}

// countingTrail counts the checks of a chain. Each takes a moment, so requests at the same time
// really meet. While down is set, a check fails.
type countingTrail struct {
	*audit.Log
	checks atomic.Int64
	down   atomic.Bool
}

func (c *countingTrail) VerifyPart(ctx context.Context, tenantID string, check *audit.Check) error {
	c.checks.Add(1)
	time.Sleep(50 * time.Millisecond)
	if c.down.Load() {
		return io.ErrUnexpectedEOF
	}
	if end, ok := ctx.Deadline(); !ok || time.Until(end) > 20*time.Second || time.Until(end) < 18*time.Second {
		return errors.New("the check gets 20 seconds, and must end before the time for the page is over")
	}
	return c.Log.VerifyPart(ctx, tenantID, check)
}

func newPortal(t *testing.T) *portal {
	t.Helper()
	ctx := context.Background()
	pool, owner := dbtest.Pools(t)
	st := store.New(pool)
	p := &portal{st: st, own: store.New(owner), trail: &countingTrail{Log: audit.New(st)}, cookies: map[string]*http.Cookie{}}
	for name, u := range map[string]*store.User{"acme": &p.alice, "globex": &p.carol} {
		var err error
		if *u, err = st.UpsertUser(ctx, store.Identity{IdP: "dev", IdPTenantID: name, Subject: name, Email: "x@" + name, Name: "Person " + name, TenantName: name}); err != nil {
			t.Fatal(err)
		}
		token, _, err := st.CreateSession(ctx, *u)
		if err != nil {
			t.Fatal(err)
		}
		p.cookies[u.ID] = &http.Cookie{Name: "besfort_session", Value: token}
	}
	local, _ := url.Parse("http://localhost:8080")
	srv, err := New(config.Config{Stage: config.StageLocal, PublicURL: local, DevSignIn: true}, st, p.trail, slog.New(slog.NewTextHandler(io.Discard, nil)), "test")
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	p.url, p.srv = ts.URL, srv
	return p
}

func (p *portal) get(t *testing.T, u *store.User, path string, header ...string) (int, string) {
	t.Helper()
	req, err := http.NewRequest("GET", p.url+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if u != nil {
		req.AddCookie(p.cookies[u.ID])
	}
	for _, h := range header {
		req.Header.Set(h, "true")
	}
	r, err := client(t, false).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return r.StatusCode, body(t, r)
}

func (p *portal) add(t *testing.T, u store.User, c audit.Call) audit.Record {
	t.Helper()
	if c.Decision == "" {
		c.Decision = audit.Allowed
	}
	if c.Outcome == "" {
		c.Outcome = audit.OK
	}
	r, err := p.trail.Append(context.Background(), u.TenantID, c)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// past runs sql in an organization with the triggers off.
func (p *portal) past(t *testing.T, u store.User, sql string) {
	t.Helper()
	const all = `ALTER TABLE audit_records %[1]s TRIGGER USER; ALTER TABLE audit_chains %[1]s TRIGGER USER;`
	err := p.own.InTenant(context.Background(), u.TenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), fmt.Sprintf(all, "DISABLE")+sql+";"+fmt.Sprintf(all, "ENABLE"))
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

var callRow = regexp.MustCompile(`<tr id="call-(\d+)"`)

func calls(page string) (numbers []string) {
	for _, m := range callRow.FindAllStringSubmatch(page, -1) {
		numbers = append(numbers, m[1])
	}
	return numbers
}

func TestAuditNeedsSignInAndStaysInTheOrganization(t *testing.T) {
	p := newPortal(t)
	for range 3 {
		p.add(t, p.alice, audit.Call{UserID: "u", User: "acme-person", Tool: "acme-tool", Device: "acme-device"})
	}
	p.add(t, p.carol, audit.Call{UserID: "u", User: "globex-person", Tool: "globex-tool"})
	for _, path := range []string{"/audit", "/audit?q=tool", "/audit/1", "/audit/1/chain"} {
		if code, page := p.get(t, nil, path); code != http.StatusSeeOther || strings.Contains(page, "acme") {
			t.Errorf("%s without sign-in = %d %s", path, code, page)
		}
	}
	req := httptest.NewRequest("GET", "/audit/1/chain", nil)
	req.Header.Set("HX-Request", "true")
	w := httptest.NewRecorder()
	p.srv.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized || w.Body.Len() != 0 || w.Header().Get("HX-Redirect") != "/signin?next=%2Faudit%2F1%2Fchain" {
		t.Errorf("the check without sign-in = %d %q to %q", w.Code, w.Body, w.Header().Get("HX-Redirect"))
	}
	if code, page := p.get(t, &p.alice, "/audit"); code != 200 || !slices.Equal(calls(page), []string{"3", "2", "1"}) {
		t.Errorf("alice sees %d %v", code, calls(page))
	}
	for _, path := range []string{"/audit", "/audit?person=u", "/audit?q=tool"} {
		if code, page := p.get(t, &p.carol, path); code != 200 || !slices.Equal(calls(page), []string{"1"}) || strings.Contains(page, "acme") {
			t.Errorf("carol, %s = %d %v, or shows something of acme", path, code, calls(page))
		}
	}
	// Numbers start at 1 in each organization, so record 1 is Carol's own and 2 is nobody's.
	for _, path := range []string{"/audit/1", "/audit/1/chain"} {
		if code, page := p.get(t, &p.carol, path); code != 200 || fields(page)["Tool"] != "globex-tool" || strings.Contains(page, "acme") {
			t.Errorf("carol, %s = %d %q, or shows something of acme", path, code, fields(page))
		}
	}
	for _, path := range []string{"/audit/2", "/audit/2/chain"} {
		if code, page := p.get(t, &p.carol, path); code != 404 || strings.Contains(page, "acme") {
			t.Errorf("carol, %s = %d, or shows something of acme", path, code)
		}
	}
	for _, path := range []string{"/audit/0", "/audit/-1", "/audit/x", "/audit/99999999999999999999", "/audit/1%00", "/audit/1/x"} {
		if code, _ := p.get(t, &p.alice, path); code != 404 {
			t.Errorf("%s = %d, want 404", path, code)
		}
	}
}

func TestAuditShowsMarkupAsText(t *testing.T) {
	p := newPortal(t)
	const bad = `"><script>alert(1)</script><img src=x onerror=alert(2)>`
	args, _ := json.Marshal(map[string]string{"q": bad})
	p.add(t, p.alice, audit.Call{UserID: bad, User: bad, Client: bad, Relay: bad, Device: bad, Tool: bad, Args: args, Decision: audit.Denied, Outcome: audit.Failed, Reason: bad})
	for _, path := range []string{"/audit", "/audit/1", "/audit/1/chain", "/audit?" + url.Values{"q": {bad}, "person": {bad + "2"}, "client": {bad + "2"}, "device": {bad + "2"}, "tool": {bad + "2"}, "day": {bad}, "decision": {bad}, "before": {bad}}.Encode()} {
		code, page := p.get(t, &p.alice, path)
		if code != 200 || strings.Contains(page, "<script>alert") || strings.Contains(page, "<img src=x") || !strings.Contains(page, "&lt;script&gt;alert(1)") {
			t.Errorf("%.40s = %d, or markup got through", path, code)
		}
	}
}

// cells returns the text of each cell in the row of a call.
func cells(page, number string) (texts []string) {
	_, row, _ := strings.Cut(page, `<tr id="call-`+number+`"`)
	row, _, _ = strings.Cut(row, "</tr>")
	row = strings.ReplaceAll(row, "<wbr>", "") // only a place where a line may end
	for _, cell := range strings.Split(row, "<td")[1:] {
		texts = append(texts, strings.Join(strings.Fields(regexp.MustCompile(`^[^>]*>|<[^>]*>`).ReplaceAllString(cell, " ")), " "))
	}
	return texts
}

func TestAuditRowsSayWhatHappened(t *testing.T) {
	p := newPortal(t)
	ok := p.add(t, p.alice, audit.Call{UserID: "id-ann", User: "Ann", Client: "claude-ai 1.0", Relay: "office", Device: "fw1", Tool: "list_policies"})
	refused := p.add(t, p.alice, audit.Call{UserID: "id-bob", Client: "other 2", Relay: "office", Device: "fw2", Tool: "show_status", Decision: audit.Denied, Outcome: audit.Failed})
	failed := p.add(t, p.alice, audit.Call{UserID: "id-ann", User: "Ann", Relay: "office", Tool: "list_devices", Outcome: audit.Failed})
	_, page := p.get(t, &p.alice, "/audit")
	// Narrow screens show the decision, device, person and AI client below the tool or the person.
	for number, want := range map[string][]string{
		"1": {ok.Time.Format("2 Jan 15:04:05"), "list_policies Allowed fw1, Ann, claude-ai 1.0", "fw1", "Ann claude-ai 1.0", "claude-ai 1.0", "Allowed"},
		"2": {refused.Time.Format("2 Jan 15:04:05"), "show_status Refused fw2, id-bob, other 2", "fw2", "id-bob other 2", "other 2", "Refused"},
		"3": {failed.Time.Format("2 Jan 15:04:05"), "list_devices Allowed Failed –, Ann, –", "–", "Ann –", "–", "Allowed Failed"},
	} {
		if got := cells(page, number); !slices.Equal(got, want) {
			t.Errorf("row %s = %q, want %q", number, got, want)
		}
	}
	if !strings.Contains(page, "list_<wbr>policies</a>") {
		t.Error("the name of a tool can break in the middle of a word")
	}
	if !strings.Contains(page, `<option value="id-bob">id-bob</option>`) {
		t.Error("a person without a name is shown by id in the filter too")
	}
}

// Every value the filters offer must find its calls, also when a browser changes its line breaks.
func TestAuditFiltersFindUnusualNames(t *testing.T) {
	p := newPortal(t)
	names := []string{" fw ", strings.Repeat("ü", 300), strings.Repeat("😀", 400), `a&b="c"+%20`, "fw\tx", "line\nbreak", "two\r\nlines", "old\rmac", `<b>"x"</b><script>alert(1)</script>`, "laptop", "Laptop", "laptop 2"}
	for _, n := range names {
		p.add(t, p.alice, audit.Call{UserID: n, User: "u", Client: n, Device: n, Tool: n})
	}
	_, page := p.get(t, &p.alice, "/audit")
	offered := regexp.MustCompile(`<option value="([^"]+)"`).FindAllStringSubmatch(page, -1)
	if len(offered) != 4*len(names)+4 { // and two for the decision, two for calls or changes
		t.Fatalf("%d values offered", len(offered))
	}
	browser := strings.NewReplacer("\r\n", "\r\n", "\r", "\r\n", "\n", "\r\n")
	for i, m := range offered[:4*len(names)] {
		field := []string{"person", "client", "device", "tool"}[i/len(names)]
		if _, page := p.get(t, &p.alice, "/audit?"+url.Values{field: {browser.Replace(html.UnescapeString(m[1]))}}.Encode()); len(calls(page)) != 1 || strings.Contains(page, "left out") || strings.Contains(page, "(no records)") {
			t.Errorf("%s %.40q finds %d calls", field, m[1], len(calls(page)))
		}
	}
}

func TestAuditSaysWhenAFilterListIsCut(t *testing.T) {
	p := newPortal(t)
	const hint = "show the first 200"
	for i := range 201 {
		if i == 200 {
			if _, page := p.get(t, &p.alice, "/audit"); strings.Contains(page, hint) || strings.Count(page, "<option value=\"fw") != 200 {
				t.Error("200 devices fit")
			}
		}
		p.add(t, p.alice, audit.Call{UserID: "u", Device: fmt.Sprintf("fw%03d", i), Tool: "x"})
	}
	if _, page := p.get(t, &p.alice, "/audit"); !strings.Contains(page, hint) || strings.Count(page, "<option value=\"fw") != 200 {
		t.Error("the page must say that the list is cut")
	}
	if _, page := p.get(t, &p.alice, "/audit?device=fw200"); !slices.Equal(calls(page), []string{"201"}) || !strings.Contains(page, `value="fw200" selected>fw200<`) {
		t.Error("a device that is not in the cut list has its calls, and the filter must not deny it")
	}
}

func TestMenuMarksThePage(t *testing.T) {
	p := newPortal(t)
	p.add(t, p.alice, audit.Call{UserID: "u", Tool: "x"})
	current := regexp.MustCompile(`<a href="([^"]*)" aria-current="page"`)
	for path, want := range map[string]string{"/": "/", "/audit": "/audit", "/audit/1": "/audit", "/audit/1/chain": "/audit"} {
		_, page := p.get(t, &p.alice, path)
		if m := current.FindAllStringSubmatch(page, -1); len(m) != 1 || m[0][1] != want {
			t.Errorf("%s marks %v in the menu, want %s", path, m, want)
		}
	}
	if _, page := p.get(t, nil, "/signin"); strings.Contains(page, `href="/audit"`) {
		t.Error("the menu is for signed-in people")
	}
}

func TestAuditFilters(t *testing.T) {
	p := newPortal(t)
	type row struct {
		person, client, device, tool, decision string
		day                                    int // days ago
	}
	var rows []row
	for i := range 48 {
		rows = append(rows, row{[]string{"ann", "bob"}[i%2], []string{"laptop", "script"}[i/6%2], []string{"fw1", "FW2", "switch_1"}[i%3], []string{"list_policies", "show_status"}[i/2%2], []string{audit.Allowed, audit.Denied}[i/4%2], i / 8 % 3})
	}
	for _, r := range rows {
		p.add(t, p.alice, audit.Call{UserID: "id-" + r.person, User: r.person, Client: r.client, Device: r.device, Tool: r.tool, Decision: r.decision, Outcome: audit.OK})
	}
	noon := time.Now().UTC().Truncate(24 * time.Hour)
	for d := 1; d < 3; d++ {
		p.past(t, p.alice, fmt.Sprintf(`UPDATE audit_records SET time = '%s' WHERE (seq - 1) / 8 %% 3 = %d`, noon.AddDate(0, 0, -d).Add(12*time.Hour).Format(time.RFC3339), d))
	}
	// Every combination of a value and "no filter" in these seven fields. Calls or changes has a test of its own.
	for i := range 320 {
		pick := func(bit int, v string) string {
			if i&bit == 0 {
				return ""
			}
			return v
		}
		person, device, tool, decision, search := pick(1, "id-ann"), pick(2, "FW2"), pick(4, "show_status"), pick(8, audit.Denied), []string{"", "fw", "LIST_", "h_1", "%"}[i/64]
		day, client := pick(16, noon.AddDate(0, 0, -1).Format(dayFormat)), pick(32, "script")
		want := []string{}
		for n, r := range slices.Backward(rows) {
			s := strings.ToLower(search)
			if (person == "" || "id-"+r.person == person) && (client == "" || r.client == client) && (device == "" || r.device == device) && (tool == "" || r.tool == tool) &&
				(decision == "" || r.decision == decision) && (day == "" || r.day == 1) &&
				(strings.Contains(strings.ToLower(r.tool), s) || strings.Contains(strings.ToLower(r.device), s)) {
				want = append(want, fmt.Sprint(n+1))
			}
		}
		q := url.Values{"person": {person}, "client": {client}, "device": {device}, "tool": {tool}, "decision": {decision}, "day": {day}, "q": {search}}.Encode()
		code, page := p.get(t, &p.alice, "/audit?"+q)
		if code != 200 || !slices.Equal(calls(page), want) || (len(want) == 0) != strings.Contains(page, "Nothing matches") {
			t.Fatalf("%s = %d %v, want %v", q, code, calls(page), want)
		}
	}
	// The form shows what is filtered.
	_, page := p.get(t, &p.alice, "/audit?person=id-ann&client=script&q=fw&decision=denied&device=gone")
	for _, want := range []string{`value="id-ann" selected>ann<`, `value="script" selected>script<`, `name="q" value="fw"`, `value="denied" selected`, `value="gone" selected>gone (no records)<`} {
		if !strings.Contains(page, want) {
			t.Errorf("the form lacks %s", want)
		}
	}
	// Sent again, the form asks for the same: each field has the name that the server reads.
	asked := url.Values{"person": {"id-ann"}, "client": {"script"}, "device": {"FW2"}, "tool": {"show_status"}, "decision": {"denied"}, "kind": {"calls"}, "day": {noon.Format(dayFormat)}, "q": {"fw"}}
	_, page = p.get(t, &p.alice, "/audit?"+asked.Encode())
	sent := url.Values{}
	for _, m := range regexp.MustCompile(`(?s)<select name="([^"]*)".*?</select>`).FindAllStringSubmatch(page, -1) {
		for _, v := range regexp.MustCompile(`value="([^"]*)" selected`).FindAllStringSubmatch(m[0], -1) {
			sent.Add(m[1], v[1])
		}
	}
	for _, m := range regexp.MustCompile(`<input type="(?:date|search)" name="([^"]*)" value="([^"]*)"`).FindAllStringSubmatch(page, -1) {
		sent.Add(m[1], m[2])
	}
	if sent.Encode() != asked.Encode() {
		t.Errorf("the form sends %s, want %s", sent.Encode(), asked.Encode())
	}
	// Wrong values: the page works and says what it left out.
	for query, note := range map[string]string{
		"day=yesterday": "not a valid date", "day=2026-02-31": "not a valid date", "day=0001-01-01": "not a valid date", "decision=maybe": "unknown decision", "before=x": "unknown page",
		"before=-5": "unknown page", "before=99999999999999999999": "unknown page", "q=" + strings.Repeat("x", 500): "too long",
		"q=%00": "not valid", "q=%ff": "not valid", "person=%00%ff": "not valid", "person=%zz": "could not be read", "%zz": "could not be read", "a;b": "could not be read",
	} {
		if code, page := p.get(t, &p.alice, "/audit?"+query); code != 200 || !strings.Contains(page, note) || len(calls(page)) != 48 {
			t.Errorf("%.30s = %d with %d calls, or no note %q", query, code, len(calls(page)), note)
		}
	}
	for _, query := range []string{"unknown=1", "day=&day=x", "before="} {
		if code, page := p.get(t, &p.alice, "/audit?"+query); code != 200 || len(calls(page)) != 48 {
			t.Errorf("%s = %d with %d calls", query, code, len(calls(page)))
		}
	}
	if code, page := p.get(t, &p.alice, "/audit?day=1999-01-01"); code != 200 || len(calls(page)) != 0 {
		t.Errorf("a day long ago = %d %v", code, calls(page))
	}
}

func TestAuditPagesKeepTheFilter(t *testing.T) {
	p := newPortal(t)
	for i := range 130 {
		p.add(t, p.alice, audit.Call{UserID: "u", User: "u", Client: []string{"my laptop", "b"}[i%2], Tool: "a"})
	}
	older := regexp.MustCompile(`href="(/audit\?[^"]*before=[^"]*)"`)
	path, seen := "/audit?client=my+laptop&tool=a", []string{}
	for range 5 {
		_, page := p.get(t, &p.alice, path)
		if n := len(calls(page)); n > 50 {
			t.Fatalf("%d calls on one page", n)
		}
		seen = append(seen, calls(page)...)
		if strings.Contains(path, "before") != strings.Contains(page, `href="/audit?client=my+laptop&amp;tool=a"`) {
			t.Errorf("%s: wrong link to the newest calls", path)
		}
		m := older.FindStringSubmatch(page)
		if m == nil {
			break
		}
		path = strings.ReplaceAll(m[1], "&amp;", "&")
	}
	if len(seen) != 65 || seen[0] != "129" || seen[64] != "1" {
		t.Errorf("saw %d calls: %v", len(seen), seen)
	}
}

func TestAuditShowsSevenDays(t *testing.T) {
	p := newPortal(t)
	for _, path := range []string{"/audit", "/audit?tool=x&day=2026-01-01"} {
		if _, page := p.get(t, &p.alice, path); !strings.Contains(page, "Nothing yet") || !strings.Contains(page, "the reviews, the questions about rules and most changes") || !strings.Contains(page, `reads a device with an <a href="/clients" `) || !strings.Contains(page, `on the page <a href="/devices" `) {
			t.Errorf("%s: an empty list must say what has to happen", path)
		}
	}
	p.add(t, p.alice, audit.Call{UserID: "u", Tool: "older"})
	p.add(t, p.alice, audit.Call{UserID: "u", Tool: "younger"})
	p.past(t, p.alice, `UPDATE audit_records SET time = now() - interval '7 days 1 minute' WHERE seq = 1;
		UPDATE audit_records SET time = now() - interval '7 days' + interval '1 minute' WHERE seq = 2`)
	_, page := p.get(t, &p.alice, "/audit")
	if !slices.Equal(calls(page), []string{"2"}) || strings.Contains(page, "older") {
		t.Errorf("calls %v, or an old one in the filters", calls(page))
	}
	if code, _ := p.get(t, &p.alice, "/audit/1"); code != 404 {
		t.Errorf("a record older than 7 days = %d", code)
	}
}

// fields returns the names and values on the page of a call.
func fields(page string) map[string]string {
	f := map[string]string{}
	for _, m := range regexp.MustCompile(`(?s)<dt[^>]*>(.*?)</dt>\s*<dd[^>]*>(.*?)</dd>`).FindAllStringSubmatch(page, -1) {
		f[m[1]] = strings.Join(strings.Fields(html.UnescapeString(regexp.MustCompile(`<[^>]*>`).ReplaceAllString(m[2], ""))), " ")
	}
	return f
}

// A day is one in the time zone of the browser, and a link keeps it.
func TestADayInTheTimeZoneOfTheBrowser(t *testing.T) {
	p := newPortal(t)
	day := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -2)
	// In Kolkata, a day begins at 18:30 of the day before in UTC, in summer and winter.
	for i, at := range []time.Duration{-5*time.Hour - 31*time.Minute, -5*time.Hour - 30*time.Minute, 0, 18*time.Hour + 29*time.Minute, 18*time.Hour + 30*time.Minute, 24*time.Hour - time.Minute, 24 * time.Hour} {
		p.add(t, p.alice, audit.Call{UserID: "id-ann", User: "ann", Tool: "list_policies", Outcome: audit.OK})
		p.past(t, p.alice, fmt.Sprintf(`UPDATE audit_records SET time = '%s' WHERE seq = %d`, day.Add(at).Format(time.RFC3339), i+1))
	}
	ask := func(zone string) (shown []string, page string) {
		_, page = p.get(t, &p.alice, "/audit?"+url.Values{"day": {day.Format(dayFormat)}, "zone": {zone}}.Encode())
		return calls(page), page
	}
	for zone, x := range map[string]struct {
		want  []string
		label string
		note  bool
	}{
		"":              {[]string{"6", "5", "4", "3"}, "Day (UTC)", false},
		"UTC":           {[]string{"6", "5", "4", "3"}, "Day (UTC)", false},
		"Asia/Kolkata":  {[]string{"4", "3", "2"}, "Day (Asia/Kolkata)", false},
		"Local":         {[]string{"6", "5", "4", "3"}, "Day (UTC)", true},
		"No/Such":       {[]string{"6", "5", "4", "3"}, "Day (UTC)", true},
		"../etc/passwd": {[]string{"6", "5", "4", "3"}, "Day (UTC)", true},
	} {
		got, page := ask(zone)
		if !slices.Equal(got, x.want) || !strings.Contains(page, ">"+x.label+"</span>") || strings.Contains(page, "unknown time zone") != x.note {
			t.Errorf("%q: %v, want %v with %s, note %v", zone, got, x.want, x.label, x.note)
		}
	}
	// The form sends the time zone again, and so does the link to older records.
	if _, page := ask("Asia/Kolkata"); !strings.Contains(page, `name="zone" value="Asia/Kolkata"`) {
		t.Error("the form forgets the time zone")
	}
	f, _ := auditFilter("day=2026-12-03&zone=Asia/Kolkata")
	if q := auditQuery(f).Encode(); q != "day=2026-12-03&zone=Asia%2FKolkata" {
		t.Errorf("a link has %s", q)
	}
	f, _ = auditFilter("day=2026-12-03")
	if q := auditQuery(f).Encode(); q != "day=2026-12-03" {
		t.Errorf("a link in UTC has %s", q)
	}
}

// On the day of the change to summer time an hour is missing. In Berlin it is the third one, in the Azores and in Cairo
// the first, so that day has no midnight.
func TestTheDayWithoutAnHour(t *testing.T) {
	for _, name := range []string{"Europe/Berlin", "Atlantic/Azores", "Africa/Cairo"} {
		zone, err := time.LoadLocation(name)
		if err != nil {
			t.Fatal(err)
		}
		// The next one, because the page only shows the last 7 days and what comes after.
		noon := func(days int) time.Time {
			now := time.Now().In(zone)
			return time.Date(now.Year(), now.Month(), now.Day()+days, 12, 0, 0, 0, zone)
		}
		days := 1
		for noon(days).Sub(noon(days-1)) != 23*time.Hour {
			if days++; days > 800 {
				t.Fatalf("%s has no summer time", name)
			}
		}
		day := noon(days)
		first := day.Add(-11 * time.Hour) // one hour less until noon
		last := first.Add(23*time.Hour - time.Minute)

		p := newPortal(t)
		at := []time.Time{first.Add(-time.Hour), first.Add(-time.Minute), first}
		for i := range audit.PageSize { // more than one page
			at = append(at, first.Add(time.Duration(i+1)*time.Minute))
		}
		at = append(at, last, last.Add(time.Minute), last.Add(time.Hour))
		for i, x := range at {
			p.add(t, p.alice, audit.Call{UserID: "id-ann", User: "ann", Tool: "list_policies", Outcome: audit.OK})
			p.past(t, p.alice, fmt.Sprintf(`UPDATE audit_records SET time = '%s' WHERE seq = %d`, x.Format(time.RFC3339), i+1))
		}
		var got []string
		date := day.Format(dayFormat)
		for path := "/audit?" + (url.Values{"day": {date}, "zone": {name}}).Encode(); path != ""; {
			_, page := p.get(t, &p.alice, path)
			got = append(got, calls(page)...)
			if !strings.Contains(page, `name="day" value="`+date+`"`) {
				t.Errorf("%s: the field shows another day than %s", name, date)
			}
			path = ""
			if m := regexp.MustCompile(`href="(/audit\?[^"]*before=[^"]*)"`).FindStringSubmatch(page); m != nil {
				path = html.UnescapeString(m[1])
			}
		}
		if want := len(at) - 4; len(got) != want || got[0] != strconv.Itoa(len(at)-2) || got[len(got)-1] != "3" {
			t.Errorf("%s on %s: %d records from %s to %s, want %d", name, date, len(got), got[len(got)-1], got[0], want)
		}
		// The day before ends one minute before it.
		_, page := p.get(t, &p.alice, "/audit?"+url.Values{"day": {noon(days - 1).Format(dayFormat)}, "zone": {name}}.Encode())
		if got := calls(page); !slices.Equal(got, []string{"2", "1"}) {
			t.Errorf("%s: the day before has %v", name, got)
		}
	}
}

func TestAuditRecordShowsAllFieldsAndTheChain(t *testing.T) {
	p := newPortal(t)
	p.add(t, p.alice, audit.Call{UserID: "u", Tool: "first"})
	r := p.add(t, p.alice, audit.Call{UserID: "id-ann", User: "Ann", Client: "claude-ai 1.0", Relay: "office", Device: "fw1", Tool: "list_policies",
		Args: json.RawMessage(`{"limit":50}`), Decision: audit.Denied, Outcome: audit.Failed, Reason: "rate limit", Duration: 1234 * time.Millisecond, Result: []byte("four"),
		Role: "approver", ConnectionID: "connection-7", RelayVersion: "v0.9.1", Access: "read"})
	p.add(t, p.alice, audit.Call{UserID: "u", Tool: "third", Outcome: audit.Failed})
	if _, page := p.get(t, &p.alice, "/audit"); !strings.Contains(page, `href="/audit/2"`) {
		t.Error("the list does not link to the record")
	}
	code, page := p.get(t, &p.alice, "/audit/2")
	want := map[string]string{"Time": r.Time.UTC().Format("2 January 2006, 15:04:05.000") + " UTC", "Person": "Ann", "Person id": "id-ann", "AI client": "claude-ai 1.0", "Relay": "office", "Device": "fw1",
		"Role": "Approver", "AI client id": "connection-7", "Version of the relay": "v0.9.1", "Access": "Only reads",
		"Tool": "list_policies", "Decision": "Refused", "Reason": "rate limit", "Outcome": "The call did not run", "Duration": "1.234s", "Size of the result": "4 bytes", "SHA-256 of the result": r.ResultSHA256,
		"Organization id": r.Organization, "Hash of the record before": r.PrevHash, "Hash of this record": r.Hash, "Parameters, without secrets": `{ "limit": 50 }`}
	if !strings.Contains(page, "list_<wbr>policies</h1>") {
		t.Error("the name of the tool in the heading can break in the middle of a word")
	}
	if got := fields(page); !maps.Equal(got, want) || !strings.Contains(page, `hx-get="/audit/2/chain"`) {
		t.Errorf("record 2 = %q, want %q and its check", got, want)
	}
	for number, want := range map[string][4]string{"1": {"u", "Allowed", "The call worked", "None"}, "3": {"u", "Allowed", "The call failed", "None"}} {
		_, page := p.get(t, &p.alice, "/audit/"+number)
		if f := fields(page); [4]string{f["Person"], f["Decision"], f["Outcome"], f["Parameters, without secrets"]} != want || f["Device"] != "–" {
			t.Errorf("record %s = %q, want %q", number, f, want)
		}
	}
	if code != 200 || p.trail.checks.Load() != 0 {
		t.Errorf("record = %d after %d checks; the check has its own request", code, p.trail.checks.Load())
	}
	// A check that did not work is not kept.
	p.trail.down.Store(true)
	if _, part := p.get(t, &p.alice, "/audit/2/chain", "HX-Request"); !strings.Contains(part, "could not be checked") || strings.Contains(part, "found no change") {
		t.Errorf("failed check: %s", part)
	}
	p.trail.down.Store(false)
	p.trail.checks.Store(0)
	// Many people open records at once: one check for all of them.
	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() {
			if _, part := p.get(t, &p.alice, "/audit/2/chain", "HX-Request"); !strings.Contains(part, "The check found no change") || !strings.Contains(part, " 3 records") || strings.Contains(part, "<html") {
				t.Errorf("chain: %s", part)
			}
		})
	}
	wg.Wait()
	if n := p.trail.checks.Load(); n != 1 {
		t.Errorf("%d checks", n)
	}
	if _, page := p.get(t, &p.alice, "/audit/2/chain"); !strings.Contains(page, "<html") || !strings.Contains(page, "The check found no change") || !strings.Contains(page, "id-ann") {
		t.Error("without scripts the address of the check is a full page")
	}
	// A record that came after the check is checked before the page says so. The others don't cost another check.
	r = p.add(t, p.alice, audit.Call{UserID: "u", Tool: "newer"})
	if _, part := p.get(t, &p.alice, "/audit/3/chain", "HX-Request"); !strings.Contains(part, " 3 records") || !strings.Contains(part, "Checked at") {
		t.Errorf("a record from before the check: %s", part)
	}
	for range 2 {
		if _, part := p.get(t, &p.alice, fmt.Sprintf("/audit/%d/chain", r.Seq), "HX-Request"); !strings.Contains(part, " 4 records") || !strings.Contains(part, "Checked from") {
			t.Errorf("a record from after the check: %s", part)
		}
	}
	if n := p.trail.checks.Load(); n != 2 {
		t.Errorf("%d checks, and only one record is new", n)
	}
	// What came since can be checked again and again, but a minute after the start everything is.
	early, _ := p.srv.chains.Load(p.alice.TenantID)
	early.(*chainCheck).began = time.Now().Add(-chainAge - time.Second)
	r = p.add(t, p.alice, audit.Call{UserID: "u", Tool: "newest"})
	if _, part := p.get(t, &p.alice, fmt.Sprintf("/audit/%d/chain", r.Seq), "HX-Request"); !strings.Contains(part, " 5 records") || !strings.Contains(part, "Checked at") {
		t.Errorf("a record a minute after the start of the check: %s", part)
	}
	// A minute later it is checked again.
	p.past(t, p.alice, `UPDATE audit_records SET tool = 'y' WHERE seq = 1`)
	last, _ := p.srv.chains.Load(p.alice.TenantID)
	last.(*chainCheck).until = time.Now()
	last.(*chainCheck).began = time.Now().Add(-chainAge)
	if _, part := p.get(t, &p.alice, "/audit/2/chain", "HX-Request"); !strings.Contains(part, "Something is wrong at record 1:") {
		t.Errorf("an old result is shown again: %s", part)
	}

	p.add(t, p.carol, audit.Call{UserID: "u", Tool: "x"})
	p.past(t, p.carol, `UPDATE audit_records SET tool = 'y' WHERE seq = 1`)
	if _, part := p.get(t, &p.carol, "/audit/1/chain", "HX-Request"); !strings.Contains(part, "Something is wrong at record 1:") || !strings.Contains(part, "its content was changed") || strings.Contains(part, "found no change") {
		t.Errorf("broken chain: %s", part)
	}
	// A check that nobody asked for in a long time takes no room, but one that goes on right now stays.
	busy := &chainCheck{}
	busy.mu.Lock()
	p.srv.chains.Store("busy", busy)
	last.(*chainCheck).asked = time.Now().Add(-longChainAge)
	p.get(t, &p.carol, "/audit/1/chain", "HX-Request")
	for id, want := range map[string]bool{p.alice.TenantID: false, p.carol.TenantID: true, "busy": true} {
		if _, there := p.srv.chains.Load(id); there != want {
			t.Errorf("the check of %q is kept: %v", id, there)
		}
	}
	busy.mu.Unlock()
	// Every look counts, not only the first one.
	v, _ := p.srv.chains.Load(p.carol.TenantID)
	v.(*chainCheck).asked = time.Now().Add(-longChainAge / 2)
	p.get(t, &p.carol, "/audit/1/chain", "HX-Request")
	if d := time.Since(v.(*chainCheck).asked); d > time.Minute {
		t.Errorf("the last look was %v ago", d)
	}
	// A forged number does not hide the break.
	for _, seq := range []int{0, -1} {
		p.past(t, p.carol, fmt.Sprintf(`UPDATE audit_records SET seq = %d`, seq))
		p.srv.chains.Clear()
		if _, part := p.get(t, &p.carol, "/audit/1/chain", "HX-Request"); !strings.Contains(part, fmt.Sprintf("Something is wrong at record %d:", seq)) || strings.Contains(part, "found no change") {
			t.Errorf("record number %d: %s", seq, part)
		}
	}
	p.past(t, p.carol, `UPDATE audit_records SET seq = 1`)
	// A time without end, written past the triggers, does not break the page.
	p.past(t, p.carol, `UPDATE audit_records SET time = 'infinity' WHERE seq = 1`)
	if code, page := p.get(t, &p.carol, "/audit/1"); code != 200 || fields(page)["Time"] != "Not a valid time" {
		t.Errorf("a record without a valid time = %d %q", code, fields(page)["Time"])
	}
}

// longTrail has a chain of many records, and a check of it comes far enough only after some parts.
type longTrail struct {
	failingTrail
	all   int64
	fails error
	lost  bool    // a record can't be looked up
	stops int     // this part of a request fails, as when somebody leaves
	from  []int64 // where each part began
}

func (l *longTrail) Get(context.Context, string, int64) (audit.Record, error) {
	if l.lost {
		return audit.Record{}, io.ErrUnexpectedEOF
	}
	return audit.Record{}, nil
}

func (l *longTrail) VerifyPart(_ context.Context, _ string, c *audit.Check) error {
	l.from = append(l.from, c.Records)
	if l.fails != nil {
		return l.fails
	}
	if len(l.from) == l.stops {
		return context.Canceled
	}
	*c = audit.Check{Records: min(c.Records+100000, l.all)}
	c.Left, c.Done, c.Last = l.all-c.Records, c.Records == l.all, c.Records
	return nil
}

func TestTheCheckOfALongChainSaysHowFarItIs(t *testing.T) {
	l := &longTrail{all: 250000}
	st := newMem()
	u, _ := st.UpsertUser(context.Background(), store.Identity{IdP: "dev", Subject: "a"})
	token, _, _ := st.CreateSession(context.Background(), u)
	local, _ := url.Parse("http://localhost:8080")
	srv, err := New(config.Config{Stage: config.StageLocal, PublicURL: local, DevSignIn: true}, st, l, slog.New(slog.DiscardHandler), "test")
	if err != nil {
		t.Fatal(err)
	}
	if srv.chainPart < time.Second || srv.chainPart > 5*time.Second {
		t.Errorf("a request goes on for %s: the page waits for it, and it ends after 20 seconds", srv.chainPart)
	}
	srv.chainPart = -1 // one part for each request
	seq := int64(7)    // the opened record
	ask := func(want string, from ...int64) {
		t.Helper()
		address := fmt.Sprintf("/audit/%d/chain", seq)
		req := httptest.NewRequest("GET", address, nil)
		req.Header.Set("HX-Request", "true")
		req.AddCookie(&http.Cookie{Name: "besfort_session", Value: token})
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, req)
		text := strings.Join(strings.Fields(regexp.MustCompile(`<[^>]*>`).ReplaceAllString(w.Body.String(), " ")), " ")
		if !strings.Contains(text, want) || !slices.Equal(l.from, from) {
			t.Errorf("%q, parts from %v; want %q from %v", text, l.from, want, from)
		}
		if goesOn := strings.Contains(w.Body.String(), `hx-get="`+address+`"`); goesOn != strings.HasPrefix(want, "The check goes on") {
			t.Errorf("the page asks again by itself: %v, after %q", goesOn, want)
		} else if goesOn && (!strings.Contains(w.Body.String(), `hx-trigger="load delay:500ms, every 10s"`) || !strings.Contains(text, "Go on with the check")) {
			t.Errorf("the page has to ask again also after an answer that failed, and to have a link without scripts: %s", w.Body)
		}
		l.from = nil
	}
	later := func(d time.Duration) { // the check was looked at that long ago
		v, _ := srv.chains.Load(u.TenantID)
		c := v.(*chainCheck)
		c.result.Checked, c.until, c.began, c.last = c.result.Checked.Add(-d), c.until.Add(-d), c.began.Add(-d), c.last.Add(-d)
	}
	ask("The check goes on: 100,000 of 250,000 records", 0)
	l.fails = io.ErrUnexpectedEOF
	ask("could not be checked right now", 100000)
	l.fails = nil
	ask("The check goes on: 200,000 of 250,000 records", 100000)
	ask("The 250,000 records of your organization fit together without a gap. Checked from", 200000)
	ask("The 250,000 records") // the same result for a minute
	l.all = 250010
	later(chainAge)
	ask("The 250,010 records of your organization fit together without a gap. Checked from", 250000) // only what came since
	later(longChainAge)
	ask("The check goes on: 100,000 of 250,010 records", 0) // from the start again
	later(chainAge)
	ask("The check goes on: 100,000 of 250,010 records", 0) // nobody looked for a while

	l.fails = &audit.BrokenError{Seq: 100005, Reason: "its content was changed"}
	ask("Something is wrong at record 100005", 100000)
	l.fails = nil
	ask("Something is wrong at record 100005") // the same for a minute, or each look would begin at the first record again
	seq = 250020
	ask("Something is wrong at record 100005") // also for a record from after it
	seq = 7
	later(chainAge)
	ask("The check goes on: 100,000 of", 0)

	ask("The check goes on: 200,000 of", 100000)
	ask("The 250,010 records", 200000)
	later(chainAge)
	l.fails = &audit.BrokenError{Seq: 250011, Reason: "its content was changed"}
	ask("Something is wrong at record 250011", 250010)
	l.fails = nil
	later(chainAge)
	ask("The check goes on: 100,000 of", 0) // everything again, not only what came since

	later(40 * time.Second)
	l.fails = io.ErrUnexpectedEOF
	ask("could not be checked right now", 100000)
	l.fails = nil
	later(40 * time.Second)
	ask("The check goes on: 100,000 of", 0) // tries that failed don't keep the place young

	srv, _ = New(config.Config{Stage: config.StageLocal, PublicURL: local, DevSignIn: true}, st, l, slog.New(slog.DiscardHandler), "test")
	l.stops = 2
	ask("could not be checked right now", 0, 100000)
	l.stops = 0
	ask("The 250,010 records of your organization fit together without a gap. Checked at", 0, 100000, 200000) // all in one request
	srv.chainPart = -1

	// More came, and what is new takes two requests. A record that is only part of the second one doesn't get the result from before.
	l.all, seq = 350020, 350015
	ask("The check goes on: 350,010 of 350,020 records", 250010)
	later(50 * time.Second)
	ask("The 350,020 records of your organization fit together without a gap. Checked from", 350010)
	later(50 * time.Second)
	ask("The 350,020 records") // a long check is shown for a minute after its end
	l.all, seq = 450030, 450025
	ask("The check goes on: 450,020 of 450,030 records", 350020)
	seq = 450015
	ask("The 450,030 records", 450020) // the check has seen it, the result from before has not

	// Nobody can say whether there is such a record, so the page doesn't show the result from before it.
	l.all, seq, l.lost = 450040, 450035, true
	ask("could not be checked right now")
	l.lost = false
	ask("The 450,040 records", 450030)
}

// The first records are never shown as fine for longer than a minute, also when a new record makes the check go on.
func TestWhatIsNewDoesNotMakeAnOldCheckYoung(t *testing.T) {
	p := newPortal(t)
	p.add(t, p.alice, audit.Call{UserID: "u", Tool: "x"})
	see := func(seq int64, want string) {
		t.Helper()
		if _, part := p.get(t, &p.alice, fmt.Sprintf("/audit/%d/chain", seq), "HX-Request"); !strings.Contains(part, want) {
			t.Errorf("record %d: %s, want %q", seq, part, want)
		}
	}
	see(1, "The check found no change")
	// A number that no record has starts no check while the last result is young.
	n := p.trail.checks.Load()
	for _, number := range []string{"9000000000000000000", "99999999999999999999999", "none"} {
		p.get(t, &p.alice, "/audit/"+number+"/chain", "HX-Request")
		if code, _ := p.get(t, &p.alice, "/audit/"+number+"/chain"); code != 404 {
			t.Errorf("%s: %d", number, code)
		}
	}
	if p.trail.checks.Load() != n {
		t.Error("a made-up number started a check")
	}
	v, _ := p.srv.chains.Load(p.alice.TenantID)
	c := v.(*chainCheck)
	c.began, c.until = c.began.Add(-58*time.Second), c.until.Add(-58*time.Second)
	began := c.began
	p.past(t, p.alice, `UPDATE audit_records SET tool = 'y' WHERE seq = 1`)
	r := p.add(t, p.alice, audit.Call{UserID: "u", Tool: "new"})
	see(r.Seq, "Checked from")
	if !c.result.Began.Equal(began) || !c.result.Checked.After(began.Add(50*time.Second)) {
		t.Errorf("checked from %v to %v, and it began at %v", c.result.Began, c.result.Checked, began)
	}
	c.began, c.until = c.began.Add(-2*time.Second), c.until.Add(-2*time.Second)
	see(1, "Something is wrong at record 1:")
}

// failingTrail stands for a database that is away, or for an audit trail that many people read.
type failingTrail struct{ onlyChoices, onlyList, busy bool }

func (f failingTrail) why() error {
	if f.busy {
		return audit.ErrBusy
	}
	return io.ErrUnexpectedEOF
}

func (f failingTrail) List(context.Context, string, audit.Filter) ([]audit.Record, bool, error) {
	if f.onlyChoices {
		return nil, false, nil
	}
	return nil, false, f.why()
}
func (failingTrail) Refused(context.Context, string, time.Time) (int, bool, error) {
	return 0, false, io.ErrUnexpectedEOF
}
func (failingTrail) Busiest(context.Context, string, time.Time, int) ([]audit.Busy, error) {
	return nil, io.ErrUnexpectedEOF
}
func (f failingTrail) Choices(context.Context, string) (audit.Choices, error) {
	if f.onlyList {
		return audit.Choices{}, nil
	}
	return audit.Choices{}, f.why()
}
func (failingTrail) Get(context.Context, string, int64) (audit.Record, error) {
	return audit.Record{}, io.ErrUnexpectedEOF
}
func (f failingTrail) VerifyPart(context.Context, string, *audit.Check) error { return f.why() }
func (failingTrail) AppendChange(context.Context, pgx.Tx, string, audit.Change) error {
	return io.ErrUnexpectedEOF
}

func TestAuditWithoutDatabaseSaysSo(t *testing.T) {
	st := newMem()
	u, _ := st.UpsertUser(context.Background(), store.Identity{IdP: "dev", Subject: "a"})
	token, _, _ := st.CreateSession(context.Background(), u)
	local, _ := url.Parse("http://localhost:8080")
	for _, c := range []struct {
		trail failingTrail
		path  string
		code  int
		text  string
	}{
		{failingTrail{}, "/audit", 503, "could not be read"},
		{failingTrail{onlyChoices: true}, "/audit", 503, "could not be read"},
		{failingTrail{onlyList: true}, "/audit", 503, "could not be read"},
		{failingTrail{}, "/audit/1", 503, "could not be read"},
		{failingTrail{}, "/audit/1/chain", 200, "could not be checked"},
		{failingTrail{busy: true}, "/audit", 503, "Too many people read it at the same moment. Try again in a few seconds."},
		{failingTrail{busy: true, onlyChoices: true}, "/audit", 503, "The audit trail is busy"},
		{failingTrail{busy: true}, "/audit/1/chain", 200, "could not be checked"},
	} {
		srv, err := New(config.Config{Stage: config.StageLocal, PublicURL: local, DevSignIn: true}, st, c.trail, slog.New(slog.NewTextHandler(io.Discard, nil)), "test")
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest("GET", c.path, nil)
		req.AddCookie(&http.Cookie{Name: "besfort_session", Value: token})
		req.Header.Set("HX-Request", "true")
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, req)
		if w.Code != c.code || !strings.Contains(w.Body.String(), c.text) {
			t.Errorf("%+v = %d %s", c, w.Code, w.Body)
		}
	}
}

// meetingTrail answers a read only while the other one is running too.
type meetingTrail struct {
	failingTrail
	list, choices chan struct{}
	crash         bool
}

func meet(mine, other chan struct{}) error {
	close(mine)
	select {
	case <-other:
		return nil
	case <-time.After(5 * time.Second):
		return errors.New("the other read has not started")
	}
}

func (m meetingTrail) List(_ context.Context, _ string, _ audit.Filter) ([]audit.Record, bool, error) {
	return nil, false, meet(m.list, m.choices)
}

func (m meetingTrail) Choices(_ context.Context, _ string) (audit.Choices, error) {
	err := meet(m.choices, m.list)
	if m.crash {
		panic("crash while reading")
	}
	return audit.Choices{}, err
}

func TestAuditReadsAtTheSameTime(t *testing.T) {
	st := newMem()
	u, _ := st.UpsertUser(context.Background(), store.Identity{IdP: "dev", Subject: "a"})
	token, _, _ := st.CreateSession(context.Background(), u)
	local, _ := url.Parse("http://localhost:8080")
	for _, crash := range []bool{false, true} {
		var out strings.Builder
		trail := meetingTrail{list: make(chan struct{}), choices: make(chan struct{}), crash: crash}
		srv, err := New(config.Config{Stage: config.StageLocal, PublicURL: local, DevSignIn: true}, st, trail, slog.New(slog.NewTextHandler(&out, nil)), "test")
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest("GET", "/audit", nil)
		req.AddCookie(&http.Cookie{Name: "besfort_session", Value: token})
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, req)
		// A crash in one of them is an error for this request, and the server goes on.
		want := http.StatusOK
		if crash {
			want = http.StatusInternalServerError
		}
		if w.Code != want || strings.Contains(out.String(), "crash while reading") != crash || strings.Contains(out.String(), "meetingTrail.Choices") != crash {
			t.Errorf("crash = %v: %d, log %s", crash, w.Code, out.String())
		}
	}
}

func TestAuditIsFastWithManyRecords(t *testing.T) {
	p := newPortal(t)
	p.past(t, p.alice, `INSERT INTO audit_chains (tenant_id) VALUES (current_setting('besfort.tenant_id')::uuid);
		INSERT INTO audit_records SELECT current_setting('besfort.tenant_id')::uuid, n, now() - (100001 - n) * interval '6 s', 'id-' || n % 60, 'Person ' || n % 60,
		       'claude-ai 1.0', 'office', 'fw' || n % 40, 'fortigate_tool_' || n % 30, '{"limit":50}', CASE n % 9 WHEN 0 THEN 'denied' ELSE 'allowed' END,
		       '', 'ok', 12, 2, repeat('b', 64), repeat('a', 64), repeat('a', 64) FROM generate_series(1, 100000) n;
		INSERT INTO device_names (tenant_id, device, name, note) SELECT current_setting('besfort.tenant_id')::uuid, 'quiet' || n, 'Known ' || n, '' FROM generate_series(1, 1000) n`)
	const limit = 300 * time.Millisecond
	for _, path := range []string{"/audit", "/audit?before=200", "/audit?person=id-7&device=fw7&decision=denied", "/audit?q=nothing-has-this-name", "/audit?q=known", "/audit?day=" + time.Now().UTC().AddDate(0, 0, -5).Format(dayFormat), "/audit/77777"} {
		best := time.Hour
		for range 5 {
			start := time.Now()
			if code, _ := p.get(t, &p.alice, path); code != 200 {
				t.Fatalf("%s = %d", path, code)
			}
			best = min(best, time.Since(start))
		}
		t.Logf("%s took %s", path, best)
		if best > limit {
			// A busy computer is slow for other reasons, so only the checks on GitHub insist.
			say := t.Logf
			if os.Getenv("CI") != "" {
				say = t.Errorf
			}
			say("TOO SLOW: %s took %s, the limit is %s", path, best, limit)
		}
	}
}

func TestARefusedCallLeadsToTheNextStep(t *testing.T) {
	p := newPortal(t)
	p.startRelays(t)
	bob := p.viewer(t)
	const box = `<section id="next"`
	page := func(c audit.Call) (list, record string) {
		t.Helper()
		c.UserID, c.User = p.alice.ID, "Alice"
		r := p.add(t, p.alice, c)
		_, list = p.get(t, &bob, "/audit")
		_, row, _ := strings.Cut(list, fmt.Sprintf(`id="call-%d"`, r.Seq))
		row, _, _ = strings.Cut(row, "</tr>")
		_, record = p.get(t, &bob, fmt.Sprintf("/audit/%d", r.Seq))
		return html.UnescapeString(row), html.UnescapeString(record)
	}
	for _, c := range []struct {
		call         audit.Call
		row          string
		record, link string
	}{
		{audit.Call{Tool: "a", Decision: audit.Denied, Outcome: audit.Failed, Reason: "all AI access of your organization is paused: an admin can resume it in Besfort"}, ">Access paused<", "An admin can resume it with the button at the top of every page.", ""},
		{audit.Call{Tool: "a", Decision: audit.Denied, Outcome: audit.Failed, Reason: "too many calls: an admin allows this AI client at most 3 in a minute"}, ">Too many calls<", "an admin can raise it.", `href="/clients"`},
		{audit.Call{Tool: "a", Outcome: audit.Failed, Reason: "the call took longer than 60 seconds and was stopped"}, ">Failed: took too long<", "Ask for less at once", `href="/devices"`},
		{audit.Call{Tool: "a", Outcome: audit.Failed, Reason: "the answer is larger than 640 KB"}, ">Failed: too large<", `"besfort review --device NAME" shows all of it.`, ""},
		{audit.Call{Tool: "a", Outcome: audit.Canceled, Reason: "the AI client stopped the call"}, ">Stopped: by the AI client<", "Often nothing is wrong", ""},
		{audit.Call{Tool: "a", Decision: audit.Denied, Outcome: audit.Canceled, Reason: "the AI client stopped the call"}, ">Stopped: by the AI client<", "Often nothing is wrong", ""},
		{audit.Call{Tool: "a", Outcome: audit.Failed, Reason: link.ErrBusy.Error()}, ">Failed: relay is busy<", "Ask again in a moment.", ""},
		{audit.Call{Tool: "a", Outcome: audit.Failed, Reason: "of a later version"}, ">Failed<", "", ""},
		{audit.Call{Tool: "a", Outcome: audit.Canceled}, ">Stopped<", "", ""},
		{audit.Call{Tool: "a", Reason: "the AI client stopped the call"}, "", "", ""}, // it worked, so there is nothing to do
	} {
		row, record := page(c.call)
		if c.row == "" {
			if strings.Contains(row, "Failed") || strings.Contains(row, "Stopped") || strings.Contains(row, "By the AI client") {
				t.Errorf("a call that worked: %s", row)
			}
		} else if !strings.Contains(row, c.row) {
			t.Errorf("%q: the list lacks %q: %s", c.call.Reason, c.row, row)
		}
		main := record[strings.Index(record, "<main"):]
		if strings.Contains(main, box) != (c.record != "") || c.record != "" && !strings.Contains(main, c.row) || !strings.Contains(main, c.record) || !strings.Contains(main, c.link) {
			t.Errorf("%q: the record does not say %q with %q: %s", c.call.Reason, c.record, c.link, main)
		}
	}

	// After an error from the relay, the page says how the device is now.
	id, key, err := link.Enroll(t.Context(), p.url, link.Network{}, p.code(t, p.alice), "office")
	if err != nil {
		t.Fatal(err)
	}
	r := &link.Relay{Server: p.url, ID: id, Key: key, Version: "v1", Run: func(context.Context, link.Call) link.Result { return link.Result{} },
		Devices: func(context.Context) []link.Device {
			return []link.Device{{Name: "fw", Type: "FortiGate", Reachable: true, Since: time.Now()}, {Name: "away", Type: "FortiGate", Problem: "<b>no</b> answer", Since: time.Now()}, {Name: "old", Type: "FortiGate", Since: time.Now()}}
		}}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() { _ = r.Connect(ctx) }()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if _, page := p.get(t, &p.alice, "/devices"); strings.Contains(page, ">fw") {
			break
		}
	}
	const failed = "the relay answered with an error, and whoever made the call got its text."
	for device, want := range map[string]string{"fw": "the relay can read fw. If it was away before, ask again.", "away": "the relay can't read away: &lt;b&gt;no&lt;/b&gt; answer", "old": "the relay can't read old.<", "gone": "", "": ""} {
		rec := p.add(t, p.alice, audit.Call{UserID: p.alice.ID, Tool: "a", Device: device, Outcome: audit.Failed, Reason: failed})
		_, page := p.get(t, &bob, fmt.Sprintf("/audit/%d", rec.Seq))
		page = strings.ReplaceAll(page, "&#39;", "'")
		if !strings.Contains(page, want) || strings.Contains(page, "At the moment") != (want != "") {
			t.Errorf("the device %q: want %q in %s", device, want, page[strings.Index(page, "<main"):])
		}
	}
	for _, c := range []audit.Call{{Outcome: audit.OK}, {Outcome: audit.Canceled, Reason: "the AI client stopped the call"}, {Outcome: audit.Failed, Reason: "the answer is larger than 1024 KB: ask for less"},
		{Outcome: audit.Failed, Reason: "the call took longer than 60 seconds and was stopped"}, {Decision: audit.Denied, Outcome: audit.Failed, Reason: "too many calls: at most 60 in a minute for each person"}} {
		c.UserID, c.Tool, c.Device = p.alice.ID, "a", "fw"
		if _, page := p.get(t, &bob, fmt.Sprintf("/audit/%d", p.add(t, p.alice, c).Seq)); strings.Contains(page, "At the moment") {
			t.Errorf("the device has nothing to do with this: %+v", c)
		}
	}
}

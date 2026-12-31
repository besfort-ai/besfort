// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package microsoft_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/internal/devicetls"
	"github.com/besfort-ai/besfort/internal/guard"
	"github.com/besfort-ai/besfort/internal/microsoft"
	mock "github.com/besfort-ai/besfort/mock/entra"
)

const (
	signInAt = "https://login.microsoftonline.com/" + mock.Directory + "/oauth2/v2.0/token"
	readAt   = "https://graph.microsoft.com/v1.0/"
	kind     = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
)

// No test may reach Microsoft. The simulation has an IP address, so nothing here needs a name server.
func TestMain(m *testing.M) {
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("none in a test") }}
	os.Exit(m.Run())
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

var (
	key   = must(rsa.GenerateKey(rand.Reader, 2048))
	from  = time.Now().Add(-time.Hour).Truncate(time.Second)
	to    = from.AddDate(1, 0, 0)
	right = must(mock.Certificate(key, from, to))
	usual = microsoft.Config{Name: "office", DirectoryID: mock.Directory, ApplicationID: strings.ToUpper(mock.App), Key: key, Certificate: right}
)

// graph is a service like Microsoft Graph, with nothing but one list. It takes a token with any rights, and knows only which they are.
var graph = microsoft.Service[string]{
	Kind: "entra", Host: mock.ReadHost, Base: "/v1.0/",
	Readable:  []microsoft.Address{{Path: regexp.MustCompile(`^people$`), Query: regexp.MustCompile(`^(%24top=[0-9]{1,3})?$`)}},
	Rights:    func(ctx context.Context, token string) (string, error) { return rolesIn(ctx, token), nil },
	Forbidden: func(path string) string { return ": the app of the relay may not read " + path },
}

func rolesIn(ctx context.Context, token string) string {
	claims, _ := microsoft.Claims(ctx, token, "roles")
	return fmt.Sprintf("%s", claims["roles"])
}

func connect(service microsoft.Service[string], cfg microsoft.Config, address, pin string) *microsoft.Client[string] {
	cl := must(microsoft.NewClient(service, cfg))
	cl.SwapForTest(address, must(devicetls.Config(pin, "")))
	return cl
}

// lab is a client with a simulation of its own, and a clock that both of them use.
type lab struct {
	*mock.Server
	t     *testing.T
	cl    *microsoft.Client[string]
	asked atomic.Int32
	now   atomic.Int64
	sent  atomic.Value // the last signed text
	// spoil may answer instead of the simulation, and says whether it did.
	spoil func(http.ResponseWriter, *http.Request) bool
}

func start(t *testing.T, cfg microsoft.Config) *lab { t.Helper(); return startAs(t, graph, cfg) }

func startAs(t *testing.T, service microsoft.Service[string], cfg microsoft.Config) *lab {
	t.Helper()
	l := &lab{Server: mock.New(cfg.Certificate), t: t}
	l.Host = service.Host
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		l.asked.Add(1)
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		if form, _ := url.ParseQuery(string(body)); form.Has("client_assertion") {
			l.sent.Store(form.Get("client_assertion"))
		}
		if l.spoil == nil || !l.spoil(w, r) {
			l.ServeHTTP(w, r)
		}
	}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	pin := sha256.Sum256(srv.Certificate().Raw)
	l.cl = connect(service, cfg, srv.Listener.Addr().String(), hex.EncodeToString(pin[:]))
	l.now.Store(time.Now().Unix())
	l.Now = func() time.Time { return time.Unix(l.now.Load(), 0) }
	l.cl.SetNowForTest(l.Now)
	l.Answers["people"] = mock.Object{"value": mock.List{}}
	return l
}

func (l *lab) later(d time.Duration) { l.now.Add(int64(d / time.Second)) }

// signIn signs in when that is necessary, and read reads an address the way a tool does.
func (l *lab) signIn() error { return l.cl.SignInForTest(l.t.Context()) }
func (l *lab) read() error   { return l.cl.GetForTest(l.t.Context(), "people", nil, &struct{}{}) }

// secrets are pieces of the last signed text and of the token.
func (l *lab) secrets() (all []string) {
	signed, _ := l.sent.Load().(string)
	for _, one := range []string{signed, l.Token()} {
		if one != "" {
			all = append(all, one, one[:30], one[len(one)-30:])
		}
	}
	return all
}

// fails looks for texts in an error. None may come from the simulation, and none from the sign-in.
func (l *lab) fails(what string, err error, texts ...string) {
	l.t.Helper()
	for _, text := range texts {
		if err == nil || !strings.Contains(err.Error(), text) {
			l.t.Errorf("%s: %v\nwant %q", what, err, text)
		}
	}
	if err != nil && (strings.Contains(err.Error(), "quoted") || strings.Contains(err.Error(), "ade up") || slices.ContainsFunc(l.secrets(), func(one string) bool { return strings.Contains(err.Error(), one) }) || !strings.HasPrefix(err.Error(), "entra office: ")) {
		l.t.Errorf("%s: %v", what, err)
	}
}

// Whatever the relay wants to send: only the sign-in and the GET requests on the list go out.
func TestOnlyTheSignInAndGET(t *testing.T) {
	l := start(t, usual)
	l.cl.AllowForTest(`^groups/[0-9]{1,3}/members$`, `^$`)
	l.cl.AllowForTest(`^/beta/people$`, `^$`) // without /v1.0/ in front, nothing on the list counts
	const people, members, login = readAt + "people?%24top=100", readAt + "groups/1/members", "https://login.microsoftonline.com/"
	form := func() url.Values {
		return url.Values{"grant_type": {"client_credentials"}, "client_id": {mock.App}, "scope": {"https://graph.microsoft.com/.default"}, "client_assertion_type": {kind}, "client_assertion": {l.cl.AssertionForTest()}}
	}
	send := func(method, address, body string, change func(*http.Request)) error {
		var r io.Reader
		if body != "" {
			r = strings.NewReader(body)
		}
		req := must(http.NewRequest(method, address, r))
		req.Header = http.Header{"Accept": {"application/json"}, "Authorization": {"Bearer made-up"}}
		if method == "POST" {
			req.Header = http.Header{"Accept": {"application/json"}, "Content-Type": {"application/x-www-form-urlencoded"}}
		}
		if change != nil {
			change(req)
		}
		return l.cl.SendForTest(req)
	}
	refused := func(what, method, address, body string, change func(*http.Request)) {
		t.Helper()
		if err := send(method, address, body, change); !errors.Is(err, microsoft.ErrNotReadOnly) {
			t.Errorf("%s: %s %s %.80q: %v", what, method, address, body, err)
		}
	}
	good := form().Encode()
	for _, method := range []string{"POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "CONNECT", "TRACE", "post", "get", "START"} {
		for _, address := range []string{people, members, readAt + "users", readAt + "$batch", signInAt + "/"} {
			refused("method", method, address, "", nil)
			refused("method", method, address, good, nil)
		}
		if method != "POST" {
			refused("method", method, signInAt, good, nil)
			refused("method", method, signInAt, good, func(r *http.Request) {
				r.Header = http.Header{"Accept": {"application/json"}, "Content-Type": {"application/x-www-form-urlencoded"}}
			})
		}
	}
	for from, tos := range map[string][]string{
		"https:": {"http:"}, "https://": {"https://a:b@"}, "token": {"token/", "token?", "token?x=1", "%74oken", "Token", "logout"}, "/v2.0": {"", "%2Fv2.0", "/x/../v2.0", "//v2.0"},
		mock.Directory: {"common", "organizations", mock.App, "", "/" + mock.Directory}, "login.microsoftonline.com": {"graph.microsoft.com", "LOGIN.microsoftonline.com", "login.microsoftonline.com.", "login.microsoftonline.com:443", "login.microsoftonline.com:8443", "login.microsoftonline.us", "login.microsoftonline.com.example", "127.0.0.1"},
	} {
		for _, to := range tos {
			refused("address", "POST", strings.Replace(signInAt, from, to, 1), good, nil)
		}
	}
	for name, others := range map[string][]string{"grant_type": {"password", ""}, "client_id": {mock.Directory, ""}, "scope": {"https://graph.microsoft.com/User.ReadWrite.All", ""}, "client_assertion_type": {"x", ""}, "client_assertion": {"", "a.b", "a.b.c.d", "a.b.c\n", "a.b.c=", "a.b." + strings.Repeat("c", 16<<10)}} {
		v := form()
		v.Set("client_secret", "x")
		refused("a field more", "POST", signInAt, v.Encode(), nil)
		v.Del("client_secret")
		v.Add(name, v.Get(name))
		refused(name+" twice", "POST", signInAt, v.Encode(), nil)
		v.Del(name)
		refused("no "+name, "POST", signInAt, v.Encode(), nil)
		v.Set("client_secret", "x")
		refused("another field for "+name, "POST", signInAt, v.Encode(), nil)
		for _, other := range others {
			v = form()
			v.Set(name, other)
			refused(name, "POST", signInAt, v.Encode(), nil)
		}
	}
	longest := form()
	longest.Set("client_assertion", "a.b."+strings.Repeat("c", 16<<10-len(good)+len(longest.Get("client_assertion"))-4))
	for _, body := range []string{longest.Encode() + "x", "", good + "&", "&" + good, good + ";x=1", good + "&client_secret=x", good + "&=x", strings.Replace(good, "&", "&&", 1), strings.Replace(good, "grant_type", "%67rant_type", 1), strings.Replace(good, "%2F", "/", 1), good + strings.Repeat(" ", 1<<20), "x" + good, "{}"} {
		refused("body", "POST", signInAt, body, nil)
	}
	for _, path := range []string{"", "users", "People", "people?", "people?%24top=1000", "people?$top=100", "people?%24top=100&x=1", "people?x=1&%24top=100", "people/", "people/1", "groups/1/members?", "groups/1/members?x=1", "groups/x/members", "groups/1%2Fmembers", "groups/1/%6Dembers", "groups/../people"} {
		refused("path", "GET", readAt+path, "", nil)
	}
	for _, address := range []string{"https://graph.microsoft.com/beta/people", "https://graph.microsoft.com/people", "https://graph.microsoft.com//v1.0/people", "https://graph.microsoft.com:443/v1.0/people", "https://graph.microsoft.us/v1.0/people", login + "v1.0/people", "https://other.example/v1.0/people", "https://other.microsoft.com/v1.0/people", "http://graph.microsoft.com/v1.0/people", "https://a:b@graph.microsoft.com/v1.0/people", signInAt} {
		refused("address", "GET", address, "", nil)
	}
	refused("a body", "GET", members, "x", nil)
	for what, change := range map[string]func(*http.Request){
		"Host": func(r *http.Request) { r.Host = "other.example" }, "host": func(r *http.Request) { r.URL.Host = "other.example" }, "scheme": func(r *http.Request) { r.URL.Scheme = "http" },
		"opaque":   func(r *http.Request) { r.URL.Opaque = "//" + r.URL.Host + "/v1.0/users" }, // another address behind the host
		"override": func(r *http.Request) { r.Header.Set("X-HTTP-Method-Override", "DELETE") }, "no Accept": func(r *http.Request) { r.Header.Del("Accept") }, "two Accepts": func(r *http.Request) { r.Header.Add("Accept", "application/json") },
		"another type": func(r *http.Request) { r.Header.Set("Content-Type", "application/json") }, "another key": func(r *http.Request) { r.Header.Set("Authorization", "Basic bWFkZTp1cA==") }, "no key and no type": func(r *http.Request) { r.Header = http.Header{"Accept": {"application/json"}, "X": {"y"}} },
		"chunks": func(r *http.Request) { r.TransferEncoding = []string{"chunked"} }, "trailer": func(r *http.Request) { r.Trailer = http.Header{"X": {"y"}} },
	} {
		refused(what, "GET", members, "", change)
		refused(what, "POST", signInAt, good, change)
	}
	if n := l.asked.Load(); n != 0 {
		t.Errorf("%d requests arrived", n)
	}
	for address, method := range map[string]string{people: "GET", members: "GET", signInAt: "POST"} { // the same ones, but not changed
		if err := send(method, address, map[string]string{"POST": good}[method], nil); err != nil {
			t.Errorf("%s: %v", address, err)
		}
	}
	if proxy, check := l.cl.WaysForTest(); proxy || check == nil || l.asked.Load() != 3 {
		t.Errorf("%d requests, or the token can go to a proxy", l.asked.Load())
	}
}

// The connection is as strict as for any address on the internet, and a certificate that isn't Microsoft's gets nothing.
func TestCertificateOfMicrosoft(t *testing.T) {
	l := start(t, usual)
	cl := must(microsoft.NewClient(graph, usual))
	err := cl.SignInForTest(t.Context()) // without a simulation, and without a name server
	l.fails("no name server", err, "could not find out where login.microsoftonline.com is")
	if _, check := cl.WaysForTest(); check.InsecureSkipVerify || check.RootCAs != nil || check.VerifyConnection != nil || check.ServerName != "" || check.MinVersion < tls.VersionTLS12 {
		t.Errorf("%+v", check)
	}
	srv := httptest.NewUnstartedServer(l)
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	cl.SwapForTest(srv.Listener.Addr().String(), nil)
	err = cl.SignInForTest(t.Context())
	l.fails("a certificate of somebody else", err, "sign-in: the certificate that came from login.microsoftonline.com is not Microsoft's")
	srv.Close()
	err = cl.SignInForTest(t.Context())
	l.fails("nobody there", err, "the relay can't reach login.microsoftonline.com")
	if l.SignIns() != 0 || l.Wrong() != 0 {
		t.Error("a request arrived")
	}
}

// Nobody can send the signed text or the token somewhere else.
func TestRedirects(t *testing.T) {
	for _, first := range []string{"POST", "GET"} {
		for _, code := range []int{301, 302, 303, 307, 308} {
			for _, to := range []string{"https://other.example/x", signInAt, readAt + "people"} {
				l := start(t, usual)
				l.spoil = func(w http.ResponseWriter, r *http.Request) bool {
					if r.Method == first {
						w.Header().Set("Location", to)
						w.WriteHeader(code)
					}
					return r.Method == first
				}
				l.fails(first+" to "+to, l.read(), fmt.Sprintf("HTTP %d: the answer sends the relay to another address, and it never goes there", code))
				if n := l.asked.Load(); n != 1 && first == "POST" || n != 2 && first == "GET" {
					t.Errorf("%s, %d to %s: %d requests", first, code, to, n)
				}
			}
		}
	}
}

// The simulation checks the signature and each field. Here is that there is nothing else, and that each text is new.
func TestWhatGoesOut(t *testing.T) {
	l := start(t, usual)
	seen := map[any]bool{}
	for range 20 {
		var claims map[string]any
		middle := must(base64.RawURLEncoding.DecodeString(strings.Split(l.cl.AssertionForTest(), ".")[1]))
		if err := json.Unmarshal(middle, &claims); err != nil || !slices.Equal(slices.Sorted(maps.Keys(claims)), []string{"aud", "exp", "iat", "iss", "jti", "nbf", "sub"}) || seen[claims["jti"]] {
			t.Fatalf("%s", middle)
		}
		seen[claims["jti"]] = true
	}
	var headers []string
	l.spoil = func(_ http.ResponseWriter, r *http.Request) bool {
		headers = append(headers, fmt.Sprint(r.Method, " ", r.Host, " ", slices.Sorted(maps.Keys(r.Header))))
		return false
	}
	if want := []string{"POST login.microsoftonline.com [Accept Accept-Encoding Content-Length Content-Type User-Agent]", "GET graph.microsoft.com [Accept Accept-Encoding Authorization User-Agent]"}; l.read() != nil || !slices.Equal(headers, want) {
		t.Errorf("got  %q\nwant %q", headers, want)
	}
}

func TestSignIn(t *testing.T) {
	l := start(t, usual)
	question := func(want int) {
		t.Helper()
		if err := l.read(); err != nil || l.SignIns() != want {
			t.Errorf("%d sign-ins, want %d, %v", l.SignIns(), want, err)
		}
	}
	question(1)
	l.EndToken()
	question(2)
	l.EndToken()
	var wait sync.WaitGroup
	for range 20 { // many calls at once wait for one sign-in
		wait.Go(func() {
			if err := l.signIn(); err != nil || l.read() != nil {
				t.Error("a call at the same time", err)
			}
		})
	}
	wait.Wait()
	question(3)
	// Whatever Microsoft says, the relay keeps a token for one hour at most. It signs in a minute before the end, and a short one is good for half its time.
	for lasts, good := range map[int]time.Duration{3599: 3539 * time.Second, 24 * 3600: 59 * time.Minute, 1 << 40: 59 * time.Minute, 60: 30 * time.Second} {
		l.Lasts = lasts
		l.EndToken()
		n := l.SignIns() + 1
		question(n)
		l.later(good - time.Second)
		question(n)
		l.later(time.Second)
		question(n + 1)
	}
	if l.Wrong() != 0 {
		t.Errorf("%d wrong requests", l.Wrong())
	}
	// A token that Microsoft gives and then doesn't take gets one more sign-in for each question, and no more.
	l.spoil = func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method == "GET" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"error":{"message":"quoted"}}`)
		}
		return r.Method == "GET"
	}
	n, asked := l.SignIns(), l.asked.Load()
	l.fails("never taken", l.read(), "GET /v1.0/people: HTTP 401: Microsoft no longer takes the token of the sign-in")
	if l.SignIns() != n+1 || l.asked.Load() != asked+3 {
		t.Errorf("%d sign-ins, %d requests", l.SignIns()-n, l.asked.Load()-asked)
	}
}

// A refused sign-in is tried once more after 5 minutes and then not again. When somebody repairs the app, it counts from the start.
func TestRefusedSignIn(t *testing.T) {
	const pause = 5 * time.Minute
	for i, steps := range [][]struct {
		later        time.Duration
		code, number int // of the refusal. 0: Microsoft would take the sign-in
		asked        int32
	}{
		{{0, 400, 700027, 1}, {0, 0, 0, 1}, {pause - time.Second, 400, 700027, 1}, {time.Second, 400, 700027, 2}, {pause, 0, 0, 2}, {24 * time.Hour, 0, 0, 2}},
		{{0, 401, 1234567, 1}, {pause, 401, 1234567, 2}, {time.Hour, 0, 0, 2}}, {{0, 403, 53003, 1}, {pause - time.Second, 0, 0, 1}, {24 * time.Hour, 403, 53003, 2}, {time.Hour, 0, 0, 2}},
		{{0, 400, 700016, 1}, {pause, 0, 0, -2}, {time.Hour, 400, 700016, 3}, {pause, 0, 0, -4}}, // less than 0: it works
	} {
		l := start(t, usual)
		for _, s := range steps {
			l.later(s.later)
			l.Status, l.Refuse = s.code, s.number
			err := l.signIn()
			if n := l.asked.Load(); n != max(s.asked, -s.asked) || (err == nil) != (s.asked < 0) {
				t.Errorf("%d: %d sign-ins, want %d, %v", i, n, s.asked, err)
			}
			if err != nil {
				l.fails("refused", err, "sign-in: HTTP 40", ", AADSTS", "then start the relay again if it is running")
			}
		}
	}
	l := start(t, usual) // a token that Microsoft no longer took is gone, also when there is no new one
	if err := l.read(); err != nil {
		t.Error(err)
	}
	l.EndToken()
	l.Refuse = 700027
	l.fails("no new token", l.read(), "sign-in: HTTP 400, AADSTS700027")
	l.fails("after that", l.signIn(), "sign-in: HTTP 400, AADSTS700027")
}

// Each answer that isn't a token has to be an error that says what to do. again: the next question asks Microsoft at once.
// Those with a / are of an address that a tool reads.
func TestErrors(t *testing.T) {
	const token = `{"token_type":"Bearer","expires_in":3599,"access_token":`
	long := strings.Repeat("quoted", 200_000)
	for _, c := range []struct {
		code         int
		answer, want string
		again        bool
	}{
		{400, `{"error_codes":[90002],"error_description":"AADSTS90002: quoted"}`, "HTTP 400, AADSTS90002: Microsoft knows no directory with this ID", false},
		{400, `{"error_codes":[700016]}`, "AADSTS700016: the directory has no app with this ID", false},
		{401, `{"error_description":"AADSTS700027: quoted"}`, "HTTP 401, AADSTS700027: Microsoft doesn't take the certificate", false},
		{401, `{"error_codes":[7000112]}`, "AADSTS7000112: the app of the relay is switched off", false},
		{400, `{"error_codes":[53003]}`, "AADSTS53003: a rule of the directory for Conditional Access blocks the app", false},
		{401, `{"error_codes":[700024]}`, "AADSTS700024: for Microsoft, the signed text of the relay is too old or from the future; check the clock", false},
		{400, `{"error_codes":[12345,90002]}`, "AADSTS90002: Microsoft knows no directory", false},
		{400, `{"error_codes":[1234567,7654321]}`, "HTTP 400, AADSTS1234567: the sign-in was refused; check the directory ID, the application ID and the certificate of the app; then start", false},
		{400, `{"error_codes":"quoted","error_description":"AADSTS5009: quoted"}`, "HTTP 400, AADSTS5009: the sign-in was refused", false},
		{400, `{"error_codes":[123,12345678,-12345,1.2345,1e5],"error_description":"AADSTS12345 quoted: x"}`, "HTTP 400: the sign-in was refused", false},
		{403, `<html>quoted`, "HTTP 403: the sign-in was refused", false},
		{400, `{"error_codes":[90002],"x":"` + long + `"}`, "HTTP 400: the sign-in was refused", false},
		{400, `{"error":"temporarily_unavailable","error_codes":[12345]}`, "HTTP 400: Microsoft is too busy for the sign-in; try again", true},
		{500, `quoted`, "HTTP 500: Microsoft has a problem of its own", true}, {404, `quoted`, "HTTP 404", true}, {204, ``, "HTTP 204", true},
		{200, `<html>quoted`, "the answer is not complete or not in the form Microsoft uses", true},
		{200, `{"token_type":"Bearer","expires_in":3599}`, "it has no token", true}, {200, token + `"quoted-made-up-made-up-\r\nX: y"}`, "it has no token", true}, {200, token + `"quoted.-.-.-.-.-.-"}`, "it has no token", true},
		{200, `{"token_type":"Bearer","access_token":"quoted-made-up-made-up"}`, "it has no token", true}, {200, `{"token_type":"pop","expires_in":3599,"access_token":"quoted-made-up-made-up"}`, "it has no token", true},
		{200, token + `"` + long[:9000] + `"}`, "the token is longer than 8 KB", false}, {200, token + `"` + long + `"}`, "larger than 1 MB, the most the relay reads", true},
		{200, `{"x":[` + strings.Repeat("1,", 60_000) + `1]}`, "more than 50000 entries, the most the relay reads", true},
		{403, `/quoted`, "GET /v1.0/people: HTTP 403: the app of the relay may not read people", true}, {502, `/quoted`, "HTTP 502: Microsoft has a problem of its own", true}, {404, `/quoted`, "HTTP 404", true}, {206, `/{}`, "HTTP 206", true}, {201, `/{}`, "HTTP 201", true},
		{200, `/"` + long + `"`, "larger than 1 MB, the most the relay reads", true}, {200, `/<html>quoted`, "not in the form Microsoft uses", true},
	} {
		l := start(t, usual)
		answer, reads := strings.CutPrefix(c.answer, "/")
		l.spoil = func(w http.ResponseWriter, r *http.Request) bool {
			if spoils := (r.Method == "GET") == reads; !spoils {
				return false
			}
			w.WriteHeader(c.code)
			_, _ = io.WriteString(w, answer)
			return true
		}
		where, asked := map[bool]string{false: "sign-in: ", true: "GET /v1.0/people: "}[reads], int32(1)
		for range 2 {
			l.fails(fmt.Sprintf("%.90s", c.answer), l.read(), where, c.want)
			if n := l.asked.Load(); n != asked && !reads {
				t.Errorf("%.90s: %d requests, want %d", c.answer, n, asked)
			}
			if c.again {
				asked++
			}
		}
	}
}

// Of an answer without an end, the relay reads only the start, also when it is a refusal.
func TestEndlessAnswer(t *testing.T) {
	l := start(t, usual)
	l.Fill = 2 << 20
	l.fails("large", l.read(), "sign-in: ", "larger than 1 MB, the most the relay reads")
	for method, code := range map[string]int{"POST": 200, "GET": 200, "post": 400} {
		var sent atomic.Int64
		l := start(t, usual)
		l.spoil = func(w http.ResponseWriter, r *http.Request) bool {
			if r.Method != strings.ToUpper(method) {
				return false
			}
			w.WriteHeader(code)
			for part := []byte(strings.Repeat(" ", 1<<16)); sent.Load() < 100<<20; {
				n, err := w.Write(part)
				if sent.Add(int64(n)); err != nil {
					break
				}
			}
			return true
		}
		if err := l.read(); err == nil || sent.Load() > 50<<20 {
			t.Errorf("%s, %d: the relay took %d MB, %v", method, code, sent.Load()>>20, err)
		}
	}
}

// When Microsoft wants the relay to wait, it says for how long, and doesn't sign in before.
func TestBusy(t *testing.T) {
	for _, code := range []int{429, 503} {
		for after, wait := range map[string]time.Duration{"120": 2 * time.Minute, "86401": 0, "-5": 0, "quoted": 0, "": 0} {
			l := start(t, usual)
			l.Status, l.Header = code, map[string]string{"Retry-After": after}
			for n := range int32(4) { // more often than a refused sign-in
				err := l.signIn()
				l.fails(after, err, fmt.Sprintf("HTTP %d: Microsoft ", code))
				if until := l.Now().Add(wait).UTC().Format("2006-01-02 15:04:05 UTC"); strings.Contains(err.Error(), "wants no question for 120 seconds, until "+until) != (wait > 0) || l.asked.Load() != n+1 {
					t.Errorf("%q: %d requests, %v", after, l.asked.Load(), err)
				}
				if wait > 0 {
					l.later(wait - time.Second)
					if err := l.signIn(); err == nil || l.asked.Load() != n+1 {
						t.Errorf("%q: asked too early, %v", after, err)
					}
					l.later(time.Second)
				}
			}
		}
	}
}

func TestClock(t *testing.T) {
	for off, want := range map[time.Duration]string{0: "", 5 * time.Minute: "", -5 * time.Minute: "", 12 * time.Minute: "The clock of the relay's computer is 12 minutes behind Microsoft's", -3 * time.Hour: "The clock of the relay's computer is 180 minutes ahead of Microsoft's"} {
		for _, refuse := range []int{0, 1234567} {
			l := start(t, usual)
			now := l.Now()
			l.Now = func() time.Time { return now.Add(off) }
			l.Refuse = refuse
			err := l.signIn()
			switch {
			case want == "" && (strings.Contains(fmt.Sprint(err), "clock") || (err != nil) != (refuse != 0)):
				t.Errorf("%s: %v", off, err)
			case want != "" && refuse == 0:
				l.fails(off.String(), err, "AADSTS700024", "check the clock", want)
			case want != "":
				l.fails(off.String(), err, "AADSTS1234567", want)
			}
		}
	}
}

// The relay looks at its own certificate before it sends anything.
func TestDatesOfTheCertificate(t *testing.T) {
	const long = "2006-01-02 15:04 UTC"
	for at, want := range map[time.Time]string{
		from.Add(-time.Second): "not valid before " + from.UTC().Format(long), from: "", to: "", to.Add(time.Second): "expired on " + to.UTC().Format(long) + ", and the clock of the relay's computer shows " + to.Add(time.Second).UTC().Format(long),
	} {
		l := start(t, usual)
		l.now.Store(at.Unix())
		err := l.signIn()
		if want != "" {
			l.fails(at.String(), err, "sign-in: the certificate of the relay ", want)
		}
		if (err == nil) != (want == "") || (l.asked.Load() == 0) != (want != "") || !l.cl.CertificateEnds().Equal(to) {
			t.Errorf("%s: %d requests, %v", at, l.asked.Load(), err)
		}
	}
}

// The guard knows the signed text and the token, so it removes them wherever they stand.
func TestNothingOfTheSignInIsShown(t *testing.T) {
	l := start(t, usual)
	for range 3 {
		if err := l.signIn(); err != nil || len(l.secrets()) != 6 {
			t.Fatal(err)
		}
		for _, secret := range l.secrets() {
			if text, _ := guard.Error(errors.New("made up " + secret)); strings.Contains(text, secret) {
				t.Errorf("%s", text)
			}
		}
		l.later(time.Hour)
	}
	cfg := usual
	cfg.Key = brokenKey{key}
	l = start(t, cfg)
	if l.fails("a key that can't sign", l.signIn(), "sign-in: the relay can't sign with its key"); l.asked.Load() != 0 {
		t.Error("a request without a signature")
	}
}

type brokenKey struct{ crypto.Signer }

func (brokenKey) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("quoted")
}

// A server that hangs takes one time limit, also when many calls wait. Somebody who stops a question takes nothing from the others.
func TestSlow(t *testing.T) {
	cfg := usual
	cfg.Timeout = time.Second
	l := start(t, cfg)
	l.cl.SetNowForTest(time.Now)
	l.Slow = 20 * time.Second
	began := time.Now()
	var wait sync.WaitGroup
	for range 20 {
		wait.Go(func() {
			err := l.signIn()
			l.fails("slow", err, "sign-in: login.microsoftonline.com did not answer in time")
		})
	}
	wait.Wait()
	if took := time.Since(began); took > 10*time.Second || l.asked.Load() > 5 {
		t.Errorf("%d requests in %s", l.asked.Load(), took)
	}
	l = start(t, usual)
	arrived := make(chan bool, 1)
	l.spoil = func(_ http.ResponseWriter, r *http.Request) bool {
		first := l.asked.Load() == 1
		if first {
			_, _ = io.Copy(io.Discard, r.Body) // or the server doesn't notice the end
			arrived <- true
			<-r.Context().Done()
		}
		return first
	}
	ctx, stop := context.WithCancel(t.Context())
	stopped, waits := make(chan error, 1), make(chan error, 1)
	go func() { stopped <- l.cl.SignInForTest(ctx) }()
	<-arrived
	go func() { waits <- l.signIn() }()
	other, end := context.WithCancel(t.Context())
	end()
	if err := l.cl.SignInForTest(other); !errors.Is(err, context.Canceled) {
		t.Errorf("a call that ends while it waits: %v", err)
	}
	stop()
	if first, second := <-stopped, <-waits; !errors.Is(first, context.Canceled) || second != nil {
		t.Errorf("the stopped call: %v, and the one behind it: %v", first, second)
	}
}

type otherKey struct{ crypto.Signer }

func TestConfig(t *testing.T) {
	small, other := must(rsa.GenerateKey(rand.Reader, 1024)), must(rsa.GenerateKey(rand.Reader, 2048))
	curve := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	of := func(k crypto.Signer) *x509.Certificate { return must(mock.Certificate(k, from, to)) }
	for want, changes := range map[string][]func(*microsoft.Config){
		"": {func(*microsoft.Config) {}, func(d *microsoft.Config) { d.Key = otherKey{key} }}, "needs a name": {func(d *microsoft.Config) { d.Name = "" }},
		"the directory ID and the application ID must be": {func(d *microsoft.Config) { d.DirectoryID = "se-cret.example" }, func(d *microsoft.Config) { d.DirectoryID += "/x" }, func(d *microsoft.Config) { d.DirectoryID = "" }, func(d *microsoft.Config) { d.DirectoryID += "\n" }, func(d *microsoft.Config) { d.ApplicationID = "se-cret" }, func(d *microsoft.Config) { d.ApplicationID = "x" + mock.App }},
		"needs a key and its certificate":                 {func(d *microsoft.Config) { d.Key = nil }, func(d *microsoft.Config) { d.Key = (*rsa.PrivateKey)(nil) }, func(d *microsoft.Config) { d.Certificate = nil }},
		"an RSA key with at least 2048 bits":              {func(d *microsoft.Config) { d.Key, d.Certificate = small, of(small) }, func(d *microsoft.Config) { d.Key, d.Certificate = curve, of(curve) }},
		"doesn't belong to the key":                       {func(d *microsoft.Config) { d.Key = other }, func(d *microsoft.Config) { d.Certificate = of(curve) }},
	} {
		for i, change := range changes {
			d := usual
			change(&d)
			if _, err := microsoft.NewClient(graph, d); (err == nil) != (want == "") || err != nil && (!strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "se-cret")) {
				t.Errorf("%s, %d: %v", want, i, err)
			}
		}
	}
}

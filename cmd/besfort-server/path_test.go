package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"html"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"authelia.com/provider/oauth2"
	"github.com/google/uuid"
	"github.com/hashicorp/go-retryablehttp"
	"github.com/jackc/pgx/v5/pgxpool"
	mcpauth "github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/auth"
	"github.com/besfort-ai/besfort/internal/auth/entratest"
	"github.com/besfort-ai/besfort/internal/config"
	"github.com/besfort-ai/besfort/internal/dbtest"
	"github.com/besfort-ai/besfort/internal/extra"
	"github.com/besfort-ai/besfort/internal/store"
)

// run is the whole server with an empty database, HTTPS with a certificate authority of its own,
// and a simulated Microsoft sign-in. The server has its normal settings. Only this test process
// sends the name of Microsoft's sign-in host to the simulation, and trusts this authority for it.
type run struct {
	App    string // address of the server
	SignIn string // where the simulated sign-in really listens
	CA     string // the certificate authority, PEM
	Key    []byte // SHA-256 of the public key in the certificate, for browsers that trust just that
	Owner  entratest.Person
	Viewer entratest.Person
	Other  entratest.Person // owner of another organization

	transport *http.Transport // trusts the authority and nothing else
	client    string          // address of the description of the test's AI client
	visits    atomic.Int64    // connections to that address
	stop      func()          // stops the server, as an update does
	stuck     bool            // a request is still open then
}

// startRun starts the server as people run it, but lets it read the description of the test's AI
// client, which is on this computer.
func startRun(t *testing.T, log io.Writer) *run {
	return startRunWith(t, log, func(a *app, onThisComputer *retryablehttp.Client) { a.documents = onThisComputer })
}

func startRunWith(t *testing.T, log io.Writer, change func(*app, *retryablehttp.Client)) *run {
	t.Helper()
	dsn, _ := dbtest.Schema(t)
	certificate, r := newAuthority(t)
	org, otherOrg := uuid.NewString(), uuid.NewString()
	r.Owner = entratest.NewPerson("olivia@example.com", "Olivia Owner", org, uuid.NewString())
	r.Viewer = entratest.NewPerson("victor@example.com", "Victor Viewer", org, uuid.NewString())
	r.Other = entratest.NewPerson("otto@other.example", "Otto Other", otherOrg, uuid.NewString())
	_, signIn := entratest.NewTLS(t, auth.EntraAuthority, certificate, r.Owner, r.Viewer, r.Other)
	r.SignIn = signIn.String()

	r.transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if "https://"+strings.TrimSuffix(addr, ":443") == auth.EntraAuthority {
			addr = r.SignIn
		}
		return new(net.Dialer).DialContext(ctx, network, addr)
	}
	before := http.DefaultTransport
	http.DefaultTransport = r.transport
	t.Cleanup(func() { http.DefaultTransport = before })

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r.App = "https://" + ln.Addr().String()
	for name, value := range map[string]string{
		"BESFORT_STAGE": "prod", "BESFORT_PUBLIC_URL": r.App, "BESFORT_DATABASE_URL": dsn, "BESFORT_ENTRA_CLIENT_ID": uuid.NewString(),
		"BESFORT_ENTRA_CLIENT_SECRET": rand.Text(), "BESFORT_ALLOWED_TENANT_IDS": org + "," + otherOrg,
	} {
		t.Setenv(name, value)
	}
	cfg, err := config.FromEnv()
	if err != nil {
		t.Fatal(err)
	}
	a, err := newApp(t.Context(), cfg, slog.New(slog.NewTextHandler(log, nil)))
	if err != nil {
		t.Fatal(err)
	}
	change(a, r.describeClient(t, certificate))
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.run(ctx, tls.NewListener(ln, certificate)) }()
	r.stop = sync.OnceFunc(func() {
		stop()
		if err := <-done; r.stuck != errors.Is(err, context.DeadlineExceeded) || err != nil && !r.stuck {
			t.Error(err)
		}
	})
	t.Cleanup(r.stop)
	for range 300 {
		if res, err := (&http.Client{Transport: r.transport}).Get(r.App + "/readyz"); err == nil {
			res.Body.Close()
			if res.StatusCode == http.StatusOK {
				return r
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("the server does not get ready")
	return nil
}

// describeClient puts the description of the test's AI client on a website of its own. The server
// refuses addresses on the own computer, so it gets a reader that may go to this one.
func (r *run) describeClient(t *testing.T, certificate *tls.Config) *retryablehttp.Client {
	t.Helper()
	site := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"client_id": r.client, "client_name": "Path test", "redirect_uris": []string{callback},
			"grant_types": []string{"authorization_code", "refresh_token"}, "response_types": []string{"code"}, "token_endpoint_auth_method": "none"})
	}))
	site.TLS = certificate.Clone()
	site.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			r.visits.Add(1)
		}
	}
	site.StartTLS()
	t.Cleanup(site.Close)
	r.client = "https://" + site.Listener.Addr().String() + "/client.json"
	documents := oauth2.NewSpecialUseAddressGuardedHTTPClient(oauth2.WithSpecialUseAddressGuardAllowLoopback(netip.MustParseAddr("127.0.0.1")))
	documents.HTTPClient.Transport.(*http.Transport).TLSClientConfig = r.transport.TLSClientConfig.Clone()
	return documents
}

const callback = "http://127.0.0.1/callback"

var errAskedAgain = errors.New("the client asked the person again")

// connect lets an AI client in, as the person in this browser. It uses the client of the official
// MCP library, which finds the sign-in by itself. The person agrees once and never again.
func (r *run) connect(t *testing.T, browser *http.Client, name string) *mcp.ClientSession {
	t.Helper()
	asked := false
	handler, err := mcpauth.NewAuthorizationCodeHandler(&mcpauth.AuthorizationCodeHandlerConfig{
		ClientIDMetadataDocumentConfig: &mcpauth.ClientIDMetadataDocumentConfig{URL: r.client}, RedirectURL: callback, RequestRefreshToken: true,
		Client: &http.Client{Transport: r.transport},
		AuthorizationCodeFetcher: func(_ context.Context, args *mcpauth.AuthorizationArgs) (*mcpauth.AuthorizationResult, error) {
			if asked {
				return nil, errAskedAgain
			}
			asked = true
			_, page := r.open(t, browser, args.URL, nil)
			request := regexp.MustCompile(`name="request" value="([^"]+)"`).FindStringSubmatch(page)
			if request == nil || !strings.Contains(page, "Path test") {
				t.Fatalf("no page that asks: %s", page)
			}
			at, _ := r.open(t, browser, r.App+"/oauth/authorize", url.Values{"request": {html.UnescapeString(request[1])}, "name": {name}, "answer": {"allow"}, "which": {"all"}})
			return &mcpauth.AuthorizationResult{Code: at.Query().Get("code"), State: at.Query().Get("state"), Iss: at.Query().Get("iss")}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	s, err := mcp.NewClient(&mcp.Implementation{Name: "path-test", Version: "1"}, nil).Connect(t.Context(), &mcp.StreamableClientTransport{
		Endpoint: r.App + "/mcp", HTTPClient: &http.Client{Transport: r.transport}, OAuthHandler: handler,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

// open opens a page in the browser, or sends a form. It stops before the address of the AI client.
func (r *run) open(t *testing.T, browser *http.Client, address string, form url.Values) (*url.URL, string) {
	t.Helper()
	b := *browser
	var last *url.URL
	b.CheckRedirect = func(req *http.Request, _ []*http.Request) error {
		if last = req.URL; strings.HasPrefix(last.String(), callback) {
			return http.ErrUseLastResponse
		}
		return nil
	}
	var res *http.Response
	var err error
	if form == nil {
		res, err = b.Get(address)
	} else {
		res, err = b.PostForm(address, form)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	page, _ := io.ReadAll(res.Body)
	if last == nil {
		last = res.Request.URL
	}
	return last, string(page)
}

func newAuthority(t *testing.T) (*tls.Config, *run) {
	t.Helper()
	newKey := func() *ecdsa.PrivateKey {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	caKey, key := newKey(), newKey()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Besfort test run"}, NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	host, _ := url.Parse(auth.EntraAuthority)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "127.0.0.1"}, NotAfter: ca.NotAfter,
		DNSNames: []string{host.Host}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca, key.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	public, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(public)
	r := &run{CA: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})), Key: sum[:]}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM([]byte(r.CA))
	r.transport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}, r
}

// signIn signs a person in as a browser does. It returns the browser and the last page.
func (r *run) signIn(t *testing.T, p entratest.Person, code string) (*http.Client, string) {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	browser := &http.Client{Transport: r.transport, Jar: jar}
	res, err := browser.PostForm(r.App+"/signin/microsoft", nil)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if !strings.HasPrefix(res.Request.URL.String(), auth.EntraAuthority+"/") {
		t.Fatalf("the sign-in leads to %s", res.Request.URL.Host)
	}
	res, err = browser.PostForm(res.Request.URL.String(), url.Values{"email": {p.Email}, "password": {p.Password}, "code": {code}})
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return browser, string(b)
}

func TestSignInWithOneTimeCode(t *testing.T) {
	r := startRun(t, io.Discard)
	for _, p := range []entratest.Person{r.Owner, r.Viewer, r.Other} {
		if _, page := r.signIn(t, p, p.OneTimeCode(time.Now())); !strings.Contains(page, p.Name) || !strings.Contains(page, "Sign out") {
			t.Errorf("%s is not signed in", p.Name)
		}
	}
	browser, _ := r.signIn(t, r.Owner, r.Viewer.OneTimeCode(time.Now()))
	res, err := browser.Get(r.App + "/clients")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.Request.URL.Path != "/signin" {
		t.Error("signed in with the one-time code of somebody else")
	}
}

// remove removes the one AI client on the page.
func (r *run) remove(t *testing.T, browser *http.Client) {
	t.Helper()
	_, page := r.open(t, browser, r.App+"/clients", nil)
	remove := regexp.MustCompile(`action="(/clients/[^"]+/remove)"`).FindStringSubmatch(page)
	if remove == nil || !strings.Contains(page, "my laptop") {
		t.Fatalf("the page does not list the client: %s", page)
	}
	r.open(t, browser, r.App+remove[1], url.Values{})
}

// An AI client gets in after the person agreed, and is out when the person removes it.
func TestPath(t *testing.T) {
	r := startRun(t, io.Discard)
	browser, _ := r.signIn(t, r.Owner, r.Owner.OneTimeCode(time.Now()))
	client := r.connect(t, browser, "my laptop")
	if _, err := client.ListTools(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	r.remove(t, browser)
	if _, err := client.ListTools(t.Context(), nil); !errors.Is(err, errAskedAgain) {
		t.Errorf("a removed client: %v", err)
	}
}

// Calls that are only counted are in the audit trail also when the server stops within the minute,
// and somebody else's request uses up the time for the others. The work of an added part that does
// not end changes nothing about that.
func TestStopWritesDownTheNumberOfRefusedCalls(t *testing.T) {
	var log bytes.Buffer // read when the server has ended
	r := startRunWith(t, &log, func(a *app, onThisComputer *retryablehttp.Client) {
		a.documents, a.shutdownTimeout = onThisComputer, 200*time.Millisecond
		a.parts = []extra.Part{{Name: "stock", Work: func(context.Context, extra.Env) error { select {} }}}
	})
	browser, _ := r.signIn(t, r.Owner, r.Owner.OneTimeCode(time.Now()))
	client := r.connect(t, browser, "my laptop")
	for range 23 { // 20 get a record of their own
		if res, err := client.CallTool(t.Context(), &mcp.CallToolParams{Name: "fortigate_policies"}); err != nil || !res.IsError {
			t.Fatalf("a call without a relay: %+v %v", res, err)
		}
	}
	open, err := (&tls.Dialer{Config: r.transport.TLSClientConfig}).DialContext(t.Context(), "tcp", strings.TrimPrefix(r.App, "https://"))
	if err != nil {
		t.Fatal(err)
	}
	defer open.Close()
	if _, err := io.WriteString(open, "POST /oauth/token HTTP/1.1\r\nHost: x\r\nContent-Length: 9\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond) // the server waits for the rest now
	r.stuck = true
	r.stop()
	if strings.Contains(log.String(), "not recorded") {
		t.Error("the number was too late: " + log.String()) // another moment and the program would have ended
	}
	pool, err := pgxpool.New(t.Context(), os.Getenv("BESFORT_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	st := store.New(pool)
	tenants, err := st.Tenants(t.Context())
	if err != nil || len(tenants) != 1 {
		t.Fatalf("%v %v", tenants, err)
	}
	records, _, err := audit.New(st).List(t.Context(), tenants[0].ID, audit.Filter{})
	if err != nil || len(records) != 21 || !strings.HasPrefix(records[0].Reason, "3 more refused calls") {
		t.Errorf("%d records, the newest: %+v %v", len(records), records[:min(1, len(records))], err)
	}
}

// The address of an AI client's description is chosen by whoever asks. The program people run never
// connects to one on its own computer or network.
func TestProgramStaysOutside(t *testing.T) {
	r := startRunWith(t, io.Discard, func(*app, *retryablehttp.Client) {})
	browser, _ := r.signIn(t, r.Owner, r.Owner.OneTimeCode(time.Now()))
	ask := url.Values{"client_id": {r.client}, "redirect_uri": {callback}, "response_type": {"code"}, "resource": {r.App + "/mcp"},
		"code_challenge": {strings.Repeat("x", 43)}, "code_challenge_method": {"S256"}, "state": {"0123456789"}}
	_, page := r.open(t, browser, r.App+"/oauth/authorize?"+ask.Encode(), nil)
	if n := r.visits.Load(); n > 0 || !strings.Contains(page, "This AI client can&#39;t connect") {
		t.Errorf("%d connections, page: %s", n, page)
	}
}

// The program people run must not contain the simulated sign-in.
func TestProgramHasNoSimulation(t *testing.T) {
	out, err := exec.CommandContext(t.Context(), "go", "list", "-deps", ".").CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if !strings.Contains(string(out), "besfort/internal/auth\n") || strings.Contains(string(out), "entratest") {
		t.Error("the program contains the simulated sign-in, or this test looks at the wrong program")
	}
}

// Keeps everything running, to try it with a real browser and a real AI client:
//
//	BESFORT_RUN_FILE=<file> go test -run TestKeepRunning -timeout 0 -v ./cmd/besfort-server
//
// The file gets the addresses, the certificate authority and the made-up people. It ends when
// the file is deleted or on Ctrl+C, and then removes the database and the file.
func TestKeepRunning(t *testing.T) {
	file := os.Getenv("BESFORT_RUN_FILE")
	if file == "" {
		t.Skip("BESFORT_RUN_FILE not set")
	}
	// Real AI clients describe themselves on the internet, so the server reads that as it always does.
	r := startRunWith(t, os.Stderr, func(*app, *retryablehttp.Client) {})
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // never into a file that others may read
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(file)
	_, err = f.Write(b)
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := signal.NotifyContext(t.Context(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	t.Log("running at", r.App)
	for ctx.Err() == nil {
		if _, err := os.Stat(file); err != nil {
			return
		}
		select {
		case <-ctx.Done():
		case <-time.After(time.Second):
		}
	}
}

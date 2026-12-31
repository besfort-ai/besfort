// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package veeam_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/connectors/veeam"
	"github.com/besfort-ai/besfort/internal/connectortest"
	"github.com/besfort-ai/besfort/internal/crash"
	"github.com/besfort-ai/besfort/internal/devicetls/silent"
	"github.com/besfort-ai/besfort/internal/guard"
	mock "github.com/besfort-ai/besfort/mock/veeam"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

const (
	signIn       = "/api/oauth2/token"
	body         = "grant_type=client_credentials"
	clock        = "/api/v1/serverTime"
	jobs         = "/api/v1/jobs/states"
	runs         = "/api/v1/taskSessions"
	objects      = "/api/v1/backupObjects"
	backups      = "/api/v1/backups"
	copies       = "/api/v1/restorePoints"
	repositories = "/api/v1/backupInfrastructure/repositories/states"
	setups       = "/api/v1/backupInfrastructure/repositories"
	latestQuery  = "isCorruptedFilter=false&isIncompleteFilter=false&limit=200&orderAsc=false&orderColumn=CreationTime&skip=0"
)

// These are the only things that may stand behind the ? there.
const (
	jobsQuery   = "limit=200&orderAsc=true&orderColumn=Name&skip=400"
	runsQuery   = "createdAfterFilter=2026-12-23T08%3A30%3A15%2B01%3A00&limit=200&orderAsc=true&orderColumn=CreationTime&skip=0&typeFilter=Backup"
	copiesQuery = "backupIdFilter=00000000-0000-4000-8000-000000005000&backupObjectIdFilter=00000000-0000-4000-8000-000000004001&isCorruptedFilter=false&isIncompleteFilter=false&limit=1&orderAsc=false&orderColumn=CreationTime&skip=0"
)

func TestConnector(t *testing.T) {
	connectortest.Run(t, connectortest.Harness{
		Simulate: func(credential string) (connectortest.Simulation, error) {
			return connectortest.Simulation{Handler: mock.New(credential)}, nil
		},
		Connect: func(d connectortest.Device) (sdk.Connector, error) {
			c, err := veeam.NewClient(veeam.DeviceConfig{Name: d.Name, URL: d.URL, ID: mock.ID, Secret: d.Credential, PinSHA256: d.PinSHA256, Timeout: d.Timeout})
			if err != nil {
				return nil, err
			}
			return veeam.New(c)
		},
		SignIn:    connectortest.SignIn{Path: signIn, Body: body},
		ReadPaths: []string{clock, jobs, runs, objects, backups, copies, repositories, setups},
		Query:     []string{"limit", "skip", "orderColumn", "orderAsc", "typeFilter", "createdAfterFilter", "backupIdFilter", "backupObjectIdFilter", "isCorruptedFilter", "isIncompleteFilter"},
		Args:      map[string][]string{"find_machines_without_backup": {`{"names":["mail"]}`}},
	})
}

// start runs a simulated server. spoil may answer instead of it and says whether it did.
func start(t *testing.T, spoil func(http.ResponseWriter, *http.Request) bool) (*mock.Server, *veeam.Connector, *veeam.Client, string) {
	t.Helper()
	const secret = "right+secret/with=signs"
	sim := mock.New(secret)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if spoil == nil || !spoil(w, r) {
			sim.ServeHTTP(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	pin := sha256.Sum256(srv.Certificate().Raw)
	cl, err := veeam.NewClient(veeam.DeviceConfig{Name: "backup", URL: srv.URL, ID: mock.ID, Secret: secret, PinSHA256: hex.EncodeToString(pin[:])})
	if err != nil {
		t.Fatal(err)
	}
	c, err := veeam.New(cl)
	if err != nil {
		t.Fatal(err)
	}
	return sim, c, cl, srv.URL
}

func call(ctx context.Context, c *veeam.Connector, tool, args string) (string, error) {
	for _, one := range c.Tools() {
		if one.Name == tool {
			v, err := one.Call(ctx, json.RawMessage(args))
			b, _ := json.Marshal(v)
			return string(b), err
		}
	}
	return "", errors.New("no tool " + tool)
}

// status asks for the clock.
func status(t *testing.T, c *veeam.Connector) (string, error) {
	t.Helper()
	return call(t.Context(), c, "get_device_status", `{}`)
}

func TestStatus(t *testing.T) {
	sim, c, _, url := start(t, nil)
	for range 3 {
		got, err := status(t, c)
		if want := `{"device":"backup","server_time":"2026-12-25T08:30:15+01:00","time_zone":"(UTC+01:00) Made-up time zone","certificate_ends":"2084-01-29"}`; err != nil || got != want {
			t.Errorf("%v, %s\nwant %s", err, got, want)
		}
	}
	d := c.Devices()
	if len(d) != 1 || d[0].Type != "Veeam" || "https://"+d[0].Address != url {
		t.Fatalf("%+v", d)
	}
	if version, err := d[0].Check(t.Context()); err != nil || version != "" {
		t.Errorf("%q, %v", version, err)
	}
	if n := sim.SignIns(); n != 1 {
		t.Errorf("%d sign-ins for four questions", n)
	}
}

// What stands in the guide: one request to sign in, and everything else are GET requests.
func TestOnlyTheSignInAndGET(t *testing.T) {
	var asked atomic.Int32
	sim, c, cl, url := start(t, func(http.ResponseWriter, *http.Request) bool { asked.Add(1); return false })
	refused := func(method, path, body string, change func(*http.Request)) {
		t.Helper()
		var r io.Reader
		if body != "" {
			r = strings.NewReader(body)
		}
		if err := cl.SendForTest(method, url+path, r, change); !errors.Is(err, veeam.ErrNotReadOnly) {
			t.Errorf("%s %s %q: %v", method, path, body, err)
		}
	}
	for _, method := range []string{"POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "CONNECT", "TRACE", "post", "get", "START"} {
		for _, path := range []string{clock, "/api/v1/jobs", "/api/v1/jobs/1/start", "/api/v1/applications", "/api/oauth2/logout", signIn + "/", signIn + "?x=1", signIn + "?", "/api/oauth2/../oauth2/token", "/api/oauth2%2Ftoken", "/"} {
			refused(method, path, "", nil)
			refused(method, path, body, nil)
		}
		if method != "POST" {
			refused(method, signIn, body, nil)
		}
	}
	for _, other := range []string{"", "grant_type=password", body + "&", body + "&username=a", "x" + body, strings.ToUpper(body), body + strings.Repeat(" ", 1<<20)} {
		refused("POST", signIn, other, nil)
	}
	for _, path := range []string{"/api/v1/jobs", "/api/v1/credentials", "/api/v1/serverInfo", clock + "?x=1", clock + "?", clock + "/", clock + "/../jobs", "/api/v1%2FserverTime", signIn, "/",
		jobs, jobs + "?" + strings.Replace(jobsQuery, "200", "500", 1), jobs + "?" + jobsQuery + "&nameFilter=a", jobs + "?x=1&" + jobsQuery, jobs + "?" + runsQuery, jobs + "/1?" + jobsQuery, "/api/v1/jobs?" + jobsQuery,
		runs, runs + "?" + jobsQuery, runs + "?" + strings.Replace(runsQuery, "Backup", "Restore", 1), runs + "?" + strings.Replace(runsQuery, "%2B01%3A00", "", 1), runs + "?x=1&" + runsQuery, runs + "?" + runsQuery + "&nameFilter=a", runs + "/1/logs?" + runsQuery,
		backups, backups + "?" + runsQuery, backups + "?" + strings.Replace(jobsQuery, "=Name", "=CreationTime", 1), backups + "?" + strings.Replace(jobsQuery, "=Name", "=JobId", 1), backups + "/1?" + jobsQuery, backups + "?" + jobsQuery + "&nameFilter=a", backups + "/00000000-0000-4000-8000-000000005000/backupFiles?" + jobsQuery,
		objects, objects + "?" + runsQuery, objects + "/1?" + jobsQuery, objects + "?" + jobsQuery + "&nameFilter=a",
		copies, copies + "?" + jobsQuery, copies + "/1/disks?" + copiesQuery, copies + "?" + copiesQuery + "&x=1", copies + "?" + strings.Replace(copiesQuery, "CorruptedFilter=false", "CorruptedFilter=true", 1),
		copies + "?" + strings.Replace(copiesQuery, "00000000-0000-4000-8000-000000004001", "1%26x", 1), copies + "?" + strings.Replace(copiesQuery, "isIncompleteFilter=false&", "", 1),
		repositories, repositories + "?" + runsQuery, repositories + "?" + jobsQuery + "&nameFilter=a", repositories + "?x=1&" + jobsQuery, repositories + "/1?" + jobsQuery, setups, setups + "?" + runsQuery, setups + "/1?" + jobsQuery,
	} {
		refused("GET", path, "", nil)
	}
	refused("GET", clock, "x", nil)
	refused("GET", jobs+"?"+jobsQuery, "x", nil)
	refused("POST", jobs+"?"+jobsQuery, "", nil)
	refused("DELETE", runs+"?"+runsQuery, "", nil)
	for _, change := range []func(*http.Request){
		func(r *http.Request) { r.Host = "other.example.lan" },
		func(r *http.Request) { r.URL.Host = "other.example.lan" },
		func(r *http.Request) { r.URL.Scheme = "http" },
		func(r *http.Request) { r.URL.Opaque = "//" + r.URL.Host + "/api/v1/jobs/1/start" }, // another address behind the host
	} {
		refused("GET", clock, "", change)
		refused("POST", signIn, body, change)
	}
	if n := asked.Load(); n != 0 {
		t.Errorf("%d requests arrived", n)
	}
	if cl.UsesProxyForTest() {
		t.Error("the secret can go to a proxy")
	}
	if _, err := status(t, c); err != nil {
		t.Error(err)
	}
	for _, path := range []string{jobs + "?" + jobsQuery, runs + "?" + runsQuery, objects + "?" + jobsQuery, backups + "?" + jobsQuery, copies + "?" + copiesQuery, copies + "?" + latestQuery, repositories + "?" + jobsQuery, setups + "?" + jobsQuery} { // the same ones as above, but not changed
		if err := cl.SendForTest("GET", url+path, nil, nil); err != nil {
			t.Errorf("%s: %v", path, err)
		}
	}
	if n := sim.SignIns(); n != 1 || asked.Load() != 10 || len(sim.Others()) != 0 {
		t.Errorf("%d sign-ins, %d requests, %q", n, asked.Load(), sim.Others())
	}
}

// The server can't send the secret or the token somewhere else.
func TestRedirects(t *testing.T) {
	var there atomic.Int32
	other := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { there.Add(1) }))
	defer other.Close()
	for _, path := range []string{signIn, clock} {
		for _, code := range []int{301, 302, 307, 308} {
			for _, to := range []string{other.URL + path, path} { // the second one is the same server again
				var here atomic.Int32
				_, c, _, _ := start(t, func(w http.ResponseWriter, r *http.Request) bool {
					if r.URL.Path == path {
						here.Add(1)
						w.Header().Set("Location", to)
						w.WriteHeader(code)
					}
					return r.URL.Path == path
				})
				if _, err := status(t, c); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("HTTP %d: this is not the address of the REST API", code)) {
					t.Errorf("%s, %d to %s: %v", path, code, to, err)
				}
				if here.Load() != 1 || there.Load() != 0 {
					t.Errorf("%s, %d to %s: %d requests here, %d there", path, code, to, here.Load(), there.Load())
				}
			}
		}
	}
}

func TestSignIn(t *testing.T) {
	sim, c, cl, _ := start(t, nil)
	now := time.Now()
	cl.SetNowForTest(func() time.Time { return now })
	ask := func(want int) {
		t.Helper()
		if _, err := status(t, c); err != nil {
			t.Fatal(err)
		}
		if n := sim.SignIns(); n != want {
			t.Errorf("%d sign-ins, want %d", n, want)
		}
	}
	ask(1)
	now = now.Add(13*time.Minute + 59*time.Second)
	ask(1)
	now = now.Add(time.Second) // the token has one minute left
	ask(2)
	sim.Restart()
	ask(3)
	ask(3)
	// Many calls at once wait for one sign-in.
	sim.Restart()
	var wait sync.WaitGroup
	for range 20 {
		wait.Go(func() {
			if _, err := status(t, c); err != nil {
				t.Error(err)
			}
		})
	}
	wait.Wait()
	ask(4)
}

func decode(t *testing.T, header string) string {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(header, "Basic "))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// The secret goes out once, in the header of the sign-in, and no other header says more than Veeam asks for.
func TestHeaders(t *testing.T) {
	var alone sync.Mutex // the relay asks for more than one thing at once
	var seen []string
	_, c, _, _ := start(t, func(_ http.ResponseWriter, r *http.Request) bool {
		names := slices.Sorted(maps.Keys(r.Header))
		kind, _, _ := strings.Cut(r.Header.Get("Authorization"), " ")
		alone.Lock()
		defer alone.Unlock()
		seen = append(seen, fmt.Sprint(r.Method, " ", kind, " ", names))
		return false
	})
	for _, tool := range []string{"get_device_status", "list_backup_jobs", "list_backup_runs", "list_backed_up_machines", "list_backup_storage", "find_machines_without_backup"} {
		args := map[bool]string{false: `{}`, true: `{"names":["mail"]}`}[tool == "find_machines_without_backup"]
		if _, err := call(t.Context(), c, tool, args); err != nil {
			t.Fatal(err)
		}
	}
	if want := []string{
		"POST Basic [Accept Accept-Encoding Authorization Content-Length Content-Type User-Agent X-Api-Version]",
		"GET Bearer [Accept Accept-Encoding Authorization User-Agent X-Api-Version]",
	}; len(seen) != 18 || !slices.Equal(slices.Compact(seen), want) {
		t.Errorf("got  %q\nwant %q", seen, want)
	}
}

// Whatever the server says, the relay keeps a token for one hour at most.
func TestTokenForADay(t *testing.T) {
	sim, c, cl, _ := start(t, nil)
	sim.Lasts = 24 * 3600
	now := time.Now()
	cl.SetNowForTest(func() time.Time { return now })
	for _, step := range []struct {
		later time.Duration
		want  int
	}{{0, 1}, {58 * time.Minute, 1}, {time.Minute, 2}} {
		now = now.Add(step.later)
		if _, err := status(t, c); err != nil || sim.SignIns() != step.want {
			t.Errorf("after %s: %d sign-ins, want %d, %v", step.later, sim.SignIns(), step.want, err)
		}
	}
}

// Each server has a token of its own, and the guard knows them all.
func TestTokensOfThreeServers(t *testing.T) {
	var sims []*mock.Server
	var connectors []*veeam.Connector
	for range 3 {
		sim, c, _, _ := start(t, nil)
		if _, err := status(t, c); err != nil {
			t.Fatal(err)
		}
		sims, connectors = append(sims, sim), append(connectors, c)
	}
	for i, sim := range sims {
		sim.Time["timeZone"] = "The time of " + sim.Token()
		got, err := status(t, connectors[i])
		if err != nil || sim.SignIns() != 1 || !strings.Contains(got, sim.Token()) {
			t.Fatalf("%d: %v, %d sign-ins, %s", i, err, sim.SignIns(), got)
		}
		if checked, err := guard.Check(json.RawMessage(got), 0); err != nil || strings.Contains(string(checked.JSON), sim.Token()) {
			t.Errorf("%d: %v, %s", i, err, checked.JSON)
		}
	}
}

// Whatever the server sends back of the sign-in, no answer shows it.
func TestNothingOfTheSignInIsShown(t *testing.T) {
	var last atomic.Value
	sim, c, _, _ := start(t, func(_ http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == signIn {
			last.Store(r.Header.Get("Authorization"))
		}
		return false
	})
	hides := func(what, text string) {
		t.Helper()
		sim.Time["timeZone"] = "The time of " + text
		got, err := status(t, c)
		if err != nil || !strings.Contains(got, "The time of ") {
			t.Fatalf("%s: %v, %s", what, err, got)
		}
		checked, err := guard.Check(json.RawMessage(got), 0)
		if err != nil || strings.Contains(string(checked.JSON), "The time of ") || !strings.Contains(string(checked.JSON), "removed by relay") {
			t.Errorf("%s: %v, %s", what, err, checked.JSON)
		}
	}
	if _, err := status(t, c); err != nil {
		t.Fatal(err)
	}
	hides("the header of the sign-in", strings.TrimPrefix(last.Load().(string), "Basic "))
	_, inTheHeader, _ := strings.Cut(decode(t, last.Load().(string)), ":")
	hides("the secret as it stands in the header", inTheHeader)
	hides("the same without the ID", base64.StdEncoding.EncodeToString([]byte(":"+inTheHeader)))
	hides("the ID", mock.ID)
	for range 3 {
		before := sim.Token()
		hides("the token", before)
		sim.Restart()
		hides("the token before", before)
		if before == sim.Token() {
			t.Error("the token is still the same")
		}
	}
}

func TestRefusedSignIn(t *testing.T) {
	for _, code := range []int{400, 401, 403} {
		var asked atomic.Int32
		_, c, cl, _ := start(t, func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path == signIn {
				asked.Add(1)
				w.WriteHeader(code)
				_, _ = io.WriteString(w, `{"message":"quoted-by-the-server"}`)
			}
			return r.URL.Path == signIn
		})
		now := time.Now()
		cl.SetNowForTest(func() time.Time { return now })
		for _, step := range []struct {
			later time.Duration
			want  int32
		}{{0, 1}, {0, 1}, {4*time.Minute + 59*time.Second, 1}, {time.Second, 2}, {time.Second, 2},
			{9 * time.Minute, 2}, {time.Minute, 3}, {19 * time.Minute, 3}, {time.Minute, 4}, {39 * time.Minute, 4}, {time.Minute, 5},
			{59 * time.Minute, 5}, {time.Minute, 6}, {59 * time.Minute, 6}, {time.Minute, 7}, {30 * 24 * time.Hour, 8}, {59 * time.Minute, 8}} {
			now = now.Add(step.later)
			_, err := status(t, c)
			if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("HTTP %d: ", code)) || !strings.Contains(err.Error(), "check the ID and the secret of the application") ||
				!strings.Contains(err.Error(), "after a new ID or secret, start the relay again if it is running") || strings.Contains(err.Error(), "quoted") {
				t.Errorf("%d: %v", code, err)
			}
			if n := asked.Load(); n != step.want {
				t.Errorf("%d: %d sign-ins, want %d", code, n, step.want)
			}
		}
	}
}

// When somebody repairs the application in Veeam, the next try works, also after many refusals. Later ones count from the
// start again.
func TestRepairedInVeeam(t *testing.T) {
	var no atomic.Bool
	var asked atomic.Int32
	sim, c, cl, _ := start(t, func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != signIn {
			return false
		}
		asked.Add(1)
		if no.Load() {
			w.WriteHeader(http.StatusUnauthorized)
		}
		return no.Load()
	})
	now := time.Now()
	cl.SetNowForTest(func() time.Time { return now })
	for i, step := range []struct {
		later   time.Duration
		refuses bool
		want    int32
	}{{0, true, 1}, {5 * time.Minute, true, 2}, {time.Hour, true, 3}, {time.Hour, false, 4}, {time.Hour, true, 5}, {5 * time.Minute, false, 6}} {
		now = now.Add(step.later)
		no.Store(step.refuses)
		if _, err := status(t, c); (err != nil) != step.refuses || asked.Load() != step.want {
			t.Errorf("%d: %v, %d sign-ins, want %d", i, err, asked.Load(), step.want)
		}
	}
	if sim.SignIns() != 2 {
		t.Errorf("%d", sim.SignIns())
	}
}

// A server that gives a token and then doesn't take it gets one more sign-in for each question, and no more.
func TestTokenThatIsNeverTaken(t *testing.T) {
	var reads atomic.Int32
	sim, c, _, _ := start(t, func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == clock {
			if reads.Add(1) > 20 {
				w.WriteHeader(http.StatusInternalServerError) // so that this ends, whatever the relay does
				return true
			}
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"message":"quoted-by-the-server"}`)
		}
		return r.URL.Path == clock
	})
	_, err := status(t, c)
	if err == nil || !strings.Contains(err.Error(), "no longer takes the token") || !strings.Contains(err.Error(), "Look at the application of the relay in Veeam") ||
		strings.Contains(err.Error(), "quoted") || strings.Contains(err.Error(), sim.Token()) {
		t.Errorf("%v", err)
	}
	if sim.SignIns() != 2 || reads.Load() != 2 {
		t.Errorf("%d sign-ins, %d reads", sim.SignIns(), reads.Load())
	}
}

// quiet is a server that doesn't write about connections that end early.
func quiet(answer http.HandlerFunc) *httptest.Server {
	srv := httptest.NewUnstartedServer(answer)
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	return srv
}

// A server that hangs takes one time limit, also when many calls wait for the sign-in.
func TestServerThatHangs(t *testing.T) {
	for _, path := range []string{signIn, clock} {
		var asked atomic.Int32
		sim := mock.New("made-up")
		srv := quiet(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != path {
				sim.ServeHTTP(w, r)
				return
			}
			asked.Add(1)
			_, _ = io.Copy(io.Discard, r.Body) // or the server doesn't notice the end
			select {
			case <-r.Context().Done():
			case <-time.After(20 * time.Second):
			}
			panic(http.ErrAbortHandler) // or an empty answer can still arrive while the relay hangs up
		})
		pin := sha256.Sum256(srv.Certificate().Raw)
		cl, err := veeam.NewClient(veeam.DeviceConfig{Name: "backup", URL: srv.URL, ID: mock.ID, Secret: "made-up", PinSHA256: hex.EncodeToString(pin[:]), Timeout: time.Second})
		if err != nil {
			t.Fatal(err)
		}
		c, err := veeam.New(cl)
		if err != nil {
			t.Fatal(err)
		}
		began := time.Now()
		var wait sync.WaitGroup
		for range 20 {
			wait.Go(func() {
				if _, err := call(t.Context(), c, "get_device_status", `{}`); err == nil || !strings.Contains(err.Error(), "did not answer in time") {
					t.Errorf("%s: %v", path, err)
				}
			})
		}
		wait.Wait()
		if took := time.Since(began); took > 10*time.Second || path == signIn && asked.Load() > 5 {
			t.Errorf("%s: %d requests in %s", path, asked.Load(), took)
		}
		srv.Close()
	}
}

// The server is not too slow when the name server says nothing.
func TestSilentNameServer(t *testing.T) {
	silent.NameServer(t)
	cl, err := veeam.NewClient(veeam.DeviceConfig{Name: "backup", URL: "https://backup.example.lan:9419", ID: mock.ID, Secret: "made-up", Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	c, err := veeam.New(cl)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := status(t, c); err == nil || !strings.Contains(err.Error(), "could not say where backup.example.lan is") {
		t.Error(err)
	}
}

// Somebody who stops a question takes nothing from the others: they get the token of the same sign-in.
func TestStoppedCall(t *testing.T) {
	var slow atomic.Bool
	arrived, goOn := make(chan struct{}, 1), make(chan struct{})
	sim, c, _, _ := start(t, func(_ http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == signIn && slow.Load() {
			arrived <- struct{}{}
			<-goOn
		}
		return false
	})
	slow.Store(true)
	ctx, stop := context.WithCancel(t.Context())
	stopped, waits := make(chan error, 1), make(chan error, 1)
	go func() { _, err := call(ctx, c, "get_device_status", `{}`); stopped <- err }()
	select {
	case <-arrived:
	case err := <-stopped:
		t.Fatalf("the call ended before it was stopped: %v", err)
	}
	go func() { _, err := call(t.Context(), c, "get_device_status", `{}`); waits <- err }()
	other, end := context.WithCancel(t.Context())
	end()
	if _, err := call(other, c, "get_device_status", `{}`); !errors.Is(err, context.Canceled) {
		t.Errorf("a call that ends while it waits: %v", err)
	}
	slow.Store(false)
	stop()
	if err := <-stopped; !errors.Is(err, context.Canceled) {
		t.Errorf("the stopped call: %v", err)
	}
	close(goOn)
	if err := <-waits; err != nil || sim.SignIns() != 1 {
		t.Errorf("the call behind it: %v, %d sign-ins", err, sim.SignIns())
	}
	if _, err := call(other, c, "get_device_status", `{}`); !errors.Is(err, context.Canceled) {
		t.Errorf("a call that ended before: %v", err)
	}
}

// The relay's own check waits less long than a slow server may take. A refusal after that counts all the same, so the server
// doesn't get a wrong secret again each minute.
func TestSlowRefusal(t *testing.T) {
	var asked atomic.Int32
	arrived, goOn := make(chan struct{}, 1), make(chan struct{})
	_, c, cl, _ := start(t, func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != signIn {
			return false
		}
		asked.Add(1)
		arrived <- struct{}{}
		<-goOn
		w.WriteHeader(http.StatusUnauthorized)
		return true
	})
	var later atomic.Int64
	began := time.Now()
	cl.SetNowForTest(func() time.Time { return began.Add(time.Duration(later.Load())) })
	d := c.Devices()[0]
	for i, step := range []struct {
		later time.Duration
		want  int32
	}{{0, 1}, {5 * time.Minute, 2}} {
		later.Add(int64(step.later))
		ctx, stop := context.WithCancel(t.Context())
		over := make(chan error, 1)
		go func() { _, err := d.Check(ctx); over <- err }()
		<-arrived
		stop()
		if err := <-over; !errors.Is(err, context.Canceled) {
			t.Errorf("%d: the check that ended first: %v", i, err)
		}
		goOn <- struct{}{}
		for range 3 {
			if _, err := d.Check(t.Context()); err == nil || !strings.Contains(err.Error(), "HTTP 401") || asked.Load() != step.want {
				t.Errorf("%d: the next check: %v, %d sign-ins, want %d", i, err, asked.Load(), step.want)
			}
		}
	}
	later.Add(int64(9 * time.Minute)) // the second pause is twice as long
	if _, err := d.Check(t.Context()); err == nil || asked.Load() != 2 {
		t.Errorf("9 minutes later: %v, %d sign-ins", err, asked.Load())
	}
}

// A call that has ended before its turn doesn't bring the secret to the server.
func TestEndedBeforeTheSignIn(t *testing.T) {
	came := make(chan struct{}, 100)
	_, c, _, _ := start(t, func(http.ResponseWriter, *http.Request) bool {
		came <- struct{}{}
		return false
	})
	ctx, stop := context.WithCancel(t.Context())
	stop()
	for range 50 { // its turn can come at the same moment
		if _, err := c.Devices()[0].Check(ctx); !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	}
	// A call that lives would share a sign-in that is on its way, and hide it. So this looks before one comes.
	select {
	case <-came:
		t.Error("a call that had ended asked the server")
	case <-time.After(300 * time.Millisecond):
	}
	if _, err := c.Devices()[0].Check(t.Context()); err != nil {
		t.Error(err)
	}
}

// The sign-in goes on beside the caller, who can't catch a crash there.
func TestCrashInTheSignIn(t *testing.T) {
	_, c, cl, _ := start(t, nil)
	var times atomic.Int32
	cl.SetNowForTest(func() time.Time {
		if times.Add(1) == 2 { // the first one is for the caller
			panic("hunter2")
		}
		return time.Now()
	})
	_, err := c.Devices()[0].Check(t.Context())
	if caught := (*crash.Error)(nil); !errors.As(err, &caught) || !strings.Contains(caught.Place, "veeam/") || strings.Contains(err.Error()+caught.Place, "hunter2") {
		t.Errorf("%v", err)
	}
	if _, err := c.Devices()[0].Check(t.Context()); err != nil {
		t.Errorf("the next one: %v", err)
	}
}

// The same for the questions that run at the same time.
func TestCrashInAQuestion(t *testing.T) {
	var asks atomic.Bool
	sim, c, cl, _ := start(t, func(_ http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == copies {
			asks.Store(true)
		}
		return false
	})
	for i := range 20 {
		sim.Objects = append(sim.Objects, mock.Machine(100+i, fmt.Sprintf("n%02d", i), 1, nil))
	}
	cl.SetNowForTest(func() time.Time {
		if asks.CompareAndSwap(true, false) {
			panic("hunter2")
		}
		return time.Now()
	})
	_, err := call(t.Context(), c, machines, `{}`)
	if caught := (*crash.Error)(nil); !errors.As(err, &caught) || !strings.Contains(caught.Place, "veeam/") || strings.Contains(err.Error()+caught.Place, "hunter2") {
		t.Errorf("%v", err)
	}
}

// Each spoiled answer has to be an error that says what to do.
func TestErrors(t *testing.T) {
	for name, c := range map[string]struct {
		path, answer string
		code         int
		want         string
	}{
		"no right":                 {clock, `{"message":"quoted"}`, 403, "HTTP 403: something refuses the request, although everybody may read the clock"},
		"an older server":          {clock, `{}`, 404, "The relay needs Veeam Backup & Replication 13.2 or newer"},
		"an edition unknown":       {clock, `{}`, 400, "The relay needs Veeam Backup & Replication 13.2 or newer"},
		"a fault of the server":    {clock, `quoted`, 500, "HTTP 500: the server has a problem of its own"},
		"a fault at the sign-in":   {signIn, `quoted`, 503, "HTTP 503: the server has a problem of its own"},
		"another program":          {signIn, `<html>`, 404, "check the port in url, 9419 when nobody changed it"},
		"a page":                   {signIn, `<html>`, 200, "not in the form Veeam uses"},
		"another good answer":      {clock, `{}`, 204, "HTTP 204"},
		"a sign-in without token":  {signIn, `{"expires_in":900}`, 200, "it has no token"},
		"a token with a line":      {signIn, `{"access_token":"quoted-made-up-made-up-\r\nX: y","expires_in":900}`, 200, "it has no token"},
		"a token without an end":   {signIn, `{"access_token":"quoted-made-up-made-up"}`, 200, "it has no token"},
		"a token of a few letters": {signIn, `{"access_token":"quoted.-.-.-.-.-.-.-.-.-","expires_in":900}`, 200, "it has no token"},
		"a very long token":        {signIn, `{"access_token":"` + strings.Repeat("quoted", 2000) + `","expires_in":900}`, 200, "it has no token"},
		"a huge sign-in":           {signIn, `{"access_token":"` + strings.Repeat("quoted", 200_000) + `","expires_in":900}`, 200, "larger than 1 MB, the most the relay reads"},
		"a huge answer":            {clock, `{"serverTime":"` + strings.Repeat("quoted", 200_000) + `"}`, 200, "larger than 1 MB, the most the relay reads"},
		"an answer full of values": {clock, `{"data":[` + strings.Repeat("1,", 60_000) + `1]}`, 200, "more than 50000 entries, the most the relay reads"},
		"half an answer":           {clock, `{"serverTime":"2026-12-25T08:30`, 200, "the answer is not complete"},
		"null":                     {clock, `null`, 200, "it has no time"},
		"no time":                  {clock, `{"serverTime":"quoted"}`, 200, "it has no time"},
		"the year 1":               {clock, `{"serverTime":"0001-01-01T00:00:00Z"}`, 200, "it has no time"},
		"a time without a zone":    {clock, `{"serverTime":"2026-12-25T08:30:15"}`, 200, "it has no time"},
	} {
		_, conn, _, _ := start(t, func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path == c.path {
				w.WriteHeader(c.code)
				_, _ = io.WriteString(w, c.answer)
			}
			return r.URL.Path == c.path
		})
		got, err := status(t, conn)
		if err == nil || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), "quoted") || !strings.HasPrefix(err.Error(), "Veeam backup: ") {
			t.Errorf("%s: %v, %s", name, err, got)
		}
	}
}

// The longest token that the relay takes is hidden to its last letter. One letter more, and it isn't taken.
func TestLongestToken(t *testing.T) {
	var words strings.Builder // nothing but the list of the relay's own keys can find them
	for n := 1_000; words.Len() < guard.LongestKey; n++ {
		fmt.Fprintf(&words, "Garden%dWindow", n)
	}
	longest := words.String()[:guard.LongestKey]
	for token, want := range map[string]string{longest: "", longest + "a": "it has no token"} {
		_, conn, _, _ := start(t, func(w http.ResponseWriter, r *http.Request) bool {
			switch {
			case r.URL.Path == signIn:
				_, _ = io.WriteString(w, `{"access_token":"`+token+`","expires_in":900}`)
			case r.Header.Get("Authorization") == "Bearer "+token:
				_, _ = io.WriteString(w, `{"serverTime":"2026-12-25T08:30:15+01:00"}`)
			default:
				w.WriteHeader(http.StatusUnauthorized)
			}
			return true
		})
		_, err := status(t, conn)
		if (err == nil) != (want == "") || err != nil && !strings.Contains(err.Error(), want) {
			t.Errorf("a token of %d letters: %v", len(token), err)
		}
		if end := token[len(token)-40:]; want == "" {
			if text, _ := guard.Error(errors.New("made up " + end)); strings.Contains(text, end) {
				t.Errorf("the end of the token passes: %s", text)
			}
		}
	}
}

// Of an answer without an end, the relay reads only the start.
func TestEndlessAnswer(t *testing.T) {
	for _, path := range []string{signIn, clock} {
		var sent atomic.Int64
		_, c, _, _ := start(t, func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path != path {
				return false
			}
			part := []byte(strings.Repeat(" ", 1<<16))
			for sent.Load() < 100<<20 {
				n, err := w.Write(part)
				sent.Add(int64(n))
				if err != nil {
					break
				}
			}
			return true
		})
		if _, err := status(t, c); err == nil || !strings.Contains(err.Error(), "the most the relay reads") {
			t.Errorf("%s: %v", path, err)
		}
		if n := sent.Load(); n > 50<<20 {
			t.Errorf("%s: the relay took %d MB", path, n>>20)
		}
	}
}

// A certificate that isn't the right one gets neither the secret nor a token.
func TestCertificate(t *testing.T) {
	var asked atomic.Int32
	srv := quiet(func(http.ResponseWriter, *http.Request) { asked.Add(1) })
	defer srv.Close()
	for want, pin := range map[string]string{"does not match the pinned SHA-256": strings.Repeat("ab", 32), "not signed by an authority": ""} {
		cl, err := veeam.NewClient(veeam.DeviceConfig{Name: "backup", URL: srv.URL, ID: mock.ID, Secret: "made-up", PinSHA256: pin})
		if err != nil {
			t.Fatal(err)
		}
		c, err := veeam.New(cl)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := status(t, c); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v", want, err)
		}
	}
	if n := asked.Load(); n != 0 {
		t.Errorf("%d requests arrived", n)
	}
}

func TestConfig(t *testing.T) {
	good := veeam.DeviceConfig{Name: "backup", URL: "https://backup.example.lan:9419", ID: mock.ID, Secret: "made-up", PinSHA256: strings.Repeat("ab", 32)}
	if _, err := veeam.NewClient(good); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*veeam.DeviceConfig){
		"no name": func(d *veeam.DeviceConfig) { d.Name = "" }, "http": func(d *veeam.DeviceConfig) { d.URL = "http://backup.example.lan:9419" },
		"a path": func(d *veeam.DeviceConfig) { d.URL += "/api" }, "no ID": func(d *veeam.DeviceConfig) { d.ID = "" }, "no secret": func(d *veeam.DeviceConfig) { d.Secret = "" },
		"a line in the secret": func(d *veeam.DeviceConfig) { d.Secret = "se-cret\nX: y" }, "a wrong pin": func(d *veeam.DeviceConfig) { d.PinSHA256 = "ab" },
	} {
		d := good
		change(&d)
		if _, err := veeam.NewClient(d); err == nil || strings.Contains(err.Error(), "se-cret") {
			t.Errorf("%s: %v", name, err)
		}
	}
	one, _ := veeam.NewClient(good)
	if _, err := veeam.New(one, one); err == nil {
		t.Error("one name twice")
	}
}

// With several servers, a call goes to the one it names, and one that isn't set up takes nothing from the others.
func TestSeveralServers(t *testing.T) {
	first, _, one, _ := start(t, nil)
	second, _, two, _ := start(t, nil)
	two.SetNameForTest("second")
	second.Time["timeZone"] = "Another time zone"
	c, err := veeam.New(one, two, veeam.Unusable(veeam.DeviceConfig{Name: "third", URL: "https://backup.example.lan:9419"}, errors.New("its secret is missing")))
	if err != nil {
		t.Fatal(err)
	}
	for args, want := range map[string]string{`{}`: "backup, second, third", `{"device":"x"}`: "backup, second, third", `{"device":"third"}`: "its secret is missing"} {
		if _, err := call(t.Context(), c, "get_device_status", args); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", args, err)
		}
	}
	if first.SignIns() != 0 || second.SignIns() != 0 {
		t.Error("a call without a right name asked a server")
	}
	if got, err := call(t.Context(), c, "get_device_status", `{"device":"second"}`); err != nil || !strings.Contains(got, "Another time zone") || first.SignIns() != 0 {
		t.Errorf("%v, %s", err, got)
	}
	d := c.Devices()
	if len(d) != 3 || d[2].Address != "backup.example.lan:9419" {
		t.Fatalf("%+v", d)
	}
	if end, err := d[2].Ends(t.Context()); end.Day != "" || err == nil || !strings.Contains(err.Error(), "its secret is missing") {
		t.Errorf("the end without a secret: %+v, %v", end, err)
	}
	if _, err := d[2].Check(t.Context()); err == nil || err.Error() != "its secret is missing" {
		t.Errorf("%v", err)
	}
}

// When nothing takes the connection, the message says first to wait after a restart.
func TestNothingTakesTheConnection(t *testing.T) {
	srv := quiet(func(http.ResponseWriter, *http.Request) {})
	srv.Close()
	cl, err := veeam.NewClient(veeam.DeviceConfig{Name: "backup", URL: srv.URL, ID: mock.ID, Secret: "made-up", PinSHA256: strings.Repeat("ab", 32)})
	if err != nil {
		t.Fatal(err)
	}
	c, err := veeam.New(cl)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := status(t, c); err == nil || !strings.HasPrefix(err.Error(), "Veeam backup: ") || !strings.Contains(err.Error(), "nothing takes the connection at this address. After a restart of the server, wait some minutes") {
		t.Errorf("%v, %s", err, got)
	}
}

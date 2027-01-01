// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package apidevices_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/connectors/apidevices"
	"github.com/besfort-ai/besfort/internal/connectortest"
	"github.com/besfort-ai/besfort/internal/guard"
	mock "github.com/besfort-ai/besfort/mock/apidevice"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

const status, ports = "/api/v1/status", "/api/v1/ports"

func TestConnector(t *testing.T) {
	connectortest.Run(t, connectortest.Harness{
		Simulate: func(credential string) (connectortest.Simulation, error) {
			return connectortest.Simulation{Handler: mock.New(credential)}, nil
		},
		Connect: func(d connectortest.Device) (sdk.Connector, error) {
			c, err := apidevices.NewClient(apidevices.DeviceConfig{Name: d.Name, URL: d.URL, Key: d.Credential, PinSHA256: d.PinSHA256, Timeout: d.Timeout})
			if err != nil {
				return nil, err
			}
			return apidevices.New(c)
		},
		ReadPaths: []string{status, ports},
		Query:     []string{"limit"},
		Local:     []string{"list_api_paths"},
		Args:      map[string][]string{"read_api_path": {`{"path":"` + status + `"}`, `{"path":"` + ports + `?limit=50"}`}},
	})
}

type device struct {
	*mock.Server
	client *apidevices.Client
	url    string
	asked  atomic.Int64
	now    time.Time
}

// start runs a simulated device. spoil may answer instead of it, and then says true.
func start(t *testing.T, cfg apidevices.DeviceConfig, spoil func(http.ResponseWriter, *http.Request) bool) *device {
	t.Helper()
	d := &device{Server: mock.New("right"), now: time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d.asked.Add(1)
		if spoil == nil || !spoil(w, r) {
			d.ServeHTTP(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	pin := sha256.Sum256(srv.Certificate().Raw)
	cfg.Name, cfg.URL, cfg.PinSHA256 = "box", srv.URL, hex.EncodeToString(pin[:])
	if cfg.Key == "" {
		cfg.Key = "right"
	}
	cl, err := apidevices.NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cl.SetClock(func() time.Time { return d.now })
	d.client, d.url = cl, srv.URL
	return d
}

// get asks for a path, and looks how many requests the device got for it.
func (d *device) get(t *testing.T, path string, requests int64, want string) {
	t.Helper()
	before := d.asked.Load()
	answer, err := d.client.Get(t.Context(), path)
	text := fmt.Sprint(err)
	if err == nil {
		b, _ := json.Marshal(answer)
		text = string(b)
	}
	if !strings.Contains(text, want) || d.asked.Load()-before != requests {
		t.Errorf("%s: %d requests, want %d: %s\nwant %s", path, d.asked.Load()-before, requests, text, want)
	}
}

func TestGet(t *testing.T) {
	d := start(t, apidevices.DeviceConfig{}, nil)
	d.get(t, status, 1, `"support":"General support. A value can be missing or wrong, so compare important ones with the device. An answer can hold a password that the relay doesn't recognize.","path":"/api/v1/status","answer":{"model":"Example 24"`)
	d.get(t, "/api/v1/users", 1, "HTTP 403: the key may not read this path. New paths left to try: 19")
	d.get(t, "/nothing", 1, "HTTP 404: the device doesn't know this path. New paths left to try: 18")
	d.get(t, "/api/v1/system/reboot", 0, `path has "reboot" in it`)
	if d.Changes.Load() != 0 {
		t.Error("something was changed")
	}
}

// The last look before a request goes out doesn't trust the code before it.
func TestGate(t *testing.T) {
	d := start(t, apidevices.DeviceConfig{}, nil)
	for name, c := range map[string]struct {
		method string
		change func(*http.Request)
		ok     bool
	}{
		"a read":                  {"GET", func(*http.Request) {}, true},
		"another method":          {"DELETE", func(*http.Request) {}, false},
		"asking with POST":        {"POST", func(*http.Request) {}, false},
		"another address":         {"GET", func(r *http.Request) { r.URL.Host = "192.0.2.1" }, false},
		"another name":            {"GET", func(r *http.Request) { r.Host = "example.com" }, false},
		"without encryption":      {"GET", func(r *http.Request) { r.URL.Scheme = "http" }, false},
		"with a content":          {"GET", func(r *http.Request) { r.Body = http.NoBody }, false},
		"a path that does things": {"GET", func(r *http.Request) { r.URL.Path = "/api/reboot" }, false},
		"a name and a password":   {"GET", func(r *http.Request) { r.URL.User = url.UserPassword("a", "b") }, false},
	} {
		r, err := http.NewRequestWithContext(t.Context(), c.method, d.url+status, nil)
		if err != nil {
			t.Fatal(err)
		}
		c.change(r)
		before := d.asked.Load()
		res, err := d.client.Do(r)
		if err == nil {
			_ = res.Body.Close()
		}
		if sent := d.asked.Load() - before; c.ok != (err == nil && sent == 1) || !c.ok && (sent != 0 || !errors.Is(err, apidevices.ErrGate)) {
			t.Errorf("%s: %d requests, %v", name, sent, err)
		}
	}
}

// With another certificate than the one in the config, the device gets nothing.
func TestFingerprint(t *testing.T) {
	d := start(t, apidevices.DeviceConfig{}, nil)
	cl, err := apidevices.NewClient(apidevices.DeviceConfig{Name: "box", URL: d.url, Key: "right", PinSHA256: strings.Repeat("ab", 32)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cl.Get(t.Context(), status); err == nil || d.asked.Load() != 0 {
		t.Errorf("%d requests, %v", d.asked.Load(), err)
	}
}

func TestOneAfterTheOther(t *testing.T) {
	var now, most atomic.Int64
	d := start(t, apidevices.DeviceConfig{}, func(http.ResponseWriter, *http.Request) bool {
		n := now.Add(1)
		defer now.Add(-1)
		if n > most.Load() {
			most.Store(n)
		}
		time.Sleep(20 * time.Millisecond)
		return false
	})
	var all sync.WaitGroup
	for range 5 {
		all.Go(func() { _, _ = d.client.Get(t.Context(), status) })
	}
	all.Wait()
	if most.Load() != 1 || d.asked.Load() != 5 {
		t.Errorf("%d at the same time, %d in all", most.Load(), d.asked.Load())
	}
}

func TestKey(t *testing.T) {
	for want, cfg := range map[string]apidevices.DeviceConfig{
		"Authorization: Bearer abc":             {Key: "abc"},
		"X-Api-Key: abc":                        {Key: "abc", Header: "X-API-Key"},
		"Authorization: Basic YmVzZm9ydDphYmM=": {Key: "abc", User: "besfort"},
	} {
		name, value, _ := strings.Cut(want, ": ")
		d := start(t, cfg, func(w http.ResponseWriter, r *http.Request) bool {
			if r.Header.Get(name) != value || name != "Authorization" && r.Header.Get("Authorization") != "" {
				t.Errorf("%s: got %v", want, r.Header)
			}
			_, _ = w.Write([]byte(`{}`))
			return true
		})
		d.get(t, status, 1, `"answer":{}`)
	}
}

func TestRefusedKey(t *testing.T) {
	for _, code := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		d := start(t, apidevices.DeviceConfig{}, func(w http.ResponseWriter, _ *http.Request) bool { w.WriteHeader(code); return true })
		d.get(t, status, 1, "the device refused the key")
		d.now = d.now.Add(48 * time.Hour)
		d.get(t, ports, 0, "the device refused the key")
	}
	// A key that worked and is refused later counts, too.
	var ended atomic.Bool
	d := start(t, apidevices.DeviceConfig{}, func(w http.ResponseWriter, _ *http.Request) bool {
		if ended.Load() {
			w.WriteHeader(http.StatusUnauthorized)
		}
		return ended.Load()
	})
	d.get(t, status, 1, "Example 24")
	ended.Store(true)
	d.get(t, status, 1, "the device refused the key")
	d.get(t, status, 0, "the device refused the key")
}

func TestTries(t *testing.T) {
	d := start(t, apidevices.DeviceConfig{}, nil)
	d.get(t, status, 1, "Example 24")
	for i := range 20 {
		d.get(t, fmt.Sprintf("/guess/%d", i), 1, "HTTP 404")
	}
	d.get(t, "/guess/more", 0, "20 new paths were tried and gave nothing")
	d.get(t, status, 1, "Example 24") // what worked goes on
	d.now = d.now.Add(59 * time.Second)
	d.get(t, "/guess/more", 0, "20 new paths")
	d.now = d.now.Add(time.Second)
	d.get(t, "/guess/more", 1, "HTTP 404")
}

// A path that gives an answer costs no try, however many there are.
func TestPathsThatWork(t *testing.T) {
	works := true
	d := start(t, apidevices.DeviceConfig{}, func(w http.ResponseWriter, _ *http.Request) bool {
		if works {
			_, _ = w.Write([]byte(`{"a":1}`))
		}
		return works
	})
	for i := range 250 { // more than the relay remembers
		d.get(t, fmt.Sprintf("/ports/%d", i), 1, `"a":1`)
	}
	works = false
	for i := range 20 {
		d.get(t, fmt.Sprintf("/guess/%d", i), 1, "HTTP 404")
	}
	d.get(t, "/guess/more", 0, "gave nothing")
}

func TestNumbers(t *testing.T) {
	const numbers = `{"counter":18446744073709551615,"price":0.10,"serial":9007199254740993}`
	d := start(t, apidevices.DeviceConfig{}, func(w http.ResponseWriter, _ *http.Request) bool {
		_, _ = w.Write([]byte(numbers))
		return true
	})
	d.get(t, status, 1, numbers)
}

// A call that was stopped while it waited for another one asks nothing.
func TestStoppedCall(t *testing.T) {
	d := start(t, apidevices.DeviceConfig{}, nil)
	ctx, stop := context.WithCancel(t.Context())
	stop()
	if _, err := d.client.Get(ctx, status); err == nil || d.asked.Load() != 0 {
		t.Errorf("%v, %d requests", err, d.asked.Load())
	}
	d.get(t, status, 1, "Example 24")
}

func TestTooBusy(t *testing.T) {
	for after, wait := range map[string]time.Duration{"": time.Minute, "1": time.Minute, "120": 2 * time.Minute, "999999999": time.Hour, "-5": time.Minute} {
		busy := true
		d := start(t, apidevices.DeviceConfig{}, func(w http.ResponseWriter, _ *http.Request) bool {
			if busy {
				w.Header().Set("Retry-After", after)
				w.WriteHeader(http.StatusTooManyRequests)
			}
			return busy
		})
		d.get(t, status, 1, "too busy")
		busy = false
		d.now = d.now.Add(wait - time.Second)
		d.get(t, status, 0, "asks again in 1 seconds")
		d.now = d.now.Add(time.Second)
		d.get(t, status, 1, "Example 24")
	}
}

func TestOtherAnswers(t *testing.T) {
	other := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("the relay went to another address") }))
	defer other.Close()
	for want, h := range map[string]http.HandlerFunc{
		"doesn't follow it": func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, other.URL+"/", http.StatusFound) },
		"isn't JSON":        func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("<html>secret-page</html>")) },
		"larger than 1 MB": func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`"` + strings.Repeat("a", 1<<20) + `"`))
		},
		"HTTP 500": func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(500)
			_, _ = w.Write([]byte("secret-page"))
		},
	} {
		d := start(t, apidevices.DeviceConfig{}, func(w http.ResponseWriter, r *http.Request) bool { h(w, r); return true })
		d.get(t, status, 1, want)
		if _, err := d.client.Get(t.Context(), status); strings.Contains(err.Error(), "secret-page") {
			t.Error(err)
		}
	}
}

func TestPathsThatAreAllowed(t *testing.T) {
	for _, good := range []string{
		"/", "/api/v1/status", "/api/v1/ports?limit=50&offset=0", "/rest/interfaces/Gi1:0:1", "/api?format=json",
		"/api/settings", "/api/updates", "/api/address", "/odata/x?$top=5", "/a?filter=name%20eq%201",
		"/api/v2.0/pool/id/tank/", "/redfish/v1/Systems/1", "/api/startup-status", "/api/config/ports",
		"/openapi.json", "/api/online", "/api/ONline", "/api/OFFline", "/api/VMStatus", "/api/VMstatus",
		"/api/IPAddress", "/a,b;c=d/$x/@y/~z/k:v+1",
		"/api/ports?start=0&limit=50", "/api/ports?format=json&start=100", "/api/setpoint", "/api/setup",
		"/api/started", "/api/stopped", "/api/addresses", "/api/addons", "/api/additional", "/api/delay",
		"/api/delta", "/api/clearance", "/api/running", "/api/runtime",
		"/api/version", "/api/position", "/api/confidence", "/config/all/ports", "/api/all", "/config-ports",
		"/api/active", "/api/monkey",
		"/api/addressbook", "/api/addressgroup", "/api/startupstatus", "/api/stats?start=2026-12-28",
		"/api/updated", "/api/enabled", "/api/disabled", "/api/installed", "/api/applied", "/api/saved",
		"/api/openapi", "/api/changes", "/api/triggers", "/api/created", "/api/raw", "/x?during=1",
		"/x?security=1&hourly=true", "/api/config/ports/all",
		// Reading names that contain an event word in a before/after position, or secret-adjacent names scrubbed by guard.
		"/api/last-reboot-time", "/api/pending-reboot", "/api/scheduled-reboot", "/api/last-backup",
		"/api/backups", "/api/config/backups", "/api/backup-status", "/api/backups/status",
		"/api/update-status", "/api/update-history", "/api/test-results", "/api/scan-report",
		"/api/login-history", "/api/blocklist", "/api/get-last-reboot", "/api/show-pending-reboot",
		"/api/password-policy", "/api/users/1/password", "/api/keys", "/api/token",
	} {
		to, err := apidevices.Parse(good)
		if err != nil {
			t.Errorf("%s: %v", good, err)
		} else if again, err := apidevices.Parse(to.RequestURI()); err != nil || *again != *to { // the gate looks once more
			t.Errorf("%s goes out as %s: %v", good, to.RequestURI(), err)
		}
	}
}

func TestPathsThatAreRefused(t *testing.T) {
	for _, bad := range []string{
		"", "api", "//other.example.com/x", "https://other.example.com/", "/a/../b", "/./a", "/..", "/a\\b", "/a b", "/a#b",
		"/a%2e%2e/b", "/%72eboot", "/a\r\nHost: b", "/ä", "/a?b=%zz", "/a?b=%0d%0a", "/a?b=%2572eboot", "/a?b=%c3%a4",
		"/a@b/../c", "/" + strings.Repeat("a", 500),
		"/api/reboot", "/api/system/Restart", "/api/factoryReset", "/api/setConfig?x=1", "/api/config/save",
		"/api?cmd=show", "/api?action=x", "/api?do=%72eboot", "/api/re-boot", "/api/re.boot", "/api/config/backup",
		"/api/export", "/api/v1/delete_user", "/api/port/1/off", "/cgi-bin/luci/admin/system/flashops/reset",
		"/api/clearCounters", "/api/format", "/api?format=disk", "/api?a=1&format=json&format=x", "/api/SHUTDOWN",
		"/api/logout", "/api/VMStop", "/api/LEDOn", "/api/DNSUpdate", "/api/WOLSend", "/api/APReload", "/api/STOPnow",
		"/api/door/1/open", "/door/close", "/door/lock", "/control?turn=1", "/turnoff", "/powerdown", "/coldstart",
		"/cm?cmnd=x", "/api/?type=keygen",
		"/api/v1/config", "/config.json", "/config/", "/Configuration.xml", "/running-config", "/startup-config",
		"/flash/box.cfg", "/things(1)", "/things*", "/..;/admin", "/.;x/admin", "/;../admin", "/a;./admin",
		"/api/VMstop", "/api/DNSflush",
		"/config//", "/config;x", "/config/;", "/config,x", "/config@x", "/config+x", "/config:all", "/config/all",
		"/config/full", "/config-all", "/getconfig", "/showconfig", "/api/allconfig", "/conf/all.xml", "/config.json.gz",
		"/config/all;x", "/Config2", "/config/running/", "/x,config",
		"/setrelay?gpio=1", "/do/setpower", "/api/startvm", "/api/stopvm", "/api/killall", "/api/lightoff",
		"/api/lighton", "/api/adduser", "/api/deluser", "/api/clearlogs", "/api/runjob", "/api/addrule", "/api/addentry",
		"/api/dellink", "/api/startupload", "/api/SETRELAY", "/api/ports?start=now", "/api/start?start=1",
		"/api/vm/suspend", "/api/vm/resume", "/api/pause", "/api/alarm/ack", "/api/clone", "/api/snapshot", "/api/wol",
		"/api/logon", "/api/blink", "/api/user/block",
		"/x?url=http://1.2.3.4/", "/x?url=//evil", "/x?url=evil", "/x?to=http:/evil", "/x?to=%2f%2fevil",
		"/x?name=../../etc/hosts", "/x?name=%2e%2e/a", "/api/proxy/http://1.2.3.4", "/api/proxy/http:/1.2.3.4",
		"/config/running/all", "/config/all/full", "/config/all/;x", "/config/-", "/config/raw", "/config/text",
		"/config/json", "/config/view", "/config/everything", "/dumpconfig", "/tech-support", "/techsupport",
		"/api/createuser", "/api/updatefw", "/api/writemem", "/api/savecfg", "/api/applyall", "/api/enableport",
		"/api/disableport", "/api/unlockdoor", "/api/opendoor", "/api/togglerelay", "/api/triggeralarm",
		"/api/installpkg", "/api/execcmd", "/api/sendmail", "/api/upgradefw", "/api/changepw", "/api/kick",
		"/api/deauth", "/api/ban", "/api/bounce", "/api/approve", "/api/grant", "/api/gpioon",
		"/x?imageurl=a", "/x?image_url=a", "/x?urls=a", "/x?url[0]=a", "/x?uri[]=a", "/x?a=1;url=a",
		// Whole-configuration words in query parameter names and values.
		"/api/show?file=running-config", "/api/x?name=startup-config", "/api/x?type=full_config", "/api/x?running-config=1",
		// Saved configuration entries addressed by segment, attached ID, or query parameter.
		"/api/config/backups/12", "/api/config/backups?id=12", "/api/config/backups-12", "/api/config/backups:12",
		"/api/x?path=config/backups/12", "/api/snapshots/3", "/api/snapshots?name=daily",
		// Configuration, backup, certificate and key files in path or query values.
		"/files/box.bak", "/files/server.key", "/files/ca.pem", "/files?name=box.bak", "/files?name=server.key", "/files?file=cert.p12",
		// Mutating or unclear verbs in front of before-words or plurals.
		"/api/force-pending-reboot", "/api/do-pending-reboot", "/api/recover-last-backup",
		"/api/perform-backups", "/api/force-updates",
		"/api/update-config", "/api/clear-logs", "/api/delete-rules", "/api/reset-stats",
	} {
		if _, err := apidevices.Parse(bad); err == nil {
			t.Errorf("%q goes out", bad)
		}
	}
}

// A proxy in the environment never gets a request, and with it the key.
func TestNoProxy(t *testing.T) {
	c, err := apidevices.NewClient(apidevices.DeviceConfig{Name: "box", URL: "https://192.0.2.1", Key: "abc"})
	if err != nil {
		t.Fatal(err)
	}
	if apidevices.HasProxy(c) {
		t.Error("the relay asks a proxy")
	}
}

func TestOwnNetwork(t *testing.T) {
	for _, own := range []string{"192.168.1.1:443", "10.0.0.1:443", "172.16.0.1:443", "127.0.0.1:1", "[fd00::1]:443", "[fe80::1]:443", "[::ffff:10.0.0.1]:443", "100.64.0.1:443", "100.127.255.254:443", "[::ffff:100.64.0.1]:443"} {
		if err := apidevices.OwnNetwork("tcp", own, nil); err != nil {
			t.Errorf("%s: %v", own, err)
		}
	}
	for _, other := range []string{"203.0.113.7:443", "[2001:db8::1]:443", "8.8.8.8:443", "[::ffff:8.8.8.8]:443", "0.0.0.0:443", "100.63.255.255:443", "100.128.0.1:443", "nothing"} {
		if err := apidevices.OwnNetwork("tcp", other, nil); err == nil {
			t.Errorf("%s: goes out", other)
		}
	}
}

func TestReach(t *testing.T) {
	d := start(t, apidevices.DeviceConfig{}, func(_ http.ResponseWriter, r *http.Request) bool {
		if r.Header.Get("Authorization") != "" || r.URL.Path != "/" {
			t.Errorf("%s, %v", r.URL, r.Header)
		}
		return false
	})
	if _, err := d.client.Reach(t.Context()); err != nil || d.asked.Load() != 1 {
		t.Errorf("%v, %d requests", err, d.asked.Load())
	}
}

func TestNewClient(t *testing.T) {
	good := apidevices.DeviceConfig{Name: "box", URL: "https://192.0.2.1", Key: "k"}
	if _, err := apidevices.NewClient(good); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*apidevices.DeviceConfig){
		"http":         func(c *apidevices.DeviceConfig) { c.URL = "http://192.0.2.1" },
		"path":         func(c *apidevices.DeviceConfig) { c.URL = "https://192.0.2.1/api" },
		"no key":       func(c *apidevices.DeviceConfig) { c.Key = "" },
		"line break":   func(c *apidevices.DeviceConfig) { c.Key = "k\r\nX: y" },
		"both":         func(c *apidevices.DeviceConfig) { c.Header, c.User = "X-Key", "u" },
		"host header":  func(c *apidevices.DeviceConfig) { c.Header = "Host" },
		"other method": func(c *apidevices.DeviceConfig) { c.Header = "X-HTTP-Method-Override" },
		"bad header":   func(c *apidevices.DeviceConfig) { c.Header = "X Key" },
		"bad user":     func(c *apidevices.DeviceConfig) { c.User = "a:b" },
	} {
		cfg := good
		change(&cfg)
		if _, err := apidevices.NewClient(cfg); err == nil || errors.Is(err, http.ErrServerClosed) {
			t.Errorf("%s is taken", name)
		}
	}
}

// The certificate of a FortiGate, an OPNsense, a UniFi console or a Veeam server is still read,
// and the answer carries a note pointing to the device's own reader.
func TestOwnReader(t *testing.T) {
	for name, subject := range map[string]pkix.Name{
		"FortiGate": {CommonName: "FGT60F0000000000", Organization: []string{"Fortinet"}, OrganizationalUnit: []string{"FortiGate"}},
		"OPNsense":  {CommonName: "OPNsense.internal", Organization: []string{"OPNsense self-signed web certificate"}},
		"UniFi":     {CommonName: "unifi.local", Organization: []string{"Ubiquiti Inc."}},
		"Veeam":     {CommonName: "Veeam Backup Server Certificate"},
		"":          {CommonName: "switch.example.com"},
	} {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(1), Subject: subject, NotAfter: time.Now().Add(time.Hour)}, &x509.Certificate{Subject: subject}, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		var asked atomic.Int64
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { asked.Add(1); _, _ = w.Write([]byte("{}")) }))
		srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{raw}, PrivateKey: key}}}
		srv.StartTLS()
		defer srv.Close()
		pin := sha256.Sum256(raw)
		cl, err := apidevices.NewClient(apidevices.DeviceConfig{Name: "box", URL: srv.URL, Key: "right", PinSHA256: hex.EncodeToString(pin[:])})
		if err != nil {
			t.Fatal(err)
		}
		ans, err := cl.Get(t.Context(), status)
		if err != nil || asked.Load() != 1 {
			t.Errorf("%s: %v, %d requests", name, err, asked.Load())
			continue
		}
		hasNote := strings.Contains(ans.Note, "a reader of its own")
		if (name != "") != hasNote {
			t.Errorf("%s: note = %q", name, ans.Note)
		}
		reachNote, err := cl.Reach(t.Context())
		if err != nil {
			t.Errorf("%s reach: %v", name, err)
		} else if reachNote != ans.Note {
			t.Errorf("%s reach note = %q, want %q", name, reachNote, ans.Note)
		}
	}
}

// The relay doesn't know which fields of such a device hold a key, so it also looks at the values.
func TestValuesLikeAKey(t *testing.T) {
	const key, id = "4f1c9a7be2d03856b1f7c2a94e6d0835", "3f2504e0-4f89-41d3-9a0c-0305e82c3301"
	d := start(t, apidevices.DeviceConfig{}, func(w http.ResponseWriter, _ *http.Request) bool {
		_, _ = fmt.Fprintf(w, `{"blob":%q,"list":[{"x":[%q,"port1"]}],"key":%q,"uuid":%q,"sha256":%q,"filter":{"key":"status"},"n":12345678901234567890}`, key, key, key[:20], id, key+key)
		return true
	})
	answer, err := d.client.Get(t.Context(), "/api/v1/any")
	if err != nil {
		t.Fatal(err)
	}
	res, err := guard.Check(answer, 0)
	if err != nil {
		t.Fatal(err)
	}
	const left = `"[removed by relay: looks like a key]"`
	want := `"answer":{"blob":` + left + `,"filter":{"key":"status"},"key":` + left + `,"list":[{"x":[` + left + `,"port1"]}],"n":12345678901234567890,"sha256":"` + key + key + `","uuid":"` + id + `"}`
	if !strings.Contains(string(res.JSON), want) || len(res.Warnings) != 3 || len(res.Marked) != 0 {
		t.Errorf("%s %v %v", res.JSON, res.Warnings, res.Marked)
	}
}

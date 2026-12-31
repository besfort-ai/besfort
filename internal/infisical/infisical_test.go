// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package infisical_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/internal/config"
	"github.com/besfort-ai/besfort/internal/guard"
	"github.com/besfort-ai/besfort/internal/infisical"
	"github.com/besfort-ai/besfort/internal/secrets"
)

const (
	deviceKey    = "Qh7dkq93nzmp05tbx4"
	clientSecret = "5c1e7b90-made-up"
	accessToken  = "words-of-this-start-only"
)

// proxied counts the questions that went to the proxy of this computer's settings.
var proxied atomic.Int64

// Go reads the settings for a proxy once, so they are there from the start.
func TestMain(m *testing.M) {
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		proxied.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	_ = os.Setenv("HTTPS_PROXY", proxy.URL)
	_ = os.Setenv("NO_PROXY", "")
	code := m.Run()
	proxy.Close()
	os.Exit(code)
}

func TestNoProxy(t *testing.T) {
	c, _ := server(t, "", nil)
	c.URL = "https://keys.invalid" // Go never uses a proxy for this computer itself
	t.Setenv("OWN", clientSecret)
	if _, err := resolve(t, t.Context(), c, "infisical:fw1"); err == nil || proxied.Load() != 0 {
		t.Errorf("%d questions to the proxy, %v", proxied.Load(), err)
	}
}

const (
	login  = "/api/v1/auth/universal-auth/login"
	secret = "/api/v4/secrets/"
)

// server is an Infisical with one secret. Questions to a path that begins with where go to change.
// It follows the public description of the API.
func server(t *testing.T, where string, change http.HandlerFunc) (config.Infisical, *atomic.Int64) {
	t.Helper()
	var logins atomic.Int64
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if change != nil && strings.HasPrefix(r.URL.Path, where) {
			change(w, r)
			return
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == login:
			logins.Add(1)
			var got map[string]string
			if err := json.NewDecoder(r.Body).Decode(&got); err != nil || r.Header.Get("Content-Type") != "application/json" || r.URL.RawQuery != "" {
				t.Errorf("a strange sign-in: %v, %s", err, r.URL.RawQuery)
			}
			if !reflect.DeepEqual(got, map[string]string{"clientId": "relay", "clientSecret": clientSecret}) {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = io.WriteString(w, `{"message":"`+got["clientSecret"]+`"}`)
				return
			}
			_, _ = io.WriteString(w, `{"accessToken":"`+accessToken+`","expiresIn":7200,"accessTokenMaxTTL":7200,"tokenType":"Bearer"}`)
		case r.Method != http.MethodGet:
			t.Errorf("the relay asks with %s", r.Method)
		case r.Header.Get("Authorization") != "Bearer "+accessToken:
			w.WriteHeader(http.StatusUnauthorized)
		case r.URL.Path == secret+"fw1" && reflect.DeepEqual(r.URL.Query(), url.Values{
			"projectId": {"project"}, "environment": {"prod"}, "secretPath": {"/network/fw"}, "expandSecretReferences": {"false"}, "includeImports": {"false"},
		}):
			_, _ = io.WriteString(w, `{"secret":{"secretKey":"fw1","secretValue":"`+deviceKey+`","secretValueHidden":false,"secretPath":"/network/fw"}}`)
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"message":"`+r.URL.Path+`"}`)
		}
	}))
	ts.Config.ErrorLog = log.New(io.Discard, "", 0)
	ts.StartTLS()
	t.Cleanup(ts.Close)
	pin := sha256.Sum256(ts.Certificate().Raw)
	return config.Infisical{URL: ts.URL, ProjectID: "project", Environment: "prod", Path: "network/fw/", ClientID: "relay", Credential: "env:OWN", PinSHA256: hex.EncodeToString(pin[:])}, &logins
}

func resolve(t *testing.T, ctx context.Context, c config.Infisical, refs ...string) (string, error) {
	t.Helper()
	res, err := infisical.Add(secrets.NewResolver(), &config.Config{Infisical: &c})
	if err != nil {
		t.Fatal(err)
	}
	var got string
	for _, ref := range refs {
		if got, err = res.Resolve(ctx, ref); err != nil {
			return "", err
		}
	}
	return got, nil
}

func TestKeyFromInfisical(t *testing.T) {
	c, logins := server(t, "", nil)
	t.Setenv("OWN", clientSecret+"\n")
	// The relay signs in once for all devices.
	if got, err := resolve(t, t.Context(), c, "infisical:fw1", "infisical:fw1"); err != nil || got != deviceKey || logins.Load() != 1 {
		t.Errorf("%q, %v, signed in %d times", got, err, logins.Load())
	}
	if _, reason := guard.Text(t.Context(), "a name with "+accessToken+" in it"); reason == "" {
		t.Error("the token of this start could get into an answer")
	}
	// Without a part "infisical" nothing changes.
	res, err := infisical.Add(secrets.NewResolver(), &config.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := res.Resolve(t.Context(), "infisical:fw1"); !errors.Is(err, secrets.ErrBackend) {
		t.Errorf("without Infisical: %v", err)
	}
}

// Without a path the secret is in the top folder.
func TestTopFolder(t *testing.T) {
	c, _ := server(t, secret, func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("secretPath"); got != "/" {
			t.Errorf("asked in %q", got)
		}
		_, _ = io.WriteString(w, `{"secret":{"secretValue":"`+deviceKey+`"}}`)
	})
	c.Path = ""
	t.Setenv("OWN", clientSecret)
	if got, err := resolve(t, t.Context(), c, "infisical:fw1"); err != nil || got != deviceKey {
		t.Errorf("%q, %v", got, err)
	}
}

// Every error says what to do, and none quotes a secret or what the other end sent.
func TestWhatGoesWrongWithInfisical(t *testing.T) {
	answer := func(status int, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Location", "https://192.0.2.1/"+deviceKey)
			w.WriteHeader(status)
			_, _ = io.WriteString(w, body)
		}
	}
	for name, x := range map[string]struct {
		where  string
		change http.HandlerFunc
		config func(*config.Infisical)
		ref    string
		own    string
		want   string
	}{
		"no such secret":            {ref: "infisical:fw2", want: "there is no secret under this name: look at project_id, environment and path"},
		"another environment":       {config: func(c *config.Infisical) { c.Environment = "dev" }, want: "there is no secret under this name"},
		"a wrong client secret":     {own: "wrong-" + clientSecret, want: "Correct that before the relay starts again, and wait"},
		"a wrong client id":         {config: func(c *config.Infisical) { c.ClientID = "other" }, want: "it refused client_id"},
		"no client secret":          {own: "-", want: "the relay's own credential in env: there is no secret"},
		"a client id it can't read": {where: login, change: answer(422, deviceKey), want: "it refused client_id"},
		"another address":           {where: login, change: answer(403, deviceKey), want: "trusted IPs of the client secret"},
		"an old Infisical":          {where: secret, change: answer(404, `{"message":"Route GET:/api/v4/secrets/fw1 not found","error":"Not Found"}`), want: "before 0.150.0"},
		"a reference":               {where: secret, change: answer(200, `{"secret":{"secretValue":"${dev.OTHER}"}}`), want: "a reference to another one"},
		"one with a line break":     {where: secret, change: answer(200, `{"secret":{"secretValue":"${dev.OTHER}\n"}}`), want: "a reference to another one"},
		"one in the middle":         {where: secret, change: answer(200, `{"secret":{"secretValue":"abc${OTHER}def"}}`), want: "a reference to another one"},
		"no token":                  {where: login, change: answer(200, `{}`), want: "not from Infisical"},
		"no sign-in there":          {where: login, change: answer(404, deviceKey), want: "not from Infisical"},
		"a sign-in elsewhere":       {where: login, change: answer(307, ""), want: "where Infisical itself answers"},
		"too many sign-ins":         {where: login, change: answer(429, deviceKey), want: "it has a problem or is too busy"},
		"a token used up":           {where: secret, change: answer(401, deviceKey), want: "limits for the access token"},
		"no right":                  {where: secret, change: answer(403, deviceKey), want: "its role does not allow to read this secret"},
		"a question it refuses":     {where: secret, change: answer(400, deviceKey), want: "does not understand the question"},
		"another one":               {where: secret, change: answer(422, deviceKey), want: "does not understand the question"},
		"a hidden value":            {where: secret, change: answer(200, `{"secret":{"secretValue":"<hidden-by-infisical>","secretValueHidden":true}}`), want: "but not its value"},
		"an empty value":            {where: secret, change: answer(200, `{"secret":{"secretValue":""}}`), want: "it is empty"},
		"no value":                  {where: secret, change: answer(200, `{"secret":{"secretKey":"`+deviceKey+`"}}`), want: "it is empty"},
		"a number":                  {where: secret, change: answer(200, `{"secret":{"secretValue":12345678}}`), want: "not from Infisical"},
		"no secret in the answer":   {where: secret, change: answer(200, `{"message":"`+deviceKey+`"}`), want: "not from Infisical"},
		"its own error":             {where: secret, change: answer(500, deviceKey), want: "it has a problem or is too busy"},
		"not ready":                 {where: secret, change: answer(503, deviceKey), want: "it has a problem or is too busy"},
		"a redirect":                {where: secret, change: answer(301, ""), want: "where Infisical itself answers"},
		"another page":              {where: secret, change: answer(200, "<html>"+deviceKey), want: "not from Infisical"},
		"another status":            {where: secret, change: answer(418, deviceKey), want: "not from Infisical"},
		"far too large":             {where: secret, change: answer(200, strings.Repeat(" ", 1<<20+1)), want: "larger than the relay reads"},
		"another certificate":       {config: func(c *config.Infisical) { c.PinSHA256 = strings.Repeat("ab", 32) }, want: "does not match the pinned SHA-256"},
		"no known authority":        {config: func(c *config.Infisical) { c.PinSHA256 = "" }, want: "Infisical's certificate is not signed by an authority"},
		"nobody there":              {config: func(c *config.Infisical) { c.URL = "https://127.0.0.1:1" }, want: "check that Infisical is on"},
	} {
		t.Run(name, func(t *testing.T) {
			c, logins := server(t, x.where, x.change)
			if x.config != nil {
				x.config(&c)
			}
			switch x.own {
			case "":
				t.Setenv("OWN", clientSecret)
			case "-":
			default:
				t.Setenv("OWN", x.own)
			}
			ref := x.ref
			if ref == "" {
				ref = "infisical:fw1"
			}
			_, err := resolve(t, t.Context(), c, ref)
			if err == nil || !strings.Contains(err.Error(), x.want) {
				t.Fatalf("got %v, want %q", err, x.want)
			}
			for _, secret := range []string{deviceKey, clientSecret, accessToken, "hidden-by", "fw1", "fw2"} {
				if strings.Contains(err.Error(), secret) {
					t.Errorf("the error quotes %q: %v", secret, err)
				}
			}
			if logins.Load() > 1 { // a few wrong ones lock the sign-in
				t.Errorf("signed in %d times", logins.Load())
			}
		})
	}
}

// Infisical locks the sign-in after three wrong tries, and the relay asks for each device. A new start
// tries again.
func TestOneSignInForAllDevices(t *testing.T) {
	c, logins := server(t, "", nil)
	t.Setenv("OWN", "wrong-"+clientSecret)
	res, err := infisical.Add(secrets.NewResolver(), &config.Config{Infisical: &c})
	if err != nil {
		t.Fatal(err)
	}
	for _, ref := range []string{"infisical:fw1", "infisical:sw1", "infisical:fw1", "infisical:sw2"} {
		if _, err := res.Resolve(t.Context(), ref); err == nil || !strings.Contains(err.Error(), "it refused client_id") {
			t.Errorf("%s: %v", ref, err)
		}
	}
	if logins.Load() != 1 {
		t.Errorf("%d sign-ins", logins.Load())
	}
	t.Setenv("OWN", clientSecret)
	if _, err := resolve(t, t.Context(), c, "infisical:fw1"); err != nil {
		t.Error(err)
	}
	// Away after the sign-in: the next device doesn't wait for it again.
	var asked atomic.Int64
	c, _ = server(t, secret, func(w http.ResponseWriter, _ *http.Request) {
		asked.Add(1)
		if conn, _, err := http.NewResponseController(w).Hijack(); err == nil {
			_ = conn.Close()
		}
	})
	if res, err = infisical.Add(secrets.NewResolver(), &config.Config{Infisical: &c}); err != nil {
		t.Fatal(err)
	}
	var first int64 // more than one, when Go tries a connection again that it had already used
	for i := range 3 {
		if _, err := res.Resolve(t.Context(), "infisical:fw1"); err == nil {
			t.Error("a key from nowhere")
		}
		if i == 0 {
			first = asked.Load()
		}
	}
	if first == 0 || asked.Load() != first {
		t.Errorf("asked %d times for the first key, %d times for all", first, asked.Load())
	}
}

// A name can't lead out of its folder: the relay refuses it before it asks.
func TestNameStaysInItsFolder(t *testing.T) {
	c, _ := server(t, "", func(_ http.ResponseWriter, r *http.Request) { t.Errorf("asked for %s", r.URL) })
	t.Setenv("OWN", clientSecret)
	for _, name := range []string{"..", "../../v1/auth", "fw1/../x", "%2e%2e", "fw1?viewSecretValue=true", "/fw1"} {
		if _, err := resolve(t, t.Context(), c, "infisical:"+name); err == nil || strings.Contains(err.Error(), name) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Whoever stops the relay doesn't wait for Infisical.
func TestStopWhileInfisicalIsAsked(t *testing.T) {
	for _, where := range []string{login, secret} {
		ctx, stop := context.WithCancel(t.Context())
		c, _ := server(t, where, func(_ http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body) // before that, the server does not notice that nobody waits any more
			stop()
			<-r.Context().Done()
		})
		t.Setenv("OWN", clientSecret)
		if _, err := resolve(t, ctx, c, "infisical:fw1"); !errors.Is(err, context.Canceled) {
			t.Errorf("%s: %v", where, err)
		}
	}
}

// An answer that comes drop by drop doesn't hold up the start.
func TestAnswerThatNeverEnds(t *testing.T) {
	t.Cleanup(infisical.SetTimeout(300 * time.Millisecond))
	c, _ := server(t, "", func(w http.ResponseWriter, r *http.Request) {
		for r.Context().Err() == nil {
			_, _ = io.WriteString(w, " ")
			_ = http.NewResponseController(w).Flush()
			time.Sleep(10 * time.Millisecond)
		}
	})
	t.Setenv("OWN", clientSecret)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	if _, err := resolve(t, ctx, c, "infisical:fw1"); err == nil || !strings.Contains(err.Error(), "did not answer in time") || ctx.Err() != nil {
		t.Errorf("err = %v", err)
	}
}

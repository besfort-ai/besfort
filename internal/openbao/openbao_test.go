// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package openbao_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/besfort-ai/besfort/internal/config"
	"github.com/besfort-ai/besfort/internal/guard"
	"github.com/besfort-ai/besfort/internal/openbao"
	"github.com/besfort-ai/besfort/internal/secrets"
)

const (
	deviceKey = "Qh7dkq93nzmp05tbx4"
	ownToken  = "s.8fk2mzq71vxp0w"
	secretID  = "5c1e7b90-made-up"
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
	c, _ := server(t, nil)
	c.URL = "https://bao.invalid:8200" // Go never uses a proxy for this computer itself
	t.Setenv("BAO", ownToken)
	if _, err := resolve(t, t.Context(), c, "openbao:fw1"); err == nil || proxied.Load() != 0 {
		t.Errorf("%d questions to the proxy, %v", proxied.Load(), err)
	}
}

// An answer that comes drop by drop doesn't hold up the start.
func TestAnswerThatNeverEnds(t *testing.T) {
	t.Cleanup(openbao.SetTimeout(300 * time.Millisecond))
	c, _ := server(t, func(w http.ResponseWriter, r *http.Request) bool {
		for r.Context().Err() == nil {
			_, _ = io.WriteString(w, " ")
			_ = http.NewResponseController(w).Flush()
			time.Sleep(10 * time.Millisecond)
		}
		return true
	})
	t.Setenv("BAO", ownToken)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	if _, err := resolve(t, ctx, c, "openbao:fw1"); err == nil || !strings.Contains(err.Error(), "did not answer in time") || ctx.Err() != nil {
		t.Errorf("err = %v", err)
	}
}

// server is an OpenBao with one secret. It knows the token and the role of the relay.
func server(t *testing.T, change func(w http.ResponseWriter, r *http.Request) bool) (config.OpenBao, *atomic.Int64) {
	t.Helper()
	var logins atomic.Int64
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if change != nil && change(w, r) {
			return
		}
		token := r.Header.Get("X-Vault-Token")
		switch {
		case r.Header.Get("X-Vault-Request") != "true":
			t.Error("the question lacks its mark")
		case r.Method == http.MethodPost && r.URL.Path == "/v1/auth/approle/login":
			var got map[string]string
			_ = json.NewDecoder(r.Body).Decode(&got)
			if got["role_id"] != "role" || got["secret_id"] != secretID || token != "" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			logins.Add(1)
			_, _ = io.WriteString(w, `{"auth":{"client_token":"words-of-this-start-only"}}`)
		case r.Method != http.MethodGet:
			t.Errorf("the relay asks with %s", r.Method)
		case token != ownToken && token != "words-of-this-start-only":
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"errors":["`+token+`"]}`)
		case r.URL.Path == "/v1/kv/data/network/fw1" && r.Header.Get("X-Vault-Namespace") == "it":
			_, _ = io.WriteString(w, `{"data":{"data":{"token":"`+deviceKey+`","other":7},"metadata":{"version":1}}}`)
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"errors":[]}`)
		}
	}))
	ts.Config.ErrorLog = log.New(io.Discard, "", 0)
	ts.StartTLS()
	t.Cleanup(ts.Close)
	pin := sha256.Sum256(ts.Certificate().Raw)
	return config.OpenBao{URL: ts.URL, Mount: "kv", Folder: "network", Namespace: "it", Credential: "env:BAO", PinSHA256: hex.EncodeToString(pin[:])}, &logins
}

func resolve(t *testing.T, ctx context.Context, c config.OpenBao, refs ...string) (string, error) {
	t.Helper()
	res, err := openbao.Add(secrets.NewResolver(), &config.Config{OpenBao: &c})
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

func TestKeyFromOpenBao(t *testing.T) {
	c, logins := server(t, nil)
	t.Setenv("BAO", ownToken+"\n")
	if got, err := resolve(t, t.Context(), c, "openbao:fw1"); err != nil || got != deviceKey {
		t.Errorf("with a token: %q, %v", got, err)
	}
	// With a role, the relay signs in once for all devices.
	c.RoleID = "role"
	t.Setenv("BAO", secretID)
	if got, err := resolve(t, t.Context(), c, "openbao:fw1", "openbao:fw1"); err != nil || got != deviceKey || logins.Load() != 1 {
		t.Errorf("with a role: %q, %v, signed in %d times", got, err, logins.Load())
	}
	if _, reason := guard.Text(t.Context(), "a name with words-of-this-start-only in it"); reason == "" {
		t.Error("the token of this start could get into an answer")
	}
	// Without a part "openbao" nothing changes.
	res, err := openbao.Add(secrets.NewResolver(), &config.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := res.Resolve(t.Context(), "openbao:fw1"); !errors.Is(err, secrets.ErrBackend) {
		t.Errorf("without OpenBao: %v", err)
	}
}

// Every error says what to do, and none quotes a secret or what the other end sent.
func TestWhatGoesWrongWithOpenBao(t *testing.T) {
	answer := func(status int, body string) func(http.ResponseWriter, *http.Request) bool {
		return func(w http.ResponseWriter, _ *http.Request) bool {
			w.Header().Set("Location", "https://192.0.2.1/v1/"+deviceKey)
			w.WriteHeader(status)
			_, _ = io.WriteString(w, body)
			return true
		}
	}
	for name, x := range map[string]struct {
		change func(http.ResponseWriter, *http.Request) bool
		config func(*config.OpenBao)
		ref    string
		own    string
		want   string
	}{
		"no such secret":       {ref: "openbao:fw2", want: "there is no secret under this name: look at namespace, mount and folder"},
		"another mount":        {config: func(c *config.OpenBao) { c.Mount = "" }, want: "there is no secret under this name"},
		"a wrong token":        {own: "wrong-" + ownToken, want: "Look at namespace, mount and folder"},
		"no token":             {own: "-", want: "the relay's own credential in env: there is no secret"},
		"a wrong secret id":    {own: "wrong-" + secretID, config: func(c *config.OpenBao) { c.RoleID = "role" }, want: "or namespace is missing or wrong in the config"},
		"a locked role":        {own: secretID, config: func(c *config.OpenBao) { c.RoleID = "role" }, change: answer(403, `{"errors":["`+deviceKey+`"]}`), want: "unlock the role. Or AppRole is not on at auth/approle there: look at that, and at namespace"},
		"no way to sign in":    {own: secretID, config: func(c *config.OpenBao) { c.RoleID = "role" }, change: answer(404, `{"errors":["`+deviceKey+`"]}`), want: "look at namespace"},
		"no answer to a role":  {own: secretID, config: func(c *config.OpenBao) { c.RoleID = "role" }, change: answer(200, `{"auth":null}`), want: "not from OpenBao"},
		"sealed":               {change: answer(503, `{"errors":["`+deviceKey+`"]}`), want: "somebody has to unseal it"},
		"too many questions":   {change: answer(429, deviceKey), want: "it has a problem or is too busy"},
		"its own error":        {change: answer(500, deviceKey), want: "it has a problem or is too busy"},
		"no way to the server": {change: answer(502, deviceKey), want: "it has a problem or is too busy"},
		"a slow server":        {change: answer(504, deviceKey), want: "it has a problem or is too busy"},
		"a redirect":           {change: answer(307, ""), want: "the address of the active server"},
		"another page":         {change: answer(200, "<html>"+deviceKey), want: "not from OpenBao"},
		"another status":       {change: answer(418, deviceKey), want: "not from OpenBao"},
		"no field":             {change: answer(200, `{"data":{"data":{"key":"`+deviceKey+`"}}}`), want: `no text in the field "token"`},
		"a number":             {change: answer(200, `{"data":{"data":{"token":12345678}}}`), want: `no text in the field "token"`},
		"an empty text":        {change: answer(200, `{"data":{"data":{"token":""}}}`), want: `no text in the field "token"`},
		"a deleted secret":     {change: answer(404, `{"data":{"data":null}}`), want: "there is no secret under this name"},
		"far too large":        {change: answer(200, strings.Repeat(" ", 1<<20+1)), want: "larger than the relay reads"},
		"another certificate":  {config: func(c *config.OpenBao) { c.PinSHA256 = strings.Repeat("ab", 32) }, want: "does not match the pinned SHA-256"},
		"no known authority":   {config: func(c *config.OpenBao) { c.PinSHA256 = "" }, want: "OpenBao's certificate is not signed by an authority"},
		"nobody there":         {config: func(c *config.OpenBao) { c.URL = "https://127.0.0.1:1" }, want: "check that OpenBao is on"},
	} {
		t.Run(name, func(t *testing.T) {
			c, _ := server(t, x.change)
			if x.config != nil {
				x.config(&c)
			}
			switch x.own {
			case "":
				t.Setenv("BAO", ownToken)
			case "-":
			default:
				t.Setenv("BAO", x.own)
			}
			ref := x.ref
			if ref == "" {
				ref = "openbao:fw1"
			}
			_, err := resolve(t, t.Context(), c, ref)
			if err == nil || !strings.Contains(err.Error(), x.want) {
				t.Fatalf("got %v, want %q", err, x.want)
			}
			for _, secret := range []string{deviceKey, ownToken, secretID, "fw1", "fw2"} {
				if strings.Contains(err.Error(), secret) {
					t.Errorf("the error quotes %q: %v", secret, err)
				}
			}
		})
	}
}

// A device without its key doesn't stop the others, so the relay asks for the next key, too. OpenBao must not
// see a wrong secret id again and again, and nobody waits for each device when it is away.
func TestOneTryForAllDevices(t *testing.T) {
	c, _ := server(t, nil)
	for name, x := range map[string]struct {
		config func(*config.OpenBao)
		own    string
		answer func(http.ResponseWriter)
		want   string
		asked  int64
	}{
		"a wrong secret id":     {func(c *config.OpenBao) { c.RoleID = "role" }, "wrong", nil, "one of them is wrong", 1},
		"away at the sign-in":   {func(c *config.OpenBao) { c.RoleID = "role" }, secretID, hangUp, "OpenBao", 1},
		"away at the first key": {func(*config.OpenBao) {}, ownToken, hangUp, "OpenBao", 1},
		"a key that is missing": {func(*config.OpenBao) {}, ownToken, nil, "namespace, mount and folder", 5},
		"a key it may not read": {func(*config.OpenBao) {}, ownToken, func(w http.ResponseWriter) { w.WriteHeader(http.StatusForbidden) }, "it refused the relay", 5},
	} {
		t.Run(name, func(t *testing.T) {
			var asked atomic.Int64
			var bad config.OpenBao
			bad, _ = server(t, func(w http.ResponseWriter, _ *http.Request) bool {
				asked.Add(1)
				if x.answer != nil {
					x.answer(w)
				}
				return x.answer != nil
			})
			x.config(&bad)
			t.Setenv("BAO", x.own)
			res, err := openbao.Add(secrets.NewResolver(), &config.Config{OpenBao: &bad})
			if err != nil {
				t.Fatal(err)
			}
			for i := range 5 {
				if _, err := res.Resolve(t.Context(), fmt.Sprintf("openbao:sw%d", i)); err == nil || !strings.Contains(err.Error(), x.want) {
					t.Errorf("device %d: %v", i, err)
				}
			}
			if asked.Load() != x.asked {
				t.Errorf("asked %d times", asked.Load())
			}
		})
	}
	// A new start tries again.
	t.Setenv("BAO", ownToken)
	if _, err := resolve(t, t.Context(), c, "openbao:fw1"); err != nil {
		t.Error(err)
	}
}

// hangUp closes the connection without an answer.
func hangUp(w http.ResponseWriter) {
	if c, _, err := http.NewResponseController(w).Hijack(); err == nil {
		_ = c.Close()
	}
}

// A name can't lead out of its folder: the relay refuses it before it asks.
func TestNameStaysInItsFolder(t *testing.T) {
	c, _ := server(t, func(_ http.ResponseWriter, r *http.Request) bool { t.Errorf("asked for %s", r.URL); return false })
	t.Setenv("BAO", ownToken)
	for _, name := range []string{"..", "../../../sys/seal", "fw1/../x", "%2e%2e", "fw1?list=true", "/fw1"} {
		if _, err := resolve(t, t.Context(), c, "openbao:"+name); err == nil || strings.Contains(err.Error(), name) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Whoever stops the relay doesn't wait for OpenBao.
func TestStopWhileOpenBaoIsAsked(t *testing.T) {
	ctx, stop := context.WithCancel(t.Context())
	c, _ := server(t, func(_ http.ResponseWriter, r *http.Request) bool { stop(); <-r.Context().Done(); return true })
	t.Setenv("BAO", ownToken)
	if _, err := resolve(t, ctx, c, "openbao:fw1"); !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v", err)
	}
}

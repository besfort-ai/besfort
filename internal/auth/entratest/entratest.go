// Package entratest is a tiny stand-in for the Microsoft sign-in, and for the one of Google. Only tests import it: the
// server has no setting that would make it trust this one.
package entratest

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // RFC 6238 one-time codes, as authenticator apps make them
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"html/template"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// Server has discovery, keys, a token endpoint and a page that asks for name, password and
// one-time code.
type Server struct {
	URL    string
	People []Person

	// For tests that skip the page: every code gets a token with these claims.
	Claims    map[string]any
	GotForm   url.Values // the last request for a token
	TokenFail bool
	WrongKey  bool // somebody else signs the tokens

	t     testing.TB
	key   *rsa.PrivateKey
	mu    sync.Mutex
	codes map[string]signIn
}

// Person can sign in on the page.
type Person struct {
	Email, Name, Password string
	Secret                []byte // for the one-time codes
	TenantID, ObjectID    string
}

// NewPerson makes a person with a random password and one-time code secret.
func NewPerson(email, name, tenantID, objectID string) Person {
	secret := make([]byte, 20)
	_, _ = rand.Read(secret)
	return Person{Email: email, Name: name, Password: rand.Text(), Secret: secret, TenantID: tenantID, ObjectID: objectID}
}

// OneTimeCode is what the person's authenticator app shows at a time.
func (p Person) OneTimeCode(at time.Time) string {
	mac := hmac.New(sha1.New, p.Secret)
	_ = binary.Write(mac, binary.BigEndian, at.Unix()/30)
	sum := mac.Sum(nil)
	n := binary.BigEndian.Uint32(sum[sum[len(sum)-1]&15:]) & 0x7fffffff
	return fmt.Sprintf("%06d", n%1_000_000)
}

type signIn struct {
	person  Person
	request url.Values
}

// New starts a server for one test.
func New(t testing.TB) *Server {
	t.Helper()
	s, h := newServer(t)
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	s.URL = srv.URL
	return s
}

// NewTLS starts a server that believes to be at address, and returns where it really listens.
func NewTLS(t testing.TB, address string, certificate *tls.Config, people ...Person) (s *Server, listens net.Addr) {
	t.Helper()
	s, h := newServer(t)
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = certificate
	srv.StartTLS()
	t.Cleanup(srv.Close)
	s.URL, s.People = address, people
	return s, srv.Listener.Addr()
}

func newServer(t testing.TB) (*Server, http.Handler) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{t: t, key: key, codes: map[string]signIn{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /organizations/v2.0/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                s.URL + "/{tenantid}/v2.0",
			"authorization_endpoint":                s.URL + "/organizations/oauth2/v2.0/authorize",
			"token_endpoint":                        s.URL + "/organizations/oauth2/v2.0/token",
			"jwks_uri":                              s.URL + "/organizations/discovery/v2.0/keys",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) { // as Google has it
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                s.URL,
			"authorization_endpoint":                s.URL + "/o/oauth2/v2/auth",
			"token_endpoint":                        s.URL + "/organizations/oauth2/v2.0/token",
			"jwks_uri":                              s.URL + "/organizations/discovery/v2.0/keys",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("GET /organizations/discovery/v2.0/keys", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}})
	})
	mux.HandleFunc("GET /organizations/oauth2/v2.0/authorize", func(w http.ResponseWriter, _ *http.Request) {
		_ = page.Execute(w, "")
	})
	mux.HandleFunc("POST /organizations/oauth2/v2.0/authorize", s.signIn)
	mux.HandleFunc("POST /organizations/oauth2/v2.0/token", s.token)
	return s, mux
}

var page = template.Must(template.New("").Parse(`<!DOCTYPE html><html lang="en"><title>Simulated sign-in</title>
<h1>Simulated sign-in for tests</h1><p role="alert">{{.}}</p>
<form method="post"><label>Email <input name="email"></label> <label>Password <input name="password" type="password"></label>
<label>One-time code <input name="code" autocomplete="off"></label> <button>Sign in</button></form></html>`))

func (s *Server) signIn(w http.ResponseWriter, r *http.Request) {
	equal := func(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }
	now, q := time.Now(), r.URL.Query()
	for _, p := range s.People {
		code := r.PostFormValue("code")
		if p.Email != r.PostFormValue("email") || !equal(p.Password, r.PostFormValue("password")) ||
			!equal(p.OneTimeCode(now), code) && !equal(p.OneTimeCode(now.Add(-30*time.Second)), code) {
			continue
		}
		key := rand.Text()
		s.mu.Lock()
		s.codes[key] = signIn{p, q}
		s.mu.Unlock()
		http.Redirect(w, r, q.Get("redirect_uri")+"?"+url.Values{"code": {key}, "state": {q.Get("state")}}.Encode(), http.StatusFound) //nolint:gosec // G710: only tests use it, and it goes back to the server under test
		return
	}
	w.WriteHeader(http.StatusUnauthorized)
	_ = page.Execute(w, "Email, password or one-time code is wrong.")
}

func (s *Server) token(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.GotForm = r.PostForm
	claims := s.Claims
	if len(s.People) > 0 {
		in, ok := s.codes[r.PostForm.Get("code")]
		delete(s.codes, r.PostForm.Get("code"))
		challenge := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		if !ok || in.request.Get("code_challenge") != base64.RawURLEncoding.EncodeToString(challenge[:]) ||
			in.request.Get("client_id") != r.PostForm.Get("client_id") || in.request.Get("redirect_uri") != r.PostForm.Get("redirect_uri") {
			claims = nil
		} else {
			claims = s.ClaimsOf(in.person, in.request.Get("client_id"), in.request.Get("nonce"))
		}
	}
	w.Header().Set("Content-Type", "application/json")
	if s.TokenFail || claims == nil {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token": "at", "token_type": "Bearer", "expires_in": 3600, "id_token": s.sign(claims),
	})
}

func (s *Server) sign(claims map[string]any) string {
	key := s.key
	if s.WrongKey {
		var err error
		if key, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			s.t.Error(err)
			return ""
		}
	}
	sig, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, (&jose.SignerOptions{}).WithHeader("kid", "k1"))
	if err != nil {
		s.t.Error(err)
		return ""
	}
	token, err := jwt.Signed(sig).Claims(claims).Serialize()
	if err != nil {
		s.t.Error(err)
	}
	return token
}

// ClaimsOf is what Microsoft says about a person who signed in with a second factor.
func (s *Server) ClaimsOf(p Person, clientID, nonce string) map[string]any {
	return map[string]any{
		"iss":                s.URL + "/" + p.TenantID + "/v2.0",
		"aud":                clientID,
		"exp":                time.Now().Add(time.Hour).Unix(),
		"iat":                time.Now().Unix(),
		"nonce":              nonce,
		"tid":                p.TenantID,
		"oid":                p.ObjectID,
		"name":               p.Name,
		"preferred_username": strings.ToLower(p.Email),
		"amr":                []string{"pwd", "mfa"},
		"acct":               0, // no guest
	}
}

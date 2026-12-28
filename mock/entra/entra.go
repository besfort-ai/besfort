// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package entra is a small simulation of the sign-in of Microsoft Entra ID and of a few lists of Microsoft Graph for tests. It follows
// Microsoft's public guide. All names and answers are made up.
package entra

import (
	"cmp"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"math/big"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	// Directory and App are the IDs of the made-up directory and of the app of the relay in it.
	Directory = "0d1ec702-0000-4000-8000-000000000001"
	App       = "0a990000-0000-4000-8000-000000000002"
	// NoAdminRole is in the token of an app without an admin role.
	NoAdminRole = "0997a1d0-0d1d-4acb-b408-d5ca73121e90"
	// SignInHost and ReadHost are the two names under which it answers.
	SignInHost = "login.microsoftonline.com"
	ReadHost   = "graph.microsoft.com"
)

// Object is an answer, and List a list in one.
type (
	Object = map[string]any
	List   = []any
)

// Server answers like Microsoft does for one directory.
type Server struct {
	mu          sync.Mutex
	certificate *x509.Certificate
	used        map[string]bool // the IDs of the signed texts
	token       string
	good        map[string]any // the Roles of each token when it was made
	may         any            // those of the token that asks. By them, the mock decides what somebody may read
	signIns     int
	wrong       int

	Roles, Wids    any               // what a token says about the rights of the app. nil leaves them out
	Opaque         bool              // makes tokens that nobody can read
	Ending         string            // is at the end of each token
	Lasts          int               // is how many seconds a token is good for
	Refuse, Status int               // the number of the error, and the code of the answer, for everybody who wants to sign in
	Header         map[string]string // is in each answer, for example with Retry-After
	Slow           time.Duration     // is how long each answer takes
	Fill           int               // is how many bytes are in each answer that nobody needs
	Now            func() time.Time  // is its clock
	Host           string            // is the one of the service that gives the answers: ReadHost, or another one
	Answers        map[string]Object // of Microsoft Graph, by the address behind /v1.0/ with the query. They come before what follows. For another service, the whole path with the query

	// For another service: what a sign-in calls it, when that isn't https:// and the Host. What it answers after Answers. And the ID of
	// the app's own entry in the directory, for a token.
	Resource string
	Read     func(*url.URL) (int, Object)
	ObjectID any

	Users, Groups, Others []Object            // with all their fields. An answer leaves out one that isn't there
	Members               map[string][]string // the IDs of who is in a group, by its ID
	Definitions           []Object            // the admin roles
	Unlisted              []Object            // admin roles that the mock leaves out of its list
	Assignments, Eligible []Object            // who has one, and who may switch one on
	ShowApps              bool                // shows the apps in a group, with their names
	NoLicense             int                 // the code of the answer when the directory has no license for Eligible. The guide doesn't name one
	PageSize              int                 // the most entries in a page. 0: as many as the question wants
}

// New builds a directory whose app has this certificate, and all permissions that the relay needs.
func New(certificate *x509.Certificate) *Server {
	s := &Server{
		certificate: certificate, used: map[string]bool{}, good: map[string]any{}, Lasts: 3599, Now: time.Now, Host: ReadHost, Answers: map[string]Object{},
		Roles: List{"User.Read.All", "GroupMember.Read.All", "RoleManagement.Read.Directory"}, Wids: List{NoAdminRole},
	}
	s.fill()
	return s
}

// Certificate makes one for a key.
func Certificate(key crypto.Signer, from, to time.Time) (*x509.Certificate, error) {
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "made-up relay"}, NotBefore: from, NotAfter: to}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

// SignIns is how often somebody got a token.
func (s *Server) SignIns() int { s.mu.Lock(); defer s.mu.Unlock(); return s.signIns }

// Wrong is how many requests were neither a right sign-in nor a GET without a body.
func (s *Server) Wrong() int { s.mu.Lock(); defer s.mu.Unlock(); return s.wrong }

// Token is the newest one. The ones before stay good, too.
func (s *Server) Token() string { s.mu.Lock(); defer s.mu.Unlock(); return s.token }

// EndToken ends all of them before their time.
func (s *Server) EndToken() { s.mu.Lock(); defer s.mu.Unlock(); s.token = ""; clear(s.good) }

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	select {
	case <-time.After(s.Slow):
	case <-r.Context().Done():
		panic(http.ErrAbortHandler) // or an empty answer can still arrive while the relay hangs up
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	say := func(code int, v Object) {
		if s.Fill > 0 {
			v = maps.Clone(v)
			v["filling"] = strings.Repeat("a", s.Fill)
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Date", s.Now().UTC().Format(http.TimeFormat))
		for name, value := range s.Header {
			w.Header().Set(name, value)
		}
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}
	if r.Host == SignInHost && r.Method == http.MethodPost {
		switch number := s.check(r, string(body)); {
		case s.Refuse != 0 || s.Status != 0:
			say(cmp.Or(s.Status, http.StatusBadRequest), refusal(s.Refuse))
		case number != 0:
			s.wrong++
			say(http.StatusBadRequest, refusal(number))
		default:
			s.signIns++
			s.token = s.newToken()
			s.good[s.token] = s.Roles
			say(http.StatusOK, Object{"token_type": "Bearer", "expires_in": s.Lasts, "ext_expires_in": s.Lasts, "access_token": s.token})
		}
		return
	}
	may, good := s.good[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]
	s.may = may
	switch answer := s.Answers[strings.TrimPrefix(r.URL.RequestURI(), "/v1.0/")]; {
	case r.Method != http.MethodGet || len(body) > 0 || r.Host != s.Host:
		s.wrong++
		say(http.StatusForbidden, Object{"error": Object{"message": "Made up: not allowed"}})
	case !good || !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer "):
		say(http.StatusUnauthorized, Object{"error": Object{"message": "Made up: no token"}})
	case answer == nil && s.Read != nil:
		say(s.Read(r.URL))
	case answer == nil:
		say(s.graph(r.URL, r.Header.Get("ConsistencyLevel") == "eventual"))
	default:
		say(http.StatusOK, answer)
	}
}

func refusal(number int) Object {
	return Object{"error": "invalid_client", "error_codes": List{number}, "error_description": fmt.Sprintf("AADSTS%d: Made up: quoted words of the server.", number)}
}

// check returns the number of the error of a sign-in, or 0 when it is right.
func (s *Server) check(r *http.Request, body string) int {
	var header map[string]string
	var claims struct {
		Aud, Iss, Sub, Jti string
		Nbf, Iat, Exp      int64
	}
	form, err := url.ParseQuery(body)
	once := func(name, value string) bool { return slices.Equal(form[name], []string{value}) }
	path, parts := "/"+Directory+"/oauth2/v2.0/token", append(strings.Split(form.Get("client_assertion"), "."), "", "", "")
	signature, _ := base64.RawURLEncoding.DecodeString(parts[2])
	key, _ := s.certificate.PublicKey.(*rsa.PublicKey)
	signed, thumbprint := sha256.Sum256([]byte(parts[0]+"."+parts[1])), sha256.Sum256(s.certificate.Raw)
	now := s.Now().Unix()
	const tolerance = 5 * 60 // seconds
	switch {
	case r.URL.RequestURI() != path:
		return 90002
	case !once("client_id", App):
		return 700016
	case err != nil || len(form) != 5 || !once("grant_type", "client_credentials") || !once("scope", cmp.Or(s.Resource, "https://"+s.Host)+"/.default") || !once("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer") ||
		len(form["client_assertion"]) != 1 || len(parts) != 6 || !read(parts[0], &header) || !read(parts[1], &claims) || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded":
		return 900144
	case !maps.Equal(header, map[string]string{"alg": "PS256", "typ": "JWT", "x5t#S256": base64.RawURLEncoding.EncodeToString(thumbprint[:])}),
		rsa.VerifyPSS(key, crypto.SHA256, signed[:], signature, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) != nil,
		claims.Aud != "https://"+SignInHost+path || claims.Iss != App || claims.Sub != App, len(claims.Jti) != 36 || s.used[claims.Jti]:
		return 700027
	case claims.Nbf > now+tolerance || claims.Exp <= now-tolerance || claims.Iat != claims.Nbf || claims.Exp != claims.Nbf+5*60:
		return 700024
	}
	s.used[claims.Jti] = true
	return 0
}

func read(part string, into any) bool {
	text, err := base64.RawURLEncoding.DecodeString(part)
	return err == nil && json.Unmarshal(text, into) == nil
}

// newToken makes one in the form that Graph's have today, but nobody signed it.
func (s *Server) newToken() string {
	if s.Opaque {
		return rand.Text() + rand.Text() + s.Ending
	}
	claims := Object{"aud": "https://" + s.Host, "tid": Directory, "appid": App, "app_displayname": "Made-up relay", "oid": s.ObjectID, "roles": s.Roles, "wids": s.Wids}
	maps.DeleteFunc(claims, func(_ string, v any) bool { return v == nil })
	middle, _ := json.Marshal(claims)
	return base64.RawURLEncoding.EncodeToString([]byte(`{"typ":"JWT","alg":"RS256"}`)) + "." + base64.RawURLEncoding.EncodeToString(middle) + "." + rand.Text() + rand.Text() + s.Ending
}

// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package microsoft signs in to a directory of Microsoft Entra ID with a certificate and reads one service of Microsoft there.
// The relay only reads: one request to sign in, everything else is GET.
package microsoft

import (
	"cmp"
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/besfort-ai/besfort/internal/devicejson"
	"github.com/besfort-ai/besfort/internal/devicetls"
	"github.com/besfort-ai/besfort/internal/guard"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

const (
	// signInHost is the one of Microsoft's global cloud. It stands only here, and no setting changes it.
	signInHost = "login.microsoftonline.com"

	maxAnswer = 1 << 20          // the most the relay reads from the sign-in
	maxForm   = 16 << 10         // the same for its own form, which is about 1 KB
	maxLength = guard.LongestKey // a longer token can't be looked for as a whole in the answers
	// longest is how long the relay keeps a token at most, so it looks at the rights of its app at least that often.
	// It takes a token for ended a bit before its time, which is spare.
	longest = time.Hour
	spare   = time.Minute
	// renewAfter is how old a sign-in is at least when Begin takes a new one in its place.
	renewAfter = time.Minute
	// renewWait is how long a question waits for it at most, because it can go on without.
	renewWait = 5 * time.Second
	// pause is how long the relay waits before it tries a refused sign-in once more. After a second no it doesn't try again.
	pause       = 5 * time.Minute
	longestWait = 24 * time.Hour  // for which the relay doesn't ask when Microsoft says so
	farOff      = 5 * time.Minute // from where on the clock of the relay is wrong
	shortestKey = 2048            // bits
)

// GUID is the form of an ID in Microsoft's portal.
const GUID = `[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}`

// MaxQuery is how many bytes may stand behind the ? of an address.
const MaxQuery = 5 << 10

// Address is one the relay may read: its path behind the Base of the service, and all that may stand behind the ? there.
// Both forms describe the whole text, also without ^ and $.
type Address struct {
	Path, Query *regexp.Regexp
	// Header is one more header that the address needs, in the form of http.CanonicalHeaderKey, and Value what stands in
	// it. No other address goes out with it.
	Header, Value string
}

func (a Address) is(path, query string) bool {
	return a.Path.MatchString(path) && a.Query.MatchString(query)
}

// Service is one API of Microsoft that the relay reads. All of it is fixed in the code, and nothing comes from a config.
// R is what the service knows about the rights of the relay's app.
type Service[R any] struct {
	Kind     string    // is in front of each error, such as entra
	Host     string    // gets the token, and nobody else does
	Resource string    // is what Microsoft calls the service in a sign-in. Empty: https:// and the Host
	Base     string    // is in front of each path, from / to /
	Readable []Address // are the only addresses the relay reads
	// Rights looks into each new token. With an error, the relay doesn't use the token.
	Rights func(ctx context.Context, token string) (R, error)
	// Forbidden is what stands behind "HTTP 403" when Microsoft refuses this path.
	Forbidden func(path string) string
	// Lacks says that a token with these rights is not enough for all that this path can give. It can be nil.
	Lacks func(rights R, path string) bool
	// Fewer says that a token with the rights one is good for less than the other. It can be nil.
	Fewer func(one, than R) bool
}

// whole returns the service with forms that nothing can stand in front of or behind, however they are written. The error
// is for whoever writes a new service.
func (s Service[R]) whole() (Service[R], error) {
	if s.Host == "" || strings.ContainsAny(s.Host, "/?#@") || !strings.HasPrefix(s.Base, "/") || !strings.HasSuffix(s.Base, "/") || s.Rights == nil || s.Forbidden == nil {
		return s, fmt.Errorf("%s: the service needs a host, a base from / to /, Rights and Forbidden", s.Kind)
	}
	s.Readable = slices.Clone(s.Readable)
	for i := range s.Readable {
		a := &s.Readable[i]
		if a.Path == nil || a.Query == nil {
			return s, fmt.Errorf("%s: an address of the service needs a form for its path and one for its query", s.Kind)
		}
		a.Path, a.Query = regexp.MustCompile(`\A(?:`+a.Path.String()+`)\z`), regexp.MustCompile(`\A(?:`+a.Query.String()+`)\z`)
	}
	return s, nil
}

func (s Service[R]) scope() string { return cmp.Or(s.Resource, "https://"+s.Host) + "/.default" }

// The fields of the sign-in besides the ID of the app and the signed text.
const (
	formType      = "application/x-www-form-urlencoded"
	jsonType      = "application/json"
	grantType     = "client_credentials"
	assertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
)

var (
	// ErrNotReadOnly means that something else than the sign-in or reading was about to be sent to Microsoft.
	ErrNotReadOnly = errors.New("only the sign-in and reading a fixed list of addresses are allowed (read-only connector)")
	// ErrIncomplete means that Microsoft sent less than a whole answer.
	ErrIncomplete = errors.New("the answer is not complete")

	guidRE      = regexp.MustCompile(`^` + GUID + `$`)
	assertionRE = regexp.MustCompile(`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`)
	// tokenRE is the form of a bearer token, by RFC 6750. It needs so many letters and digits that the guard looks for it.
	tokenRE = regexp.MustCompile(`^([._~+/-]*[A-Za-z0-9]){16}[A-Za-z0-9._~+/-]*=*$`)
)

// gate refuses every request that is not on the list, before anything is sent.
type gate struct {
	signIn, app       string // the path of the sign-in, and the ID of the app
	host, base, scope string // of the service
	reads             []Address
	next              http.RoundTripper
}

func (g gate) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Body != nil {
		defer r.Body.Close()
	}
	u := r.URL
	if u.Scheme != "https" || u.RawPath != "" || u.Opaque != "" || u.ForceQuery || u.User != nil || r.Host != "" && r.Host != u.Host ||
		len(r.TransferEncoding) > 0 || len(r.Trailer) > 0 || !fixed(r.Header, "Accept", jsonType) { // these change what goes out, too
		return nil, ErrNotReadOnly
	}
	switch {
	case r.Method == http.MethodPost && u.Host == signInHost && u.Path == g.signIn && u.RawQuery == "" && r.Body != nil &&
		len(r.Header) == 2 && fixed(r.Header, "Content-Type", formType):
		read, err := io.ReadAll(io.LimitReader(r.Body, maxForm+1))
		body := string(read)
		if err != nil || !g.form(body) {
			return nil, ErrNotReadOnly
		}
		r = r.Clone(r.Context())
		// GetBody is for Go: it sends the request again when the server had just closed an idle connection.
		r.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(body)), nil }
		r.Body, _ = r.GetBody()
		r.ContentLength = int64(len(body))
		return g.next.RoundTrip(r)
	case r.Method == http.MethodGet && u.Host == g.host && r.Body == nil && len(r.Header["Authorization"]) == 1 &&
		strings.HasPrefix(r.Header["Authorization"][0], "Bearer "):
		path, ok := strings.CutPrefix(u.Path, g.base)
		if ok && len(u.RawQuery) <= MaxQuery && slices.ContainsFunc(g.reads, func(a Address) bool {
			headers := len(r.Header) == 2
			if a.Header != "" {
				headers = len(r.Header) == 3 && fixed(r.Header, a.Header, a.Value)
			}
			return headers && a.is(path, u.RawQuery)
		}) {
			return g.next.RoundTrip(r)
		}
	}
	return nil, ErrNotReadOnly
}

// form reports whether this is the form of the sign-in: each field once, and nothing else.
func (g gate) form(body string) bool {
	f, err := url.ParseQuery(body)
	return err == nil && len(body) <= maxForm && len(f) == 5 && f.Encode() == body && // written in another way, it could mean something else there
		fixed(f, "grant_type", grantType) && fixed(f, "client_id", g.app) && fixed(f, "scope", g.scope) && fixed(f, "client_assertion_type", assertionType) &&
		len(f["client_assertion"]) == 1 && assertionRE.MatchString(f["client_assertion"][0])
}

// fixed reports whether a header or a field is there once, with this value.
func fixed(all map[string][]string, name, value string) bool {
	return slices.Equal(all[name], []string{value})
}

// Config describes one directory.
type Config struct {
	Name string
	// DirectoryID and ApplicationID are the two IDs that Microsoft's portal shows for the app of the relay.
	DirectoryID, ApplicationID string
	// Key signs the sign-in. Certificate is the one that belongs to it, and the app has to know it.
	Key         crypto.Signer
	Certificate *x509.Certificate
	Timeout     time.Duration
	// Lead is only for tests: it leads the connection to a simulation. What the relay may send stays the same.
	Lead func(*http.Transport)
	// Now is only for tests, too: it is the clock. Without it, the client takes the one of this computer.
	Now func() time.Time
}

// Client reads one service of Microsoft for one directory. It has a session of its own.
type Client[R any] struct {
	service              Service[R]
	name, directory, app string
	key                  crypto.Signer
	certificate          *x509.Certificate
	http                 *http.Client
	unusable             error // why nothing can be asked
	now                  func() time.Time
	seen                 atomic.Pointer[R]          // the rights of the last token
	short                atomic.Pointer[Session[R]] // the last session that was not enough for a question, see Short

	turn    chan struct{} // whoever holds it may use what follows
	session *Session[R]
	failure error // how the last sign-in went wrong. Who asks before retry gets it, too
	retry   time.Time
	refused int       // sign-ins that Microsoft has refused, one after the other
	renew   time.Time // before it, Begin doesn't try again
}

// Session is what a sign-in gave. Nobody changes it. The token is only here in memory, never in a file, a log or an answer.
type Session[R any] struct {
	At     time.Time // when the relay signed in
	Rights R         // as the service read them in the token
	token  string
	ends   time.Time
	off    time.Duration // see reply
}

// String keeps the token out of a text that somebody makes of the whole session by mistake.
func (s *Session[R]) String() string { return "a session" }

// WrongClock says how wrong the clock of the relay's computer is. It is empty when the difference is small.
func (s *Session[R]) WrongClock() string {
	if s.off == 0 {
		return ""
	}
	return wrongClock(s.off)
}

// Unusable is a directory that can't be asked, for example because its key is missing. It stays in the list of
// devices, and every question to it ends with this error.
func Unusable[R any](service Service[R], cfg Config, why error) *Client[R] {
	return &Client[R]{service: service, name: cfg.Name, directory: strings.ToLower(guidRE.FindString(cfg.DirectoryID)), unusable: why}
}

// Directory is the ID of the directory. It is empty when the config has none.
func (c *Client[R]) Directory() string { return c.directory }

// Why says why the directory can't be asked. It is nil when it can be.
func (c *Client[R]) Why() error { return c.unusable }

// Now is the time on the clock of the client.
func (c *Client[R]) Now() time.Time { return c.now() }

// Seen are the rights that the last token gave, or nothing before the first one.
func (c *Client[R]) Seen() (last R) {
	if seen := c.seen.Load(); seen != nil {
		last = *seen
	}
	return last
}

// CheckIDs says when an ID doesn't have the form of one.
func (s Service[R]) CheckIDs(c Config) error {
	if guidRE.MatchString(c.DirectoryID) && guidRE.MatchString(c.ApplicationID) {
		return nil
	}
	return fmt.Errorf("%s %s: the directory ID and the application ID must be the ones that Microsoft's portal shows, 32 digits and letters from a to f with four dashes. A name such as office.example doesn't work", s.Kind, c.Name)
}

// NewClient checks the config and builds a client. It does not contact Microsoft.
func NewClient[R any](service Service[R], cfg Config) (*Client[R], error) {
	service, err := service.whole()
	if err != nil {
		return nil, err
	}
	if cfg.Name == "" {
		return nil, fmt.Errorf("%s: device needs a name", service.Kind)
	}
	if err := service.CheckIDs(cfg); err != nil {
		return nil, err
	}
	wrong := func(text string) (*Client[R], error) {
		return nil, fmt.Errorf("%s %s: %s", service.Kind, cfg.Name, text)
	}
	if key, ok := cfg.Key.(*rsa.PrivateKey); cfg.Key == nil || ok && key == nil || cfg.Certificate == nil {
		return wrong("it needs a key and its certificate")
	}
	key, ok := cfg.Key.Public().(*rsa.PublicKey)
	if !ok || key.N.BitLen() < shortestKey {
		return wrong(fmt.Sprintf("the key must be an RSA key with at least %d bits", shortestKey))
	}
	if !key.Equal(cfg.Certificate.PublicKey) {
		return wrong("the certificate doesn't belong to the key. Both have to come from the same run of besfort entra-key, so look at credential and certificate_file")
	}
	check, err := devicetls.Config("", "") // these are public addresses, so the authorities of this computer decide
	if err != nil {
		return wrong(err.Error())
	}
	cfg.Timeout = cmp.Or(cfg.Timeout, 20*time.Second)
	c := &Client[R]{
		service: service, name: cfg.Name, directory: strings.ToLower(cfg.DirectoryID), app: strings.ToLower(cfg.ApplicationID),
		key: cfg.Key, certificate: cfg.Certificate, now: time.Now, turn: make(chan struct{}, 1),
	}
	if cfg.Now != nil {
		c.now = cfg.Now
	}
	way := &http.Transport{
		Proxy:               nil, // the token goes to Microsoft and to nobody else
		DialContext:         devicetls.Dial(cfg.Timeout),
		TLSClientConfig:     check,
		TLSHandshakeTimeout: 10 * time.Second,
		MaxIdleConns:        4,
		IdleConnTimeout:     60 * time.Second,
		ForceAttemptHTTP2:   true,
	}
	if cfg.Lead != nil {
		cfg.Lead(way)
	}
	c.http = &http.Client{
		Timeout:       cfg.Timeout,
		Transport:     gate{signIn: c.signInPath(), app: c.app, host: service.Host, base: service.Base, scope: service.scope(), reads: service.Readable, next: way},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return c, nil
}

// Transport is the way of every request of this client. The gate stands in front, so it refuses all that is not on the
// list, and it adds no token.
func (c *Client[R]) Transport() http.RoundTripper { return c.http.Transport }

func (c *Client[R]) signInPath() string { return "/" + c.directory + "/oauth2/v2.0/token" }

// warnBefore is how long before its end the relay warns about the certificate.
const warnBefore = 30 * 24 * time.Hour

// End is when the certificate of the relay ends, with a note from 30 days before.
func (c *Client[R]) End() sdk.End {
	out := sdk.End{Day: c.CertificateEnds().UTC().Format(time.DateOnly)}
	switch left := c.CertificateEnds().Sub(c.Now()); {
	case left < 0:
		out.Note = fmt.Sprintf("The certificate of the relay ended on %s. The relay can't sign in any more, so it needs a new one.", out.Day)
	case left <= warnBefore:
		out.Note = fmt.Sprintf("The certificate of the relay ends on %s, in %d days. After that the relay can't sign in, so it needs a new one before.", out.Day, int(left/(24*time.Hour)))
	}
	return out
}

// CertificateEnds is when Microsoft no longer takes the certificate of the relay. It is zero when there is none.
func (c *Client[R]) CertificateEnds() time.Time {
	if c.certificate == nil {
		return time.Time{}
	}
	return c.certificate.NotAfter
}

// SignedIn returns a session. It signs in when there is none, when it has ended, or when Microsoft no longer takes the
// token of old. Many calls at once wait for one sign-in, and share its error.
func (c *Client[R]) SignedIn(ctx context.Context, old *Session[R]) (*Session[R], error) {
	if c.unusable != nil {
		return nil, c.unusable
	}
	asked := c.now()
	select {
	case c.turn <- struct{}{}:
		defer func() { <-c.turn }()
	case <-ctx.Done():
		return nil, c.Failed("sign-in", c.connection(ctx.Err(), signInHost))
	}
	if c.session != nil && c.session != old && c.now().Before(c.session.ends) {
		return c.session, nil
	}
	if c.failure != nil && (c.refused > 1 || asked.Before(c.retry)) {
		return nil, c.failure
	}
	c.session, c.failure = nil, nil
	s, again, err := c.signIn(ctx)
	if err != nil {
		err = c.Failed("sign-in", err)
		if ctx.Err() == nil || again.after > 0 { // or only this call was stopped
			c.failure, c.retry = err, c.now().Add(again.after)
		}
		if again.once {
			c.refused++
		}
		return nil, err
	}
	c.session = s
	return s, nil
}

// Short says that a right was missing with this session. Somebody can have given it since the sign-in, and the kept
// token doesn't have it. The question goes on as it is, and the next one begins with a new sign-in.
func (c *Client[R]) Short(s *Session[R]) { c.short.Store(s) }

// Begin is for the beginning of each question. When the kept session was not enough for an earlier one, it signs in anew. That
// happens at most once a minute, because the right can be missing for good. When it goes wrong, or the new session is good for
// less, the kept one stays.
func (c *Client[R]) Begin(ctx context.Context) {
	if c.unusable != nil || c.short.Load() == nil {
		return
	}
	select {
	case c.turn <- struct{}{}:
		defer func() { <-c.turn }()
	case <-ctx.Done():
		return
	}
	now := c.now()
	if c.session == nil || c.session != c.short.Load() || !now.Before(c.session.ends) || now.Sub(c.session.At) < renewAfter || now.Before(c.renew) {
		return
	}
	limited, stop := context.WithTimeout(ctx, renewWait)
	defer stop()
	s, again, err := c.signIn(limited)
	switch {
	case err == nil && c.service.Fewer != nil && c.service.Fewer(s.Rights, c.session.Rights):
		c.renew = c.now().Add(renewAfter)
		c.seen.Store(&c.session.Rights)
		guard.OwnToken(c.owner()+" token", c.session.token) // the guard keeps only the last two
	case err == nil:
		c.session, c.failure = s, nil
	case again.unfit:
		c.session = nil // with these rights, the app is not one that the relay uses. The old token belongs to the same app
		fallthrough
	default:
		c.renew = c.now().Add(max(renewAfter, again.after))
		if again.after > 0 { // how long to wait counts for the next sign-in of any kind, but it doesn't count as a refused one
			c.failure, c.retry = c.Failed("sign-in", err), c.now().Add(again.after)
		}
	}
}

// again says when a sign-in that went wrong may be tried once more.
type again struct {
	after time.Duration
	once  bool // Microsoft refused it. The key can't change while the relay runs, and many tries can look like an attack
	unfit bool // there is a new token, and the relay doesn't use it, for example because it has too many rights
}

// owner is under what the guard keeps the tokens of this client. Another service can have a directory of the same name, and
// the guard knows only the last two tokens of each owner.
func (c *Client[R]) owner() string { return c.service.Kind + " " + c.name }

func (c *Client[R]) signIn(ctx context.Context) (s *Session[R], next again, err error) {
	began := c.now()
	signed, err := c.assertion(began)
	if err != nil {
		return nil, next, err
	}
	guard.OwnToken(c.owner()+" sign-in", signed) // for five minutes, somebody could sign in with it
	form := url.Values{"grant_type": {grantType}, "client_id": {c.app}, "scope": {c.service.scope()}, "client_assertion_type": {assertionType}, "client_assertion": {signed}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+signInHost+c.signInPath(), strings.NewReader(form.Encode()))
	if err != nil {
		return nil, next, err
	}
	req.Header.Set("Content-Type", formType)
	var answer struct {
		Token string `json:"access_token"`
		Type  string `json:"token_type"`
		Lasts int    `json:"expires_in"`
	}
	res, err := c.send(req, maxAnswer, &answer)
	defer func() {
		if err != nil && res.off != 0 { // that can be the reason
			err = fmt.Errorf("%w. %s", err, wrongClock(res.off))
		}
	}()
	switch {
	case err != nil:
		return nil, next, err
	case res.status != http.StatusOK:
		text, next := refusal(ctx, res, c.now())
		return nil, next, errors.New(text)
	case !tokenRE.MatchString(answer.Token) || !strings.EqualFold(answer.Type, "Bearer") || answer.Lasts <= 0:
		return nil, next, fmt.Errorf("%w: it has no token", ErrIncomplete)
	}
	guard.OwnToken(c.owner()+" token", answer.Token) // so that it never gets into an answer, an error or the audit file
	c.refused = 0
	may, err := c.service.Rights(ctx, answer.Token)
	if err == nil && len(answer.Token) > maxLength {
		err = fmt.Errorf("the token is longer than %d KB. An app that has only the permissions the relay needs gets a shorter one", maxLength>>10)
	}
	if err != nil { // Microsoft didn't refuse anything, so the relay may look again and again whether somebody repaired it
		return nil, again{after: pause, unfit: ctx.Err() == nil}, err
	}
	c.seen.Store(&may)
	lasts := time.Duration(min(answer.Lasts, int(longest/time.Second))) * time.Second
	return &Session[R]{At: began, Rights: may, token: answer.Token, ends: began.Add(lasts - min(spare, lasts/2)), off: res.off}, next, nil
}

// Get reads one address of the service and returns how much it read, also with an error, and with which session the answer
// came. Errors never quote Microsoft.
func (c *Client[R]) Get(ctx context.Context, path string, query url.Values, most int, into any) (int, *Session[R], error) {
	var s *Session[R]
	read := 0
	for again := false; ; again = true {
		var err error
		if s, err = c.SignedIn(ctx, s); err != nil {
			return read, nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, (&url.URL{Scheme: "https", Host: c.service.Host, Path: c.service.Base + path, RawQuery: query.Encode()}).String(), nil)
		if err != nil {
			return read, nil, err
		}
		req.Header.Set("Authorization", "Bearer "+s.token)
		for _, a := range c.service.Readable {
			if a.Header != "" && a.is(path, req.URL.RawQuery) {
				req.Header.Set(a.Header, a.Value)
			}
		}
		res, err := c.send(req, most, into)
		read += res.size
		if err == nil && (res.status == http.StatusForbidden || res.status == http.StatusOK && c.service.Lacks != nil && c.service.Lacks(s.Rights, path)) {
			c.Short(s)
		}
		switch {
		case err != nil:
		case res.status == http.StatusOK:
			return read, s, nil
		case res.status == http.StatusUnauthorized && !again: // Microsoft can end a token before its time
			continue
		case res.status == http.StatusForbidden:
			err = SaysNo{res.status, fmt.Sprintf("HTTP %d", res.status) + c.service.Forbidden(path)}
		default:
			err = SaysNo{res.status, hint(res, c.now())}
		}
		return read, nil, c.Failed("GET "+c.service.Base+path, err)
	}
}

// SaysNo is an answer of the service that isn't 200.
type SaysNo struct {
	Status int
	text   string
}

func (e SaysNo) Error() string { return e.text }

// reply is what the relay needs of an answer besides its content.
type reply struct {
	status, size int
	body         []byte        // only of an answer that isn't 200
	wait         time.Duration // how long Microsoft wants the relay to wait. 0 when it doesn't say
	off          time.Duration // Microsoft's clock is so far ahead of the relay's. 0 when the difference is small
}

// send sends one request and reads the answer, but not more than most bytes. The status is 0 when there is none.
func (c *Client[R]) send(req *http.Request, most int, into any) (reply, error) {
	req.Header.Set("Accept", jsonType)
	res, err := c.http.Do(req) //nolint:gosec // the gate refuses every address that is not on the list
	if err != nil {
		return reply{}, c.connection(err, req.URL.Host)
	}
	defer res.Body.Close()
	r := reply{status: res.StatusCode}
	if at, err := http.ParseTime(res.Header.Get("Date")); err == nil {
		if off := at.Sub(c.now()); off.Abs() > farOff {
			r.off = off
		}
	}
	if n, err := strconv.Atoi(res.Header.Get("Retry-After")); err == nil && n > 0 && n <= int(longestWait/time.Second) {
		r.wait = time.Duration(n) * time.Second
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, int64(most)+1))
	r.size = len(body)
	switch {
	case r.status != http.StatusOK:
		if err == nil && len(body) <= most {
			r.body = body
		}
		return r, nil
	case err != nil:
		return r, fmt.Errorf("%w: %w", ErrIncomplete, c.connection(err, req.URL.Host))
	case len(body) > most:
		return r, fmt.Errorf("%w: it is larger than %d MB, %s", ErrIncomplete, most>>20, devicejson.TheMost)
	}
	switch err := devicejson.Read(req.Context(), body, into); {
	case errors.Is(err, devicejson.ErrForm):
		return r, fmt.Errorf("%w or not in the form Microsoft uses", ErrIncomplete)
	case err != nil:
		return r, fmt.Errorf("it can't be read: %w", err)
	}
	return r, nil
}

// Failed puts in front of an error where it comes from: the service, the directory and what the relay wanted there.
func (c *Client[R]) Failed(what string, err error) error {
	return fmt.Errorf("%s %s: %s: %w", c.service.Kind, c.name, what, err)
}

// connection says why there is no answer. The texts of the other devices speak of settings that this one doesn't have.
func (c *Client[R]) connection(err error, host string) error {
	var certificate *tls.CertificateVerificationError
	var lookup *net.DNSError
	var slow net.Error
	switch {
	case errors.Is(err, context.Canceled): // somebody stopped it, and nothing is wrong
		return context.Canceled
	case errors.Is(err, ErrNotReadOnly):
		return fmt.Errorf("%s: %w", c.service.Kind, ErrNotReadOnly)
	case errors.As(err, &certificate):
		if old, _ := devicetls.OutOfDate(certificate, time.Now()); old != "" {
			return fmt.Errorf("the certificate that came from %s %s. If the clock is wrong, set it", host, old)
		}
		return fmt.Errorf("the certificate that came from %s is not Microsoft's, or the relay's computer doesn't trust it. A firewall that looks into encrypted connections can be the reason: let it leave out this address", host)
	case errors.As(err, &lookup):
		return fmt.Errorf("the relay's computer could not find out where %s is; check its name server and its way to the internet", host)
	case errors.As(err, &slow) && slow.Timeout():
		return fmt.Errorf("%s did not answer in time; try again, and if it happens again, check the way to the internet", host)
	}
	return fmt.Errorf("the relay can't reach %s, or the connection broke off. It needs a direct way there, port 443, without a proxy", host)
}

func wrongClock(off time.Duration) string {
	way := map[bool]string{true: "behind", false: "ahead of"}[off > 0]
	return fmt.Sprintf("The clock of the relay's computer is %d minutes %s Microsoft's, so set it right", int(off.Abs().Round(time.Minute)/time.Minute), way)
}

const startAgain = "; then start the relay again if it is running. By itself it tries a refused sign-in at most once more, after 5 minutes"

// codes are the numbers of Microsoft for which there is more to say than that the sign-in was refused.
var codes = map[string]string{
	"AADSTS90002":   "Microsoft knows no directory with this ID; check the directory ID. The relay asks only Microsoft's global cloud, not the ones for China or the US government",
	"AADSTS700016":  "the directory has no app with this ID; check the application ID and the directory ID, and whether an administrator has given consent there",
	"AADSTS700027":  "Microsoft doesn't take the certificate; check whether the certificate of the relay is in the list of the app in Microsoft's portal",
	"AADSTS7000112": "the app of the relay is switched off in the directory; an administrator can switch it on in Microsoft's portal, under Enterprise applications",
	"AADSTS53003":   "a rule of the directory for Conditional Access blocks the app of the relay; ask whoever looks after these rules",
	"AADSTS700024":  "for Microsoft, the signed text of the relay is too old or from the future; check the clock of the relay's computer",
}

var codeRE = regexp.MustCompile(`^AADSTS[0-9]{4,7}$`)

// refusal says why there is no token, and when the relay may try again. It takes nothing but a number from Microsoft.
func refusal(ctx context.Context, r reply, now time.Time) (string, again) {
	if r.status != http.StatusBadRequest && r.status != http.StatusUnauthorized && r.status != http.StatusForbidden {
		return hint(r, now), again{after: r.wait}
	}
	var all map[string]json.RawMessage
	var numbers []json.Number
	var text, kind string
	_ = devicejson.Read(ctx, r.body, &all) // what isn't there or has another form stays empty
	_ = json.Unmarshal(all["error_codes"], &numbers)
	_ = json.Unmarshal(all["error_description"], &text)
	_ = json.Unmarshal(all["error"], &kind)
	if kind == "temporarily_unavailable" {
		return fmt.Sprintf("HTTP %d: Microsoft is too busy for the sign-in; try again", r.status), again{after: r.wait}
	}
	first, _, _ := strings.Cut(text, ":")
	found, unknown := []string{}, ""
	for _, number := range numbers {
		found = append(found, "AADSTS"+number.String())
	}
	for _, code := range append(found, first) {
		switch {
		case codes[code] != "":
			return fmt.Sprintf("HTTP %d, %s: %s%s", r.status, code, codes[code], startAgain), again{after: pause, once: true}
		case unknown == "" && codeRE.MatchString(code):
			unknown = ", " + code
		}
	}
	return fmt.Sprintf("HTTP %d%s: the sign-in was refused; check the directory ID, the application ID and the certificate of the app%s", r.status, unknown, startAgain), again{after: pause, once: true}
}

// hint says what to do about an answer that isn't 200. For HTTP 403, the service does.
func hint(r reply, now time.Time) string {
	text := fmt.Sprintf("HTTP %d", r.status)
	switch {
	case (r.status == http.StatusTooManyRequests || r.status == http.StatusServiceUnavailable) && r.wait > 0:
		return text + fmt.Sprintf(": Microsoft is busy and wants no question for %d seconds, until %s", int(r.wait/time.Second), now.Add(r.wait).UTC().Format("2006-01-02 15:04:05 UTC"))
	case r.status == http.StatusTooManyRequests:
		return text + ": Microsoft is busy; try again in a few minutes"
	case r.status == http.StatusUnauthorized:
		return text + ": Microsoft no longer takes the token of the sign-in, although it had just given it. Look at the app of the relay in Microsoft's portal"
	case r.status >= 300 && r.status < 400:
		return text + ": the answer sends the relay to another address, and it never goes there. Something between the relay and Microsoft can be the reason, such as a page to sign in to the network"
	case r.status >= 500:
		return text + ": Microsoft has a problem of its own; try again"
	}
	return text
}

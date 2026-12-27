// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package entra signs in to a directory of Microsoft Entra ID with a certificate and reads it through Microsoft Graph.
// The relay only reads: one request to sign in, everything else is GET.
package entra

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

	"github.com/besfort-ai/relay/internal/devicejson"
	"github.com/besfort-ai/relay/internal/devicetls"
	"github.com/besfort-ai/relay/internal/guard"
	"github.com/besfort-ai/relay/pkg/sdk"
)

const (
	// The two hosts of Microsoft's global cloud. They stand only here, and no setting changes them.
	signInHost = "login.microsoftonline.com"
	readHost   = "graph.microsoft.com"
	base       = "/v1.0/"

	maxAnswer = 1 << 20          // the most the relay reads from the sign-in
	maxForm   = 16 << 10         // the same for its own form, which is about 1 KB
	maxLength = guard.LongestKey // a longer token can't be looked for as a whole in the answers
	// longest is how long the relay keeps a token at most, so it looks at the rights of its app at least that often.
	// It takes a token for ended a bit before its time, which is spare.
	longest = time.Hour
	spare   = time.Minute
	// pause is how long the relay waits before it tries a refused sign-in once more. After a second no it doesn't try again.
	pause       = 5 * time.Minute
	longestWait = 24 * time.Hour  // for which the relay doesn't ask when Microsoft says so
	farOff      = 5 * time.Minute // from where on the clock of the relay is wrong
	shortestKey = 2048            // bits
)

// address is one the relay may read: its path behind /v1.0/, and all that may stand behind the ? there. Both forms
// describe the whole text, from ^ to $. eventual: it needs the header of that name, see eventualHeader.
type address struct {
	path, query *regexp.Regexp
	eventual    bool
}

// readable are the only addresses the relay reads: the users, the groups, who is in one group itself, the admin roles,
// who has one, and who may switch one on.
var readable = []address{
	{regexp.MustCompile(`^users$`), regexp.MustCompile(`^%24select=id%2CdisplayName%2CuserPrincipalName%2CaccountEnabled%2CuserType%2CcreatedDateTime%2ClastPasswordChangeDateTime%2ConPremisesSyncEnabled%2CexternalUserState` + nextPage + `&%24top=999$`), false},
	{regexp.MustCompile(`^groups$`), regexp.MustCompile(`^%24select=id%2CdisplayName%2Cdescription%2CgroupTypes%2CsecurityEnabled%2CmailEnabled%2CisAssignableToRole%2Cvisibility%2ConPremisesSyncEnabled` + nextPage + `&%24top=999$`), false},
	{regexp.MustCompile(`^groups/` + guid + `/members$`), regexp.MustCompile(`^%24count=true&%24select=id%2CdisplayName%2CuserPrincipalName%2CaccountEnabled%2CuserType` + nextPage + `&%24top=999$`), true},
	{regexp.MustCompile(`^roleManagement/directory/roleDefinitions$`), regexp.MustCompile(`^(?:` + place + `)?$`), false},
	{regexp.MustCompile(`^roleManagement/directory/(?:roleAssignments|roleEligibilityScheduleInstances)$`), regexp.MustCompile(`^%24expand=principal` + nextPage + `$`), false},
}

const (
	guid = `[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}`
	// place is where the next page of a list begins. It is a text from Microsoft, see pageRE.
	place    = `%24skiptoken=(?:[0-9A-Za-z._~-]|%2[1789ABCF]|%3[ABD])+`
	nextPage = `(?:&` + place + `)?`
	maxQuery = 5 << 10 // bytes behind the ?

	// Microsoft's guide says that the list of members takes a query only with this header and $count, also for each next
	// page. The answer can then be some moments behind a change.
	eventualHeader, eventual = "Consistencylevel", "eventual"
)

// The fields of the sign-in besides the ID of the app and the signed text.
const (
	formType      = "application/x-www-form-urlencoded"
	jsonType      = "application/json"
	grantType     = "client_credentials"
	scope         = "https://" + readHost + "/.default"
	assertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
)

var (
	// ErrNotReadOnly means that something else than the sign-in or reading was about to be sent to Microsoft.
	ErrNotReadOnly = errors.New("entra: only the sign-in and reading a fixed list of addresses are allowed (read-only connector)")
	// ErrIncomplete means that Microsoft sent less than a whole answer.
	ErrIncomplete = errors.New("the answer is not complete")

	guidRE      = regexp.MustCompile(`^` + guid + `$`)
	assertionRE = regexp.MustCompile(`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`)
	// tokenRE is the form of a bearer token, by RFC 6750. It needs so many letters and digits that the guard looks for it.
	tokenRE = regexp.MustCompile(`^([._~+/-]*[A-Za-z0-9]){16}[A-Za-z0-9._~+/-]*=*$`)
)

// gate refuses every request that is not on the list, before anything is sent.
type gate struct {
	signIn, app string // the path of the sign-in, and the ID of the app
	reads       []address
	next        http.RoundTripper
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
	case r.Method == http.MethodGet && u.Host == readHost && r.Body == nil && len(r.Header["Authorization"]) == 1 &&
		strings.HasPrefix(r.Header["Authorization"][0], "Bearer "):
		path, ok := strings.CutPrefix(u.Path, base)
		if ok && len(u.RawQuery) <= maxQuery && slices.ContainsFunc(g.reads, func(a address) bool {
			headers := len(r.Header) == 2
			if a.eventual {
				headers = len(r.Header) == 3 && fixed(r.Header, eventualHeader, eventual)
			}
			return headers && a.path.MatchString(path) && a.query.MatchString(u.RawQuery)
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
		fixed(f, "grant_type", grantType) && fixed(f, "client_id", g.app) && fixed(f, "scope", scope) && fixed(f, "client_assertion_type", assertionType) &&
		len(f["client_assertion"]) == 1 && assertionRE.MatchString(f["client_assertion"][0])
}

// fixed reports whether a header or a field is there once, with this value.
func fixed(all map[string][]string, name, value string) bool {
	return slices.Equal(all[name], []string{value})
}

// DeviceConfig describes one directory.
type DeviceConfig struct {
	Name string
	// DirectoryID and ApplicationID are the two IDs that Microsoft's portal shows for the app of the relay.
	DirectoryID, ApplicationID string
	// Key signs the sign-in. Certificate is the one that belongs to it, and the app has to know it.
	Key         crypto.Signer
	Certificate *x509.Certificate
	Timeout     time.Duration
	// Hide keeps users, e-mail addresses and public IP addresses in the relay.
	Hide bool
	// Lead is only for tests: it leads the connection to a simulation. What the relay may send stays the same.
	Lead func(*http.Transport)
}

func (cfg DeviceConfig) hide() *sdk.Hide {
	if cfg.Hide {
		// A description of a group can name anybody.
		return &sdk.Hide{Users: []string{"display_name", "sign_in_name"}, Comments: []string{"description"}}
	}
	return nil
}

// Client talks to Microsoft about one directory.
type Client struct {
	name, directory, app string
	key                  crypto.Signer
	certificate          *x509.Certificate
	hide                 *sdk.Hide // nil when everything may leave the relay
	http                 *http.Client
	unusable             error // why nothing can be asked
	now                  func() time.Time
	seen                 atomic.Pointer[rights] // of the last token

	turn    chan struct{} // whoever holds it may use what follows
	session *session
	failure error // how the last sign-in went wrong. Who asks before retry gets it, too
	retry   time.Time
	refused int // sign-ins that Microsoft has refused, one after the other
}

// session is what a sign-in gave. Nobody changes it. The token is only here in memory, never in a file, a log or an answer.
type session struct {
	token    string
	at, ends time.Time
	rights   *rights
	off      time.Duration // see reply
}

// Unusable is a directory that can't be asked, for example because its key is missing. It stays in the list of
// devices, and every question to it ends with this error.
func Unusable(cfg DeviceConfig, why error) *Client {
	return &Client{name: cfg.Name, directory: strings.ToLower(guidRE.FindString(cfg.DirectoryID)), hide: cfg.hide(), unusable: why}
}

// CheckIDs says when an ID doesn't have the form of one.
func (c DeviceConfig) CheckIDs() error {
	if guidRE.MatchString(c.DirectoryID) && guidRE.MatchString(c.ApplicationID) {
		return nil
	}
	return fmt.Errorf("entra %s: the directory ID and the application ID must be the ones that Microsoft's portal shows, 32 digits and letters from a to f with four dashes. A name such as office.example doesn't work", c.Name)
}

// NewClient checks the config and builds a client. It does not contact Microsoft.
func NewClient(cfg DeviceConfig) (*Client, error) {
	if cfg.Name == "" {
		return nil, errors.New("entra: device needs a name")
	}
	if err := cfg.CheckIDs(); err != nil {
		return nil, err
	}
	wrong := func(text string) (*Client, error) { return nil, fmt.Errorf("entra %s: %s", cfg.Name, text) }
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
	c := &Client{
		name: cfg.Name, directory: strings.ToLower(cfg.DirectoryID), app: strings.ToLower(cfg.ApplicationID),
		key: cfg.Key, certificate: cfg.Certificate, hide: cfg.hide(), now: time.Now, turn: make(chan struct{}, 1),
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
		Transport:     gate{signIn: c.signInPath(), app: c.app, reads: readable, next: way},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return c, nil
}

func (c *Client) signInPath() string { return "/" + c.directory + "/oauth2/v2.0/token" }

// CertificateEnds is when Microsoft no longer takes the certificate of the relay. It is zero when there is none.
func (c *Client) CertificateEnds() time.Time {
	if c.certificate == nil {
		return time.Time{}
	}
	return c.certificate.NotAfter
}

// signedIn returns a session. It signs in when there is none, when it has ended, or when Microsoft no longer takes the
// token of old. Many calls at once wait for one sign-in, and share its error.
func (c *Client) signedIn(ctx context.Context, old *session) (*session, error) {
	asked := c.now()
	select {
	case c.turn <- struct{}{}:
		defer func() { <-c.turn }()
	case <-ctx.Done():
		return nil, c.failed("sign-in", connection(ctx.Err(), signInHost))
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
		err = c.failed("sign-in", err)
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

// again says when a sign-in that went wrong may be tried once more.
type again struct {
	after time.Duration
	once  bool // Microsoft refused it. The key can't change while the relay runs, and many tries can look like an attack
}

func (c *Client) signIn(ctx context.Context) (s *session, next again, err error) {
	began := c.now()
	signed, err := c.assertion(began)
	if err != nil {
		return nil, next, err
	}
	guard.OwnToken(c.name+" sign-in", signed) // for five minutes, somebody could sign in with it
	form := url.Values{"grant_type": {grantType}, "client_id": {c.app}, "scope": {scope}, "client_assertion_type": {assertionType}, "client_assertion": {signed}}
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
	guard.OwnToken(c.name+" token", answer.Token) // so that it never gets into an answer, an error or the audit file
	c.refused = 0
	may, err := readRights(ctx, answer.Token)
	if err == nil && len(answer.Token) > maxLength {
		err = fmt.Errorf("the token is longer than %d KB. An app that has only the permissions the relay needs gets a shorter one", maxLength>>10)
	}
	if err != nil { // Microsoft didn't refuse anything, so the relay may look again and again whether somebody repaired it
		return nil, again{after: pause}, err
	}
	c.seen.Store(may)
	lasts := time.Duration(min(answer.Lasts, int(longest/time.Second))) * time.Second
	return &session{token: answer.Token, at: began, ends: began.Add(lasts - min(spare, lasts/2)), rights: may, off: res.off}, next, nil
}

// get reads one address of Microsoft Graph and returns how large the answer was, and with which session it came. Errors
// never quote Microsoft.
func (c *Client) get(ctx context.Context, path string, query url.Values, most int, into any) (int, *session, error) {
	var s *session
	for again := false; ; again = true {
		var err error
		if s, err = c.signedIn(ctx, s); err != nil {
			return 0, nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, (&url.URL{Scheme: "https", Host: readHost, Path: base + path, RawQuery: query.Encode()}).String(), nil)
		if err != nil {
			return 0, nil, err
		}
		req.Header.Set("Authorization", "Bearer "+s.token)
		if query.Has(countField) {
			req.Header.Set(eventualHeader, eventual)
		}
		res, err := c.send(req, most, into)
		switch {
		case err != nil:
		case res.status == http.StatusOK:
			return res.size, s, nil
		case res.status == http.StatusUnauthorized && !again: // Microsoft can end a token before its time
			continue
		case res.status == http.StatusForbidden:
			err = saysNo{res.status, hint(res, c.now()) + needs(path)}
		default:
			err = saysNo{res.status, hint(res, c.now())}
		}
		return 0, nil, c.failed("GET "+base+path, err)
	}
}

// saysNo is an answer of Microsoft Graph that isn't 200.
type saysNo struct {
	status int
	text   string
}

func (e saysNo) Error() string { return e.text }

// refused is the code with which Microsoft refuses a list, and 0 for every other error. Another try can help against
// those, so they are never such an answer.
func refused(err error) int {
	var no saysNo
	if errors.As(err, &no) && no.status >= 400 && no.status < 500 && no.status != http.StatusUnauthorized && no.status != http.StatusRequestTimeout && no.status != http.StatusTooManyRequests {
		return no.status
	}
	return 0
}

// needs says which permission is behind the answer to an address.
func needs(path string) string {
	switch {
	case path == usersPath:
		return ". The users need the permission User.Read.All"
	case path == groupsPath:
		return ". The groups need the permission GroupMember.Read.All"
	case strings.HasPrefix(path, groupsPath+"/"):
		return ". The members of a group need the permission GroupMember.Read.All. Maybe Microsoft also says no when a group hides its members"
	case strings.HasPrefix(path, rolesPath):
		return ". The admin roles need the permission RoleManagement.Read.Directory"
	}
	return ""
}

// reply is what the relay needs of an answer besides its content.
type reply struct {
	status, size int
	body         []byte        // only of an answer that isn't 200
	wait         time.Duration // how long Microsoft wants the relay to wait. 0 when it doesn't say
	off          time.Duration // Microsoft's clock is so far ahead of the relay's. 0 when the difference is small
}

// send sends one request and reads the answer, but not more than most bytes. The status is 0 when there is none.
func (c *Client) send(req *http.Request, most int, into any) (reply, error) {
	req.Header.Set("Accept", jsonType)
	res, err := c.http.Do(req)
	if err != nil {
		return reply{}, connection(err, req.URL.Host)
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
	switch {
	case r.status != http.StatusOK:
		if err == nil && len(body) <= most {
			r.body = body
		}
		return r, nil
	case err != nil:
		return r, fmt.Errorf("%w: %w", ErrIncomplete, connection(err, req.URL.Host))
	case len(body) > most:
		return r, fmt.Errorf("%w: it is larger than %d MB, %s", ErrIncomplete, most>>20, devicejson.TheMost)
	}
	r.size = len(body)
	switch err := devicejson.Read(req.Context(), body, into); {
	case errors.Is(err, devicejson.ErrForm):
		return r, fmt.Errorf("%w or not in the form Microsoft uses", ErrIncomplete)
	case err != nil:
		return r, fmt.Errorf("it can't be read: %w", err)
	}
	return r, nil
}

func (c *Client) failed(what string, err error) error {
	return fmt.Errorf("entra %s: %s: %w", c.name, what, err)
}

// connection says why there is no answer. The texts of the other devices speak of settings that this one doesn't have.
func connection(err error, host string) error {
	var certificate *tls.CertificateVerificationError
	var lookup *net.DNSError
	var slow net.Error
	switch {
	case errors.Is(err, context.Canceled): // somebody stopped it, and nothing is wrong
		return context.Canceled
	case errors.Is(err, ErrNotReadOnly):
		return ErrNotReadOnly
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
			return fmt.Sprintf("HTTP %d, %s: %s%s", r.status, code, codes[code], startAgain), again{pause, true}
		case unknown == "" && codeRE.MatchString(code):
			unknown = ", " + code
		}
	}
	return fmt.Sprintf("HTTP %d%s: the sign-in was refused; check the directory ID, the application ID and the certificate of the app%s", r.status, unknown, startAgain), again{pause, true}
}

// hint says what to do about an answer that isn't 200.
func hint(r reply, now time.Time) string {
	text := fmt.Sprintf("HTTP %d", r.status)
	switch {
	case (r.status == http.StatusTooManyRequests || r.status == http.StatusServiceUnavailable) && r.wait > 0:
		return text + fmt.Sprintf(": Microsoft is busy and wants no question for %d seconds, until %s", int(r.wait/time.Second), now.Add(r.wait).UTC().Format("2006-01-02 15:04:05 UTC"))
	case r.status == http.StatusTooManyRequests:
		return text + ": Microsoft is busy; try again in a few minutes"
	case r.status == http.StatusUnauthorized:
		return text + ": Microsoft no longer takes the token of the sign-in, although it had just given it. Look at the app of the relay in Microsoft's portal"
	case r.status == http.StatusForbidden:
		return text + ": the app of the relay lacks a permission for this, or the directory lacks the license. An administrator has to give consent to a new permission, and it counts from the next sign-in on, which is about an hour away at the most, or when the relay starts again"
	case r.status >= 300 && r.status < 400:
		return text + ": the answer sends the relay to another address, and it never goes there. Something between the relay and Microsoft can be the reason, such as a page to sign in to the network"
	case r.status >= 500:
		return text + ": Microsoft has a problem of its own; try again"
	}
	return text
}

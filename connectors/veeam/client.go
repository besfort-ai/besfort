// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package veeam reads the backup server of Veeam Backup & Replication through its REST API.
package veeam

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/besfort-ai/besfort/internal/crash"
	"github.com/besfort-ai/besfort/internal/devicejson"
	"github.com/besfort-ai/besfort/internal/devicetls"
	"github.com/besfort-ai/besfort/internal/guard"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

// product stands at the beginning of every error.
const product = "Veeam"

const (
	// edition of the API. Every request has to name it. This one came with version 13.2.
	edition = "1.3-rev3"
	// oldest says which server knows this edition, for messages.
	oldest = "Veeam Backup & Replication 13.2"
	// maxAnswer is the most the relay reads from the server for one request. The clock and a token are short.
	maxAnswer = 1 << 20
	// maxList is the same for a whole list, in all its parts together.
	maxList = 32 << 20
	// atOnce is how many entries of a list the relay asks for in one request. Veeam's own number, too.
	atOnce = 200
	// maxLength is the longest token that the guard looks for as a whole. It also fits into a request everywhere.
	maxLength = guard.LongestKey
	// spare is how long before its end the relay takes a token for ended.
	spare = time.Minute
	// pause is how long the relay waits before it tries a refused sign-in again. After each further no it waits twice as
	// long, up to longestPause.
	pause        = 5 * time.Minute
	longestPause = time.Hour
)

const (
	timePath    = "/api/v1/serverTime"
	jobsPath    = "/api/v1/jobs/states"
	runsPath    = "/api/v1/taskSessions"
	objectsPath = "/api/v1/backupObjects"
	backupsPath = "/api/v1/backups"
	copiesPath  = "/api/v1/restorePoints"
	storagePath = "/api/v1/backupInfrastructure/repositories/states"
	setupPath   = "/api/v1/backupInfrastructure/repositories"
)

// readPaths are the only addresses the relay reads, each with all that may stand behind the ? there.
var readPaths = map[string]*regexp.Regexp{
	timePath:    regexp.MustCompile(`^$`),
	jobsPath:    regexp.MustCompile(`^limit=200&orderAsc=true&orderColumn=Name&skip=[0-9]{1,5}$`),
	runsPath:    regexp.MustCompile(`^createdAfterFilter=[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}%3A[0-9]{2}%3A[0-9]{2}(%2B|-)[0-9]{2}%3A[0-9]{2}&limit=200&orderAsc=true&orderColumn=CreationTime&skip=[0-9]{1,5}&typeFilter=Backup$`),
	objectsPath: regexp.MustCompile(`^limit=200&orderAsc=true&orderColumn=Name&skip=[0-9]{1,5}$`),
	backupsPath: regexp.MustCompile(`^limit=200&orderAsc=true&orderColumn=Name&skip=[0-9]{1,5}$`),
	copiesPath: regexp.MustCompile(`^(backupIdFilter=` + uuidForm + `&backupObjectIdFilter=` + uuidForm + `&isCorruptedFilter=false&isIncompleteFilter=false&limit=1&orderAsc=false&orderColumn=CreationTime&skip=0` +
		`|isCorruptedFilter=false&isIncompleteFilter=false&limit=200&orderAsc=false&orderColumn=CreationTime&skip=[0-9]{1,4})$`),
	storagePath: regexp.MustCompile(`^limit=200&orderAsc=true&orderColumn=Name&skip=[0-9]{1,5}$`),
	setupPath:   regexp.MustCompile(`^limit=200&orderAsc=true&orderColumn=Name&skip=[0-9]{1,5}$`),
}

// The sign-in is the only request that doesn't just read. It makes a token that ends by itself, and changes nothing else.
const (
	signInPath = "/api/oauth2/token"
	signInBody = "grant_type=client_credentials"
)

var (
	// ErrNotReadOnly means that something else than the sign-in or reading was about to be sent to the server.
	ErrNotReadOnly = fmt.Errorf("%s: only the sign-in and reading the clock, the jobs, their runs, the backups with their copies, and the storage are allowed (read-only connector)", product)
	// ErrIncomplete means that the server sent less than a whole answer.
	ErrIncomplete = errors.New("the answer is not complete")

	errEnded = errors.New("the server no longer takes the token of the sign-in")
)

// gate refuses every request that is not on the list, before anything is sent.
type gate struct {
	host string
	next http.RoundTripper
}

func (g gate) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme != "https" || r.URL.Host != g.host || r.URL.RawPath != "" || r.URL.Opaque != "" || r.URL.ForceQuery ||
		r.Host != "" && r.Host != g.host { // these change what goes out, too
		return nil, ErrNotReadOnly
	}
	if r.Method == http.MethodPost {
		if r.URL.Path != signInPath || r.URL.RawQuery != "" || r.Body == nil {
			return nil, ErrNotReadOnly
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, int64(len(signInBody))+1))
		_ = r.Body.Close()
		if err != nil || string(body) != signInBody {
			return nil, ErrNotReadOnly
		}
		r = r.Clone(r.Context())
		// GetBody is for Go: it sends the request again when the server had just closed an idle connection.
		r.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(signInBody)), nil }
		r.Body, _ = r.GetBody()
		r.ContentLength = int64(len(signInBody))
		return g.next.RoundTrip(r)
	}
	if query := readPaths[r.URL.Path]; r.Method != http.MethodGet || r.Body != nil || query == nil || !query.MatchString(r.URL.RawQuery) {
		return nil, ErrNotReadOnly
	}
	return g.next.RoundTrip(r)
}

// DeviceConfig describes one backup server.
type DeviceConfig struct {
	Name, URL string
	// ID and Secret are what Veeam gave the application of the relay.
	ID, Secret string
	// PinSHA256 or CAFile says which certificate is the right one.
	PinSHA256, CAFile string
	Timeout           time.Duration
	// Hide keeps users, e-mail addresses and public IP addresses in the relay.
	Hide bool
}

func (cfg DeviceConfig) hide() *sdk.Hide {
	if !cfg.Hide {
		return nil
	}
	return &sdk.Hide{} // no answer has a field for users or comments, so it is about what stands in the texts
}

// Client talks to one backup server.
type Client struct {
	name, host, id, secret string
	hide                   *sdk.Hide // nil when everything may leave the relay
	http                   *http.Client
	pinned                 bool  // the relay knows the device by its fingerprint
	unusable               error // why nothing can be asked
	now                    func() time.Time
	reviewFor              time.Duration // how long a review asks for machines at most

	turn chan struct{} // whoever holds it may use what follows
	// token is only here in memory, never in a file, a log or an answer.
	token string
	ends  time.Time
	// failure is how the last sign-in went wrong. Who asks before retry gets it, too.
	failure error
	retry   time.Time
	refused int // sign-ins that the server has refused, one after the other
}

// Unusable is a server that can't be asked, for example because its secret is missing. It stays in
// the list of devices, and every question to it ends with this error.
func Unusable(cfg DeviceConfig, why error) *Client {
	return &Client{name: cfg.Name, host: devicetls.Host(cfg.URL), hide: cfg.hide(), unusable: why}
}

// NewClient checks the config and builds a client. It does not contact the server.
func NewClient(cfg DeviceConfig) (*Client, error) {
	if cfg.Name == "" {
		return nil, fmt.Errorf("%s: device needs a name", product)
	}
	host := devicetls.Host(cfg.URL)
	if host == "" {
		return nil, fmt.Errorf("%s %s: url must be just https://host:port, and the port is 9419 when nobody changed it, or another one from 1 to 65535", product, cfg.Name)
	}
	for what, part := range map[string]string{"user must be the ID of the application": cfg.ID, "the stored credential must be the secret of the application": cfg.Secret} {
		if part == "" || strings.ContainsFunc(part, func(r rune) bool { return r <= ' ' || r > '~' }) {
			return nil, fmt.Errorf("%s %s: %s and nothing else, without blanks", product, cfg.Name, what)
		}
	}
	tlsCfg, err := devicetls.Config(cfg.PinSHA256, cfg.CAFile)
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w", product, cfg.Name, err)
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 20 * time.Second
	}
	// Half of what somebody needs to sign in. The guard knows the secret from where it is stored, but not in the form that goes out.
	guard.Own(cfg.ID)
	guard.Own(url.QueryEscape(cfg.Secret))
	return &Client{
		name: cfg.Name, host: host, id: cfg.ID, secret: cfg.Secret, hide: cfg.hide(), now: time.Now, reviewFor: reviewTime, turn: make(chan struct{}, 1),
		pinned: tlsCfg.InsecureSkipVerify,
		http: &http.Client{
			Timeout: cfg.Timeout,
			Transport: gate{host: host, next: &http.Transport{
				Proxy:               nil, // the secret goes to the server and to nobody else
				DialContext:         devicetls.Dial(cfg.Timeout),
				TLSClientConfig:     tlsCfg,
				TLSHandshakeTimeout: 10 * time.Second,
				MaxIdleConns:        4,
				IdleConnTimeout:     60 * time.Second,
				ForceAttemptHTTP2:   true,
			}},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

// signedIn returns a token. It signs in when there is none, when it has ended, or when the server no longer takes old.
// Many calls at once wait for one sign-in, and share its error. When ctx ends first, the sign-in goes on until its own time
// limit: a server that refuses the secret slowly has refused it all the same, and that has to count.
func (c *Client) signedIn(ctx context.Context, old string) (string, error) {
	asked := c.now()
	stopped := func() (string, error) {
		return "", c.failed(http.MethodPost, signInPath, devicetls.Error(ctx.Err()))
	}
	select {
	case c.turn <- struct{}{}:
	case <-ctx.Done():
		return stopped()
	}
	if ctx.Err() != nil { // both can come at the same moment
		<-c.turn
		return stopped()
	}
	var token string
	var err error
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() { <-c.turn }()
		defer func() {
			if v := recover(); v != nil { // the caller can't catch it here
				err = c.failed(http.MethodPost, signInPath, &crash.Error{Place: crash.Where(v)})
			}
		}()
		token, err = c.renewed(context.WithoutCancel(ctx), asked, old)
	}()
	select {
	case <-done:
		return token, err
	case <-ctx.Done():
		return stopped()
	}
}

// renewed is for whoever holds the turn. asked is when the call came.
func (c *Client) renewed(ctx context.Context, asked time.Time, old string) (string, error) {
	if c.token != "" && c.token != old && c.now().Before(c.ends) {
		return c.token, nil
	}
	if c.failure != nil && asked.Before(c.retry) {
		return "", c.failure
	}
	c.token, c.failure = "", nil
	began := c.now()
	token, lasts, status, err := c.signIn(ctx)
	if err != nil {
		err = c.failed(http.MethodPost, signInPath, err)
		c.failure, c.retry = err, c.now()
		if status == http.StatusBadRequest || status == http.StatusUnauthorized || status == http.StatusForbidden {
			// Somebody may have repaired it in Veeam, or Veeam was still starting. So the relay goes on, but less and less
			// often: the server may count many tries as an attack.
			c.retry = c.now().Add(min(pause<<min(c.refused, 10), longestPause))
			c.refused++
		}
		return "", err
	}
	c.token, c.ends, c.refused = token, began.Add(lasts-min(spare, lasts/2)), 0
	return token, nil
}

// tokenRE is the form of a bearer token, by RFC 6750. It needs so many letters and digits that the guard looks for it.
var tokenRE = regexp.MustCompile(`^([._~+/-]*[A-Za-z0-9]){16}[A-Za-z0-9._~+/-]*=*$`)

func (c *Client) signIn(ctx context.Context) (token string, lasts time.Duration, status int, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+c.host+signInPath, strings.NewReader(signInBody))
	if err != nil {
		return "", 0, 0, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(url.QueryEscape(c.id)+":"+url.QueryEscape(c.secret))))
	var answer struct {
		Token string `json:"access_token"`
		Lasts int    `json:"expires_in"`
	}
	status, _, err = c.send(req, maxAnswer, &answer)
	switch {
	case err != nil:
		return "", 0, status, err
	case len(answer.Token) > maxLength || !tokenRE.MatchString(answer.Token) || answer.Lasts <= 0:
		return "", 0, status, fmt.Errorf("%w: it has no token", ErrIncomplete)
	}
	guard.OwnToken(c.name+" "+c.host, answer.Token) // so that it never gets into an answer, an error or the audit file
	return answer.Token, time.Duration(min(answer.Lasts, 3600)) * time.Second, status, nil
}

// get reads one address and returns how large the answer was. Errors never quote the server.
func (c *Client) get(ctx context.Context, path string, query url.Values, most int, into any) (size int, err error) {
	token := ""
	for again := false; ; again = true {
		if token, err = c.signedIn(ctx, token); err != nil {
			return 0, err
		}
		u := url.URL{Scheme: "https", Host: c.host, Path: path, RawQuery: query.Encode()}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return 0, err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		status, size, err := c.send(req, most, into)
		switch {
		case err == nil:
			return size, nil
		case status == http.StatusUnauthorized && !again: // a restart of the server ends all tokens
			continue
		case status == http.StatusUnauthorized:
			err = fmt.Errorf("HTTP 401: %w, although it had just given it. Look at the application of the relay in Veeam", errEnded)
		}
		return 0, c.failed(http.MethodGet, path, err)
	}
}

// errNotTaken is for a connection that is refused: nobody listens on the port, or a firewall refuses it.
var errNotTaken = errors.New("nothing takes the connection at this address. After a restart of the server, wait some minutes until Veeam is ready. " +
	"Otherwise look whether Veeam's services run, whether the port in url is right, and that no firewall is in between")

// statusError is an answer that says no.
type statusError struct {
	code int
	hint string
}

func (e *statusError) Error() string { return fmt.Sprintf("HTTP %d%s", e.code, e.hint) }

// send sends one request and reads the answer, but not more than most bytes. The status is 0 when there is none.
func (c *Client) send(req *http.Request, most int, into any) (status, size int, err error) {
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-Api-Version", edition)
	res, err := c.http.Do(req)
	switch {
	case errors.Is(err, syscall.ECONNREFUSED), errors.Is(err, syscall.Errno(10061)): // the second one is the number on Windows
		return 0, 0, errNotTaken
	case err != nil:
		return 0, 0, devicetls.Error(err, ErrNotReadOnly)
	}
	defer res.Body.Close()
	devicetls.Saw(req.Context(), res.TLS)
	body, err := io.ReadAll(io.LimitReader(res.Body, int64(most)+1))
	switch {
	case err != nil:
		return 0, 0, fmt.Errorf("%w: %w", ErrIncomplete, devicetls.Error(err))
	case len(body) > most:
		return 0, 0, fmt.Errorf("%w: it is larger than %d MB, %s", ErrIncomplete, most>>20, devicejson.TheMost)
	case res.StatusCode != http.StatusOK:
		return res.StatusCode, 0, &statusError{res.StatusCode, hint(res.StatusCode, req.URL.Path)}
	}
	switch err := devicejson.Read(req.Context(), body, into); {
	case err == nil:
		return res.StatusCode, len(body), nil
	case errors.Is(err, devicejson.ErrForm):
		return res.StatusCode, 0, fmt.Errorf("%w or not in the form Veeam uses", ErrIncomplete)
	case errors.Is(err, devicejson.ErrBusy):
		return res.StatusCode, 0, err
	default:
		return res.StatusCode, 0, fmt.Errorf("%w: %w", ErrIncomplete, err)
	}
}

// list reads a whole list, part by part. What it can't read as a whole is an error, never a shorter list. Each further
// part begins with the last entry of the one before. When it doesn't, the list has moved, and an entry could be missing
// although the number is right.
func list[T interface{ id() string }](ctx context.Context, c *Client, path string, query url.Values) ([]T, error) {
	all, read, before, seen := []T{}, 0, 0, map[string]bool{}
	incomplete := func(format string, args ...any) error {
		return c.failed(http.MethodGet, path, fmt.Errorf("%w: "+format, append([]any{ErrIncomplete}, args...)...))
	}
	query.Set("limit", strconv.Itoa(atOnce))
	query.Set("orderAsc", "true")
	for {
		var answer struct {
			Data  *[]T `json:"data"`
			Pages *struct {
				Total *int `json:"total"`
			} `json:"pagination"`
		}
		query.Set("skip", strconv.Itoa(max(len(all)-1, 0)))
		size, err := c.get(ctx, path, query, maxList, &answer)
		if err != nil {
			return nil, err
		}
		if answer.Data == nil || answer.Pages == nil || answer.Pages.Total == nil {
			return nil, incomplete("it has no list")
		}
		if read += size; read > maxList {
			return nil, incomplete("the list is larger than %d MB, %s", maxList>>20, devicejson.TheMost)
		}
		if read > devicejson.Large { // many small parts are a large answer, too
			if err := sdk.Room(ctx); err != nil {
				return nil, c.failed(http.MethodGet, path, fmt.Errorf("%w: %w", devicejson.ErrBusy, err))
			}
		}
		data := *answer.Data
		if len(all) > 0 && len(data) > 0 {
			if data[0].id() != all[len(all)-1].id() {
				return nil, incomplete("the list moved. " + changed)
			}
			data = data[1:]
		}
		for _, one := range data {
			switch {
			case one.id() == "":
				return nil, incomplete("an entry has no ID")
			case seen[one.id()]:
				return nil, incomplete("an entry stands in it twice. " + changed)
			}
			seen[one.id()] = true
			all = append(all, one)
		}
		total := *answer.Pages.Total
		switch {
		case total > devicejson.MostEntries:
			return nil, incomplete("the list has more than %d entries, %s", devicejson.MostEntries, devicejson.TheMost)
		case total < before: // something in front is gone, so the next part would begin too late
			return nil, incomplete("the list got shorter. " + changed)
		case len(all) == total:
			return all, nil
		case len(all) > total || len(data) == 0:
			return nil, incomplete("%d of %d entries. "+changed, len(all), total)
		}
		before = total
	}
}

const changed = "Maybe the list changed in that moment: ask again"

func (c *Client) failed(method, path string, err error) error {
	return fmt.Errorf("%s %s: %s %s: %w", product, c.name, method, path, err)
}

// hint says what to do next.
func hint(status int, path string) string {
	signIn := path == signInPath
	const startAgain = "; after a new ID or secret, start the relay again if it is running. Otherwise it tries again by itself, first after 5 minutes, and then less and less often, down to once an hour"
	switch {
	case status == http.StatusBadRequest && signIn:
		return ": the server doesn't take the sign-in; check the ID and the secret of the application, and whether the server is " + oldest + " or newer. If your Veeam no longer offers applications, the relay can't connect" + startAgain
	case status == http.StatusBadRequest:
		return ": the server doesn't take the request. The relay needs " + oldest + " or newer. If your Veeam no longer offers applications, the relay can't connect"
	case signIn && (status == http.StatusUnauthorized || status == http.StatusForbidden):
		return ": the sign-in was refused; check the ID and the secret of the application, and whether the secret has expired. If Veeam was just starting, they can be right" + startAgain
	case status == http.StatusForbidden && path != timePath:
		return ": the application of the relay needs the role Backup Viewer. A new role counts from the next sign-in on, which is about 14 minutes away at the most, or when the relay starts again"
	case status == http.StatusForbidden:
		return ": something refuses the request, although everybody may read the clock; look at what is between the relay and the server"
	case status == http.StatusNotFound && path == copiesPath: // the list came from the same place
		return ": Veeam doesn't find it; maybe it is gone since the list was read, so ask again"
	case status == http.StatusNotFound, status >= 300 && status < 400:
		return ": this is not the address of the REST API; check the port in url, 9419 when nobody changed it. The relay needs " + oldest + " or newer"
	case status >= 500:
		return ": the server has a problem of its own; look at Veeam's services there, and try again. After a restart, wait some minutes until Veeam is ready"
	case status == http.StatusTooManyRequests:
		return ": the server was asked too often; try again in a few minutes"
	}
	return ": the server does not answer this request as expected; check that url is the address and the port of the REST API, 9419 when nobody changed it, and that Veeam is up to date"
}

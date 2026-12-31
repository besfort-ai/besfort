// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package activedirectory is the read-only Active Directory connector. It speaks LDAP over TLS
// with an ordinary account. A gate on the connection lets only sign-in, search and sign-out
// through, and only searches for attributes from a fixed list.
package activedirectory

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"math"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"

	"github.com/besfort-ai/besfort/internal/crash"
	"github.com/besfort-ai/besfort/internal/devicetls"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

var (
	// ErrIncomplete says that a part of the answer is missing, so none of it is used.
	ErrIncomplete = errors.New("the answer is not complete")
	// ErrNotReadOnly is returned when anything but a search for known attributes is tried.
	ErrNotReadOnly = errors.New("only searches for known attributes are allowed (read-only connector)")
)

// product stands at the beginning of every error.
const product = "Active Directory"

const (
	pageSize = 500 // a domain controller sends up to 1,000 at once by default, but one page has to fit into memory 16 times
	maxPages = 5000
	// With the groups that each one is in, the objects are larger.
	groupPageSize = 50
)

func init() { ber.MaxPacketLengthBytes, ber.MaxNestingDepth = maxMessageBytes, maxNesting }

// readable are all attributes the relay ever asks for. Passwords, their hashes, recovery keys
// and the passwords of local administrators are not among them.
var readable = []string{
	"defaultNamingContext", "dnsHostName", "domainFunctionality",
	"name", "minPwdLength", "pwdHistoryLength", "pwdProperties", "maxPwdAge", "minPwdAge", "lockoutThreshold", "lockoutDuration", "lockOutObservationWindow",
	"objectClass", "objectSid", "sAMAccountName", "cn", "displayName", "userPrincipalName", "description", "whenCreated",
	"userAccountControl", "msDS-User-Account-Control-Computed", "pwdLastSet", "lastLogonTimestamp", "lastLogon",
	"groupType", "member", "dNSHostName", "operatingSystem", "operatingSystemVersion", "servicePrincipalName",
	"configurationNamingContext", "ms-DS-MachineAccountQuota", "msDS-LogonTimeSyncInterval", "msDS-EnabledFeatureBL", "memberOf",
}

// searchable are attributes that only stand in filters. A filter on a secret attribute would tell
// something about its value, so filters may name these and the readable ones only.
var searchable = []string{"distinguishedName", "memberOf", "objectCategory", "primaryGroupID", "sAMAccountType"}

// DeviceConfig says how to reach one domain controller.
type DeviceConfig struct {
	Name string
	// URL is ldaps://host[:port].
	URL string
	// User is the account to sign in with, such as besfort@example.lan.
	User     string
	Password string
	// CAFile and PinSHA256 say which certificate to trust, as for every device.
	CAFile, PinSHA256 string
	Timeout           time.Duration
}

// Client reads one domain.
type Client struct {
	cfg      DeviceConfig
	host     string
	tls      *tls.Config
	limit    int // bytes the relay reads for one tool call
	objects  int // the same for objects
	groups   int // groups inside a group that the relay follows
	unseen   int // members that no search finds
	inGroups int // members in all lists of groups
	now      func() time.Time

	unusable error // why nothing can be asked

	// Only one sign-in at a time: who holds the turn may use what stands below.
	turn    chan struct{}
	held    error     // why the relay holds back, or nil
	since   time.Time // the end of the last sign-in
	refused bool      // the account was refused, and no sign-in has worked since
	stopped bool      // no more tries
}

// A domain can lock an account after a few wrong passwords, also for everybody else who uses it. So
// the relay tries a refused one only once more by itself, because somebody may have unlocked it.
// It waits as long after a sign-in without an answer, because the domain may have counted it.
const secondTry = 5 * time.Minute

// NewClient checks the config. It does not connect.
func NewClient(cfg DeviceConfig) (*Client, error) {
	fail := func(what string) (*Client, error) {
		return nil, fmt.Errorf("%s %s: %s", product, cfg.Name, what)
	}
	name, host := cfg.address()
	switch {
	case cfg.Name == "":
		return nil, fmt.Errorf("%s: a domain needs a name", product)
	case host == "":
		return fail("url must be just ldaps://host[:port], with a port from 1 to 65535; LDAP without encryption is not possible")
	case cfg.User == "" || cfg.Password == "":
		return fail("user or password is missing") // a domain controller lets a sign-in without a password through as a guest
	}
	t, err := devicetls.Config(cfg.PinSHA256, cfg.CAFile)
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w", product, cfg.Name, err)
	}
	t.ServerName = name
	if cfg.Timeout == 0 {
		cfg.Timeout = 20 * time.Second
	}
	return &Client{cfg: cfg, host: host, tls: t, limit: maxAnswerBytes, objects: maxObjects, groups: maxGroups, unseen: maxUnseen, inGroups: maxInGroups, now: time.Now, turn: make(chan struct{}, 1)}, nil
}

// Name is the domain's name in the relay.
func (c *Client) Name() string { return c.cfg.Name }

// Unusable is a domain that can't be asked, for example because its password is missing. It stays
// in the list of devices, and every question to it ends with this error.
func Unusable(cfg DeviceConfig, why error) *Client {
	_, host := cfg.address()
	return &Client{cfg: DeviceConfig{Name: cfg.Name}, host: host, unusable: why}
}

// address reads the URL: the name of the server, and the same with the port. It takes nothing else
// than ldaps://host[:port]. Both are empty for everything else.
func (cfg DeviceConfig) address() (name, host string) {
	u, err := url.Parse(cfg.URL)
	if err != nil || u.Scheme != "ldaps" || !devicetls.Usable(u) || u.User != nil || strings.Trim(u.Path, "/") != "" || strings.ContainsAny(cfg.URL, "?#") {
		return "", ""
	}
	return u.Hostname(), net.JoinHostPort(u.Hostname(), cmp.Or(u.Port(), "636"))
}

// allowed reports whether p is exactly one LDAP message that reads and nothing else.
func allowed(p []byte) bool {
	rest := bytes.NewReader(p)
	m, err := ber.ReadPacket(rest)
	if err != nil || rest.Len() > 0 || !is(m, ber.ClassUniversal, ber.TagSequence) || len(m.Children) < 2 ||
		!is(m.Children[0], ber.ClassUniversal, ber.TagInteger) || m.Children[1].ClassType != ber.ClassApplication {
		return false
	}
	op, more := m.Children[1], m.Children[2:]
	switch op.Tag {
	case ldap.ApplicationBindRequest, ldap.ApplicationUnbindRequest, ldap.ApplicationAbandonRequest:
		return len(more) == 0
	case ldap.ApplicationSearchRequest:
		if len(op.Children) != 8 || len(op.Children[7].Children) == 0 { // no list means all attributes
			return false
		}
		for _, a := range op.Children[7].Children {
			if name, _, _ := strings.Cut(a.Data.String(), ";range="); !listed(name, readable) {
				return false
			}
		}
		return allowedFilter(op.Children[6]) && (len(more) == 0 || len(more) == 1 && onlyPaging(more[0]))
	}
	return false
}

func is(p *ber.Packet, class ber.Class, tag ber.Tag) bool {
	return p.ClassType == class && p.Tag == tag
}

// allowedFilter looks at every attribute a filter names. Forms the relay never uses are refused.
func allowedFilter(f *ber.Packet) bool {
	if f.ClassType != ber.ClassContext {
		return false
	}
	name := f // the form "is there" holds just the name
	switch f.Tag {
	case ldap.FilterAnd, ldap.FilterOr, ldap.FilterNot:
		for _, part := range f.Children {
			if !allowedFilter(part) {
				return false
			}
		}
		return len(f.Children) > 0
	case ldap.FilterEqualityMatch, ldap.FilterSubstrings, ldap.FilterGreaterOrEqual, ldap.FilterLessOrEqual:
		if len(f.Children) != 2 {
			return false
		}
		name = f.Children[0]
	case ldap.FilterPresent:
	default:
		return false
	}
	return listed(name.Data.String(), readable) || listed(name.Data.String(), searchable)
}

// onlyPaging reports whether the message asks for pages and for nothing else.
func onlyPaging(controls *ber.Packet) bool {
	return is(controls, ber.ClassContext, 0) && len(controls.Children) == 1 && len(controls.Children[0].Children) > 0 &&
		controls.Children[0].Children[0].Data.String() == ldap.ControlTypePaging
}

func listed(name string, list []string) bool {
	return slices.ContainsFunc(list, func(l string) bool { return strings.EqualFold(l, name) })
}

// session is one signed-in connection. Every tool call has its own.
type session struct {
	c    *Client
	ctx  context.Context
	gate *gate
	ldap *ldap.Conn
	root *ldap.Entry
	base string // the domain, such as DC=example,DC=lan
	// The certificate of this connection. Several controllers can answer at one address, and each has its own.
	shown *devicetls.Shown

	members  map[string][]Account // what direct found, by group
	objects  int                  // found so far
	unseen   int                  // members so far that only the list of a group has
	inGroups int                  // members so far in all lists of groups
	signIns  *signInAge           // nil: not asked yet
	now      time.Time
}

// open connects and signs in. The caller calls close.
func (c *Client) open(ctx context.Context) (s *session, close func(), err error) {
	dialer := tls.Dialer{NetDialer: &net.Dialer{Timeout: 10 * time.Second}, Config: c.tls}
	dialing, cancel := context.WithTimeout(ctx, c.cfg.Timeout)
	defer cancel()
	conn, err := dialer.DialContext(dialing, "tcp", c.host)
	if err != nil {
		return nil, nil, fmt.Errorf("%s %s: %w", product, c.cfg.Name, devicetls.ErrorLDAPS(err))
	}
	g := &gate{Conn: conn, limit: c.limit}
	s = &session{c: c, ctx: ctx, gate: g, ldap: ldap.NewConn(g, true), members: map[string][]Account{}, shown: &devicetls.Shown{}}
	if secure, ok := conn.(*tls.Conn); ok {
		state := secure.ConnectionState()
		s.shown.Saw(&state)
	}
	s.ldap.SetTimeout(c.cfg.Timeout)
	s.ldap.Start()
	if err := s.signIn(); err != nil {
		return nil, nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = g.Close() }) // ends a running search as well
	close = func() { stop(); _ = s.ldap.Close() }
	err = s.search("", ldap.ScopeBaseObject, "(objectClass=*)", []string{"defaultNamingContext", "configurationNamingContext", "dnsHostName", "domainFunctionality"},
		func(e *ldap.Entry) error { s.root = e; return nil })
	if err == nil && (s.root == nil || s.root.GetEqualFoldAttributeValue("defaultNamingContext") == "") {
		err = fmt.Errorf("%s %s: %w: it does not say which domain it holds", product, c.cfg.Name, ErrIncomplete)
	}
	if err != nil {
		close()
		return nil, nil, err
	}
	s.base = s.root.GetEqualFoldAttributeValue("defaultNamingContext")
	return s, close, nil
}

// signIn signs in, unless the relay holds back. With an error the connection gets closed.
func (s *session) signIn() error {
	c := s.c
	select {
	case c.turn <- struct{}{}:
	case <-s.ctx.Done():
		_ = s.ldap.Close()
		return s.failed("sign in", nil)
	}
	hold := c.held != nil && (c.stopped || c.now().Sub(c.since) < secondTry)
	if err := c.held; hold || s.ctx.Err() != nil {
		<-c.turn
		_ = s.ldap.Close()
		if hold {
			return err
		}
		return s.failed("sign in", nil)
	}
	// The domain counts this sign-in, so its answer is needed also when the call has ended.
	done := make(chan error, 1)
	go func() {
		err := s.answer(s.bind())
		<-c.turn
		if err != nil {
			_ = s.ldap.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		return err
	case <-s.ctx.Done():
		go func() {
			if <-done == nil {
				_ = s.ldap.Close()
			}
		}()
		return s.failed("sign in", nil)
	}
}

// bind runs outside of the call, where nothing else catches a crash. One here must not end the relay.
func (s *session) bind() (err error) {
	defer func() {
		if v := recover(); v != nil {
			err = errors.New("crash: " + crash.Where(v))
		}
	}()
	// The library waits only for the answer. Sending has no end of its own.
	if err := s.gate.SetWriteDeadline(time.Now().Add(s.c.cfg.Timeout)); err != nil {
		return err
	}
	if err := s.ldap.Bind(s.c.cfg.User, s.c.cfg.Password); err != nil {
		return err
	}
	s.gate.signedIn.Store(true)
	return s.gate.SetWriteDeadline(time.Time{})
}

// answer remembers how a sign-in ended, and returns the error for the call.
func (s *session) answer(err error) error {
	c := s.c
	c.since = c.now()
	var code *ldap.Error
	switch {
	case err == nil:
		c.held, c.refused = nil, false
		return nil
	case ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials):
		c.held = fmt.Errorf("%s %s: sign in: the domain controller refuses the account; %s, then restart the relay if it is running; by itself it tries a refused account at most once more, after 5 minutes, because the domain could lock it", product, c.cfg.Name, whyRefused(err))
		c.refused, c.stopped = true, c.refused
		return c.held
	case errors.As(err, &code) && code.ResultCode < ldap.ErrorNetwork: // an answer, but not about the account
		if !c.refused {
			c.held = nil
		}
		return fmt.Errorf("%s %s: sign in: %w", product, c.cfg.Name, s.reason(err))
	case c.refused: // this was the second try
		c.stopped = true
		return c.held
	}
	c.held = fmt.Errorf("%s %s: sign in: %w; the domain may count that as a wrong password, so the relay signs in again after 5 minutes at the earliest", product, c.cfg.Name, s.reason(err))
	return c.held
}

// refusals are the numbers of Windows for a sign-in that did not work, as a domain controller
// writes them into its answer: "..., comment: AcceptSecurityContext error, data 775, v4563".
var refusals = map[string]string{
	"52e": "its name or password is wrong: check both",
	"530": "it may not sign in at this time of day: change its logon hours",
	"531": "the list of computers in the account does not allow this sign-in: change it",
	"532": "its password has expired: set a new one and store it for the relay",
	"533": "it is disabled: enable it",
	"701": "it has expired: change its end date",
	"773": "its password has to be changed first: set a new one and store it for the relay",
	"775": "it is locked: find out what signs in with a wrong password, and unlock it",
}

var refusal = regexp.MustCompile(`AcceptSecurityContext error, data ([0-9a-f]{3}),`)

// whyRefused uses only the number from the server's words.
func whyRefused(err error) string {
	if m := refusal.FindStringSubmatch(err.Error()); m != nil && refusals[m[1]] != "" {
		return refusals[m[1]]
	}
	return "check its name and password, and whether it is locked or expired"
}

// failed says what went wrong. The library's own errors can quote the server, so only the
// number of the error is used.
func (s *session) failed(what string, err error) error {
	if s.ctx.Err() != nil {
		err = s.ctx.Err()
	} else {
		err = s.reason(err)
	}
	return fmt.Errorf("%s %s: %s: %w", product, s.c.cfg.Name, what, err)
}

func (s *session) reason(err error) error {
	reason := errors.New("the connection broke, or the answer was not LDAP")
	var code *ldap.Error
	switch {
	case s.gate.why() != nil:
		reason = s.gate.why()
	case errors.As(err, &code) && code.Err != nil && code.Err.Error() == "ldap: connection timed out": // the library has no name for it
		reason = errors.New("the domain controller did not answer in time")
	case errors.As(err, &code) && code.ResultCode < ldap.ErrorNetwork:
		reason = fmt.Errorf("the domain controller answered with error %d (%s)", code.ResultCode, ldap.LDAPResultCodeMap[code.ResultCode])
		if code.ResultCode == ldap.LDAPResultSizeLimitExceeded || code.ResultCode == ldap.LDAPResultTimeLimitExceeded {
			reason = fmt.Errorf("%w: %w", ErrIncomplete, reason)
		}
	}
	return reason
}

// room waits until the relay has room for a call that reads much.
func (s *session) room() error {
	if (s.objects+s.unseen+s.inGroups/10 > manyObjects || s.gate.all.Load() > manyBytes) && sdk.Room(s.ctx) != nil {
		return s.failed("search", nil)
	}
	return nil
}

// members counts the values of the two lists that say who is in which group. All others are short.
func members(e *ldap.Entry) (n int) {
	for _, a := range e.Attributes {
		if name, _, _ := strings.Cut(strings.ToLower(a.Name), ";"); name == "member" || name == "memberof" {
			n += len(a.ByteValues)
		}
	}
	return n
}

// tooLong refuses values that are longer than Active Directory lets them be. Names stand in an answer many
// times, such as those of groups with each of their members.
func tooLong(e *ldap.Entry) error {
	if len(e.DN) > maxDN {
		return broken("distinguishedName")
	}
	for _, a := range e.Attributes {
		name, _, _ := strings.Cut(strings.ToLower(a.Name), ";")
		most := maxValue
		switch name {
		case "samaccountname", "cn", "displayname", "name":
			most = maxName
		case "member", "memberof":
			most = maxDN
		}
		for _, v := range a.ByteValues {
			if len(v) > most {
				return broken(name)
			}
		}
	}
	return nil
}

// search calls each for every object found, through all pages.
func (s *session) search(base string, scope int, filter string, attributes []string, each func(*ldap.Entry) error) error {
	limit := int(math.Ceil(s.c.cfg.Timeout.Seconds())) // 0 would mean no limit
	r := ldap.NewSearchRequest(base, scope, ldap.NeverDerefAliases, 0, limit, false, filter, attributes, nil)
	size := uint32(pageSize)
	if slices.Contains(attributes, "memberOf") {
		size = groupPageSize
	}
	page := ldap.NewControlPaging(size)
	if scope != ldap.ScopeBaseObject {
		r.Controls = []ldap.Control{page}
	}
	for range maxPages {
		found, err := s.ldap.Search(r)
		if err != nil {
			return s.failed("search", err)
		}
		if s.objects += len(found.Entries); s.objects > s.c.objects {
			return fmt.Errorf("%s %s: search: %w", product, s.c.cfg.Name, errTooManyThings)
		}
		for _, e := range found.Entries {
			s.inGroups += members(e)
		}
		if s.inGroups > s.c.inGroups {
			return fmt.Errorf("%s %s: search: %w", product, s.c.cfg.Name, errTooManyInGroups)
		}
		if err := s.room(); err != nil {
			return err
		}
		for _, e := range found.Entries {
			err := tooLong(e)
			if err == nil {
				err = each(e)
			}
			if err != nil {
				return fmt.Errorf("%s %s: %w", product, s.c.cfg.Name, err)
			}
		}
		next, _ := ldap.FindControl(found.Controls, ldap.ControlTypePaging).(*ldap.ControlPaging)
		if next == nil || len(next.Cookie) == 0 {
			return nil
		}
		page.SetCookie(next.Cookie)
	}
	return fmt.Errorf("%s %s: %w: it has too many pages", product, s.c.cfg.Name, ErrIncomplete)
}

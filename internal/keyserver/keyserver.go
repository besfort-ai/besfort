// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package keyserver asks a server in the customer's network that keeps secrets. An error never
// quotes what the server sent, because an answer can hold a secret.
package keyserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/besfort-ai/besfort/internal/devicetls"
)

// Timeout is for one question and its answer.
const Timeout = 10 * time.Second

const maxAnswer = 1 << 20

// Server is one such server.
type Server struct {
	Name string // for messages, for example "OpenBao"
	Part string // of the config that says where it is

	url     *url.URL
	timeout time.Duration
	http    *http.Client
}

// New takes the settings as they are in the config, which has checked the address.
func New(name, part, address, pinSHA256, caFile string, timeout time.Duration) (*Server, error) {
	t, err := devicetls.Config(pinSHA256, caFile)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", part, err)
	}
	u, err := url.Parse(address)
	if err != nil {
		return nil, fmt.Errorf("%s: url is not an address", part)
	}
	return &Server{Name: name, Part: part, url: u, timeout: timeout, http: &http.Client{
		Transport: &http.Transport{
			Proxy:               nil, // like a device, it is in the customer's own network
			DialContext:         devicetls.Dial(timeout),
			TLSClientConfig:     t,
			TLSHandshakeTimeout: timeout,
			ForceAttemptHTTP2:   true,
			IdleConnTimeout:     timeout,
		},
		// A redirect could carry a token elsewhere.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

// NotIt says that the answer comes from something else.
func (s *Server) NotIt() error {
	return fmt.Errorf("the answer is not from %s: check url in the part %q of the config", s.Name, s.Part)
}

var (
	errTooLarge = errors.New("the answer is larger than the relay reads")
	// ErrBusy is for a server that has a problem of its own.
	ErrBusy = errors.New("it has a problem or is too busy: try again later, and look at its own log if that stays so")
)

// named is [devicetls.Error] with the name of who is meant.
func (s *Server) named(err error) error {
	err = devicetls.Error(err)
	return unreachable{strings.ReplaceAll(err.Error(), "the device", s.Name), err}
}

type unreachable struct {
	text string
	error
}

func (e unreachable) Error() string { return e.text }
func (e unreachable) Unwrap() error { return e.error }

// Ask sends one question. It returns the status, and reads the answer into out only when that is 200.
func (s *Server) Ask(ctx context.Context, method, path string, query url.Values, header http.Header, body, out any) (status int, err error) {
	ctx, stop := context.WithTimeout(ctx, s.timeout)
	defer stop()
	var send io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		send = bytes.NewReader(b)
	}
	u := url.URL{Scheme: s.url.Scheme, Host: s.url.Host, Path: path, RawQuery: query.Encode()}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), send)
	if err != nil {
		return 0, s.NotIt()
	}
	if header != nil {
		req.Header = header
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := s.http.Do(req)
	if err != nil {
		return 0, s.named(err)
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, maxAnswer+1))
	if err == nil {
		err = ctx.Err() // a server that notices the end can still close its half answer, and it looks whole
	}
	switch {
	case err != nil:
		return 0, s.named(err)
	case len(b) > maxAnswer:
		return 0, errTooLarge
	case res.StatusCode == http.StatusOK && json.Unmarshal(b, out) != nil:
		return 0, s.NotIt()
	}
	return res.StatusCode, nil
}

// Start remembers how one start of the relay went with a server. A device without its key doesn't stop
// the others, so without this each of them would try a wrong secret again, until the server locks the
// sign-in, or wait for a server that is away.
type Start struct {
	mu    sync.Mutex
	token string
	away  error // why this start gets no key
}

// Token returns what the sign-in gave. It calls signIn once.
func (s *Start) Token(signIn func() (string, error)) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.token == "" && s.away == nil {
		s.token, s.away = signIn()
	}
	return s.token, s.away
}

// Failed notes that the question for a key failed, and returns err. Only a server that is away counts
// for the other keys too.
func (s *Start) Failed(err error) error {
	var gone unreachable
	if errors.As(err, &gone) {
		s.mu.Lock()
		s.token, s.away = "", err
		s.mu.Unlock()
	}
	return err
}

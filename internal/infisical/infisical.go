// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package infisical reads the keys of devices from the customer's own Infisical. The relay asks when
// it starts and keeps a key in memory only. It changes nothing there.
package infisical

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/besfort-ai/besfort/internal/config"
	"github.com/besfort-ai/besfort/internal/guard"
	"github.com/besfort-ai/besfort/internal/keyserver"
	"github.com/besfort-ai/besfort/internal/secrets"
)

var timeout = keyserver.Timeout // tests use a shorter one

// reference is what Infisical would replace with the value of another secret.
var reference = regexp.MustCompile(`\$\{[^}]+\}`)

type store struct {
	cfg    config.Infisical
	own    *secrets.Resolver // where the relay's own client secret is kept
	server *keyserver.Server
	start  keyserver.Start
}

// Add lets res find what begins with "infisical:", if the config names an Infisical.
func Add(res *secrets.Resolver, cfg *config.Config) (*secrets.Resolver, error) {
	if cfg.Infisical == nil {
		return res, nil
	}
	c := *cfg.Infisical
	server, err := keyserver.New("Infisical", "infisical", c.URL, c.PinSHA256, c.CAFile, timeout)
	if err != nil {
		return nil, err
	}
	return res.With("infisical", &store{cfg: c, own: res, server: server}), nil
}

// What the relay says never quotes Infisical, because an answer can hold a secret.
var (
	// It gives the same answer for all of these.
	errLogin    = errors.New("it refused client_id with the client secret of the relay: one of them is wrong, the client secret is used up or too old, the identity is switched off, or the sign-in is locked after a few wrong tries. Correct that before the relay starts again, and wait until the lock is over, five minutes without other settings")
	errAddress  = errors.New("it does not let this computer sign in: its address is missing in the trusted IPs of the client secret")
	errToken    = errors.New("it no longer takes what it gave the relay at the sign-in: look at the limits for the access token of the relay's identity, such as the number of uses")
	errRefused  = errors.New("it refused the relay: the relay's identity is not in this project, its role does not allow to read this secret, or it may not come from this computer. Look at project_id, environment and path in the config too")
	errQuestion = errors.New("it does not understand the question: look at project_id, environment and path in the config")
	errHidden   = errors.New("the relay may see that the secret is there, but not its value: change that in the role of the relay's identity")
	errRedirect = errors.New("it sends the relay to another address: put the address where Infisical itself answers into url")
	errPoints   = errors.New("the secret holds a reference to another one, and the relay does not follow that: store the key itself there")
	errEmpty    = errors.New("the secret is there, but it is empty")
)

// Get returns the value of the secret.
func (s *store) Get(ctx context.Context, key string) (string, error) {
	token, err := s.start.Token(func() (string, error) { return s.signIn(ctx) })
	if err != nil {
		return "", err
	}
	var got struct {
		Secret *struct {
			Value  string `json:"secretValue"`
			Hidden bool   `json:"secretValueHidden"` // then the value is a text that says so
		} `json:"secret"`
	}
	status, err := s.ask(ctx, http.MethodGet, "/api/v4/secrets/"+key, url.Values{
		"projectId":   {s.cfg.ProjectID},
		"environment": {s.cfg.Environment},
		"secretPath":  {"/" + strings.Trim(s.cfg.Path, "/")},
		// The relay gets the secret with this name in this place, and nothing that it only points to.
		"expandSecretReferences": {"false"},
		"includeImports":         {"false"},
	}, http.Header{"Authorization": {"Bearer " + token}}, nil, &got)
	switch {
	case err != nil:
		return "", s.start.Failed(err)
	case status == http.StatusNotFound:
		return "", fmt.Errorf("%w: look at project_id, environment and path in the config too. An Infisical before 0.150.0 gives the same answer, because it does not know the question", secrets.ErrNotFound)
	case status == http.StatusUnauthorized:
		return "", errToken
	case status == http.StatusForbidden:
		return "", errRefused
	case status == http.StatusBadRequest || status == http.StatusUnprocessableEntity:
		return "", errQuestion
	case status != http.StatusOK || got.Secret == nil:
		return "", s.server.NotIt()
	case got.Secret.Hidden:
		return "", errHidden
	case got.Secret.Value == "":
		return "", errEmpty
	case reference.MatchString(got.Secret.Value):
		return "", errPoints
	}
	return got.Secret.Value, nil
}

// signIn gets the token for the questions of this start. It never tries twice, because Infisical
// locks the sign-in after a few wrong tries.
func (s *store) signIn(ctx context.Context) (string, error) {
	own, err := s.own.Resolve(ctx, s.cfg.Credential)
	if err != nil {
		return "", fmt.Errorf("the relay's own %w", err)
	}
	var got struct {
		Token string `json:"accessToken"`
	}
	status, err := s.ask(ctx, http.MethodPost, "/api/v1/auth/universal-auth/login", nil, nil, map[string]string{"clientId": s.cfg.ClientID, "clientSecret": own}, &got)
	switch {
	case err != nil:
		return "", err
	case status == http.StatusBadRequest || status == http.StatusUnauthorized || status == http.StatusUnprocessableEntity:
		return "", errLogin
	case status == http.StatusForbidden:
		return "", errAddress
	case status != http.StatusOK || got.Token == "":
		return "", s.server.NotIt()
	}
	guard.Own(got.Token)
	return got.Token, nil
}

func (s *store) ask(ctx context.Context, method, path string, query url.Values, header http.Header, body, out any) (status int, err error) {
	status, err = s.server.Ask(ctx, method, path, query, header, body, out)
	switch {
	case err != nil:
		return 0, err
	case status >= 300 && status < 400:
		return 0, errRedirect
	case status == http.StatusTooManyRequests || status >= 500:
		return 0, keyserver.ErrBusy
	}
	return status, nil
}

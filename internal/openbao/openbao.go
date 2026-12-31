// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package openbao reads the keys of devices from the customer's own OpenBao. The relay asks when it
// starts and keeps a key in memory only. It changes nothing there.
package openbao

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path"

	"github.com/besfort-ai/besfort/internal/config"
	"github.com/besfort-ai/besfort/internal/guard"
	"github.com/besfort-ai/besfort/internal/keyserver"
	"github.com/besfort-ai/besfort/internal/secrets"
)

var timeout = keyserver.Timeout // tests use a shorter one

const field = "token" // of a secret, holds the key of the device

// store reads secrets of version 2 of the key/value engine.
type store struct {
	cfg    config.OpenBao
	own    *secrets.Resolver // where the relay's own way into OpenBao is kept
	server *keyserver.Server
	start  keyserver.Start
}

// Add lets res find what begins with "openbao:", if the config names an OpenBao.
func Add(res *secrets.Resolver, cfg *config.Config) (*secrets.Resolver, error) {
	if cfg.OpenBao == nil {
		return res, nil
	}
	c := *cfg.OpenBao
	server, err := keyserver.New("OpenBao", "openbao", c.URL, c.PinSHA256, c.CAFile, timeout)
	if err != nil {
		return nil, err
	}
	return res.With("openbao", &store{cfg: c, own: res, server: server}), nil
}

// What the relay says never quotes OpenBao, because an answer can hold a secret.
var (
	errRefused  = errors.New("it refused the relay: the relay's own token there is old or wrong, or its policy does not allow to read this secret. Look at namespace, mount and folder in the config too")
	errLogin    = errors.New("it refused role_id with the secret id of the relay: one of them is wrong, or the secret id is used up or too old, or namespace is missing or wrong in the config. Correct that before the relay starts again, because OpenBao locks a role after a few wrong tries")
	errLocked   = errors.New("it does not let this role in, for one of two reasons. After a few wrong secret ids the role is locked: stop the relay, correct the secret id, and wait 15 minutes or unlock the role. Or AppRole is not on at auth/approle there: look at that, and at namespace in the config")
	errNoLogin  = errors.New("it has no way to sign in there: look at namespace in the config")
	errSealed   = errors.New("it is sealed or not ready, or an administrator has locked the namespace: somebody has to unseal it or unlock the namespace")
	errRedirect = errors.New("it sends the relay to another address: put the address of the active server into url. If it is there already, the active server is away or has changed")
	errField    = fmt.Errorf("the secret is there, but has no text in the field %q", field)
)

// Get returns the field "token" of the secret.
func (s *store) Get(ctx context.Context, key string) (string, error) {
	token, err := s.start.Token(func() (string, error) { return s.signIn(ctx) })
	if err != nil {
		return "", err
	}
	var got struct {
		Data struct {
			Data map[string]json.RawMessage `json:"data"`
		} `json:"data"`
	}
	switch status, err := s.ask(ctx, http.MethodGet, path.Join(s.cfg.MountOrDefault(), "data", s.cfg.Folder, key), token, nil, &got); {
	case err != nil:
		return "", s.start.Failed(err)
	case status == http.StatusNotFound:
		return "", fmt.Errorf("%w: look at namespace, mount and folder in the config too, and whether the engine is version 2", secrets.ErrNotFound)
	case status == http.StatusForbidden:
		return "", errRefused
	case status != http.StatusOK:
		return "", s.server.NotIt()
	}
	var value string
	if err := json.Unmarshal(got.Data.Data[field], &value); err != nil || value == "" {
		return "", errField
	}
	return value, nil
}

// signIn gets the token for the questions of this start.
func (s *store) signIn(ctx context.Context) (string, error) {
	own, err := s.own.Resolve(ctx, s.cfg.Credential)
	if err != nil {
		return "", fmt.Errorf("the relay's own %w", err)
	}
	if s.cfg.RoleID == "" {
		return own, nil
	}
	var got struct {
		Auth struct {
			Token string `json:"client_token"`
		} `json:"auth"`
	}
	status, err := s.ask(ctx, http.MethodPost, "auth/approle/login", "", map[string]string{"role_id": s.cfg.RoleID, "secret_id": own}, &got)
	switch {
	case err != nil:
		return "", err
	case status == http.StatusBadRequest:
		return "", errLogin
	case status == http.StatusForbidden:
		return "", errLocked
	case status == http.StatusNotFound:
		return "", errNoLogin
	case status != http.StatusOK || got.Auth.Token == "":
		return "", s.server.NotIt()
	}
	guard.Own(got.Auth.Token)
	return got.Auth.Token, nil
}

// ask sends one question. It reads the answer into out only when the status is 200.
func (s *store) ask(ctx context.Context, method, where, token string, body, out any) (status int, err error) {
	h := http.Header{"X-Vault-Request": {"true"}}
	if token != "" {
		h.Set("X-Vault-Token", token)
	}
	if s.cfg.Namespace != "" {
		h.Set("X-Vault-Namespace", s.cfg.Namespace)
	}
	status, err = s.server.Ask(ctx, method, "/v1/"+where, nil, h, body, out)
	switch {
	case err != nil:
		return 0, err
	case status >= 300 && status < 400:
		return 0, errRedirect
	case status == http.StatusServiceUnavailable:
		return 0, errSealed
	case status == http.StatusTooManyRequests || status >= 500:
		return 0, keyserver.ErrBusy
	}
	return status, nil
}

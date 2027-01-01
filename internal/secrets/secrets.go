// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package secrets resolves device credentials on the relay's own machine.
//
// A credential reference in the config names a backend and a key:
//
//	env:BESFORT_FGT_TOKEN       environment variable (tests and quick trials)
//	keychain:fortigate-fw1      macOS Keychain, service "besfort"
//	systemd:fortigate-fw1       systemd credential (LoadCredentialEncrypted=)
//	dpapi:fortigate-fw1         file encrypted by Windows (DPAPI)
//	file:fortigate-fw1          file in the folder of a container's secrets, not encrypted
//	openbao:fortigate-fw1       the customer's OpenBao (package openbao adds it)
//	infisical:fortigate-fw1     the customer's Infisical (package infisical adds it)
package secrets

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/besfort-ai/besfort/internal/guard"
)

// Store resolves one kind of credential reference.
type Store interface {
	// Get returns the secret stored under key.
	Get(ctx context.Context, key string) (string, error)
}

// Setter is a store that can save a secret.
type Setter interface {
	Set(ctx context.Context, key, value string) error
}

// Keeper is a store the relay can keep its own key in.
type Keeper interface {
	Store
	Setter
	// Has reports whether there is a secret under key.
	Has(ctx context.Context, key string) (bool, error)
	// Delete deletes a secret. Deleting one that is not there is no error.
	Delete(ctx context.Context, key string) error
}

// Dated is a store that knows since when a secret is in it.
type Dated interface {
	// Stored returns when the secret under key was stored. A zero time means that nobody knows.
	Stored(ctx context.Context, key string) (time.Time, error)
}

// ErrNotFound means the backend has no secret under that key.
var ErrNotFound = errors.New("there is no secret under this name")

// ErrForeign means that a file which the service needs is not its own. The folder of the service is
// right, so nothing else has to be set up again.
var ErrForeign = errors.New("it belongs to somebody else on this computer, they can change it, or it is a link")

// ErrUnsupported means the backend does not exist on this operating system.
var ErrUnsupported = errors.New("this place for keys is not on this system: keychain: is for macOS, dpapi: for Windows, systemd: for Linux")

var errBadKey = errors.New("this name can't be used for a credential")

var keyRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// RelayKey is the name of the relay's own key. The service file loads the key under it. When it
// is taken, the key gets a name that begins with it and a dash.
const RelayKey = "besfort-relay"

// ForDevice refuses a reference to a relay's own key. A device gets its credential sent, and the
// key stays on this computer. Windows takes upper case for the same name.
func ForDevice(ref string) error {
	if _, key, _ := strings.Cut(ref, ":"); ownKey(key) {
		return fmt.Errorf("the name %s, also with a dash and more behind it, is for the relay's own key: keep the token of the device under another name, for example fortigate-fw1", RelayKey)
	}
	return nil
}

// Resolver maps backend names to stores.
type Resolver struct {
	stores   map[string]Store
	mu       sync.Mutex
	tooShort int
}

// TooShort returns how many resolved secrets were too short or too simple for the guard to look for.
func (r *Resolver) TooShort() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.tooShort
}

// NewResolver returns a resolver with the backends of this operating system.
func NewResolver() *Resolver {
	return &Resolver{stores: map[string]Store{
		"env":      envStore{},
		"keychain": keychainStore{},
		"systemd":  systemdStore{},
		"dpapi":    dpapiStore{},
		"file":     fileStore{},
	}}
}

// With replaces or adds a backend.
func (r *Resolver) With(name string, s Store) *Resolver {
	r.stores[name] = s
	return r
}

// ErrBackend means the reference names no place the relay knows.
var ErrBackend = errors.New("the credential must begin with keychain:, dpapi:, systemd:, env:, file:, openbao: or infisical:, for example keychain:fortigate-fw1. " +
	"It says where the secret is kept and is never the secret itself")

// Parse splits "backend:key" and checks both parts. People also put the secret itself where the
// reference belongs, so no error of this package repeats the reference.
func Parse(ref string) (backend, key string, err error) {
	backend, key, ok := strings.Cut(ref, ":")
	if !ok || backend == "" || key == "" {
		return "", "", ErrBackend
	}
	if !keyRE.MatchString(key) {
		return "", "", errors.New("the name behind the colon in the credential may hold only letters, digits, dot, dash and underscore")
	}
	return backend, key, nil
}

// elsewhere is a store that can belong to another operating system.
type elsewhere interface{ elsewhere() bool }

// Check finds a mistake in a reference that shows without looking for the secret.
func (r *Resolver) Check(ref string) error {
	_, _, _, err := r.place(ref)
	return err
}

func (r *Resolver) place(ref string) (s Store, backend, key string, err error) {
	backend, key, err = Parse(ref)
	if err != nil {
		return nil, "", "", err
	}
	s, ok := r.stores[backend]
	if !ok {
		return nil, "", "", ErrBackend
	}
	if other, ok := s.(elsewhere); ok && other.elsewhere() {
		return nil, "", "", fmt.Errorf("credential in %s: %w", backend, ErrUnsupported)
	}
	return s, backend, key, nil
}

// hint says what to do when there is nothing under a name. It doesn't quote the name, because some people
// put the key itself there.
func hint(backend string, err error) string {
	if !errors.Is(err, ErrNotFound) {
		return ""
	}
	switch backend {
	case "env":
		return ". The variable is only there in the terminal where you set it: set it here, or start the relay from there"
	case "file":
		return ": put the key into a file with this name in " + FileFolder()
	case "keychain":
		return `: store the key with "besfort secret set" and the credential from the config`
	case "systemd":
		return ": store the key with systemd-creds, and name it in the unit with LoadCredentialEncrypted="
	}
	return "" // the others say it themselves
}

// Resolve returns the secret a reference points to.
func (r *Resolver) Resolve(ctx context.Context, ref string) (string, error) {
	s, backend, key, err := r.place(ref)
	if err != nil {
		return "", err
	}
	v, err := s.Get(ctx, key)
	if err != nil {
		return "", fmt.Errorf("credential in %s: %w%s", backend, err, hint(backend, err))
	}
	v = strings.TrimRight(v, "\r\n")
	if v == "" {
		if backend == "env" {
			return "", fmt.Errorf("credential in %s: the variable is empty: enter the key once more in this terminal", backend)
		}
		return "", fmt.Errorf("credential in %s: the secret is empty: store the key once more", backend)
	}
	if !guard.Own(v) { // so it never gets into an answer, an error or the audit file
		r.mu.Lock()
		r.tooShort++
		r.mu.Unlock()
	}
	return v, nil
}

// Stored returns when the secret that a reference points to was stored. A zero time means that nobody
// knows: not every place remembers it.
func (r *Resolver) Stored(ctx context.Context, ref string) time.Time {
	backend, key, err := Parse(ref)
	if err != nil {
		return time.Time{}
	}
	s, ok := r.stores[backend].(Dated)
	if !ok {
		return time.Time{}
	}
	at, err := s.Stored(ctx, key)
	if err != nil {
		return time.Time{} // the date is only a hint, so a missing one is never an error
	}
	return at
}

// Store returns the backend with that name.
func (r *Resolver) Store(backend string) (Store, bool) {
	s, ok := r.stores[backend]
	return s, ok
}

// exists is Has for a store that keeps every secret in a file.
func exists(path string) (bool, error) {
	_, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// hideName writes NAME for the key in the paths of a system error, because the stores name their
// files after it. Every method that returns such an error passes it through here.
func hideName(err error, key string) error {
	var paths []string
	if e := (*os.PathError)(nil); errors.As(err, &e) {
		paths = append(paths, e.Path)
	}
	if e := (*os.LinkError)(nil); errors.As(err, &e) {
		paths = append(paths, e.Old, e.New)
	}
	if len(paths) == 0 {
		return err
	}
	text := err.Error()
	for _, p := range paths {
		text = strings.ReplaceAll(text, p, filepath.Join(filepath.Dir(p), strings.ReplaceAll(filepath.Base(p), key, "NAME")))
	}
	return hiddenName{text, err}
}

type hiddenName struct {
	text string
	err  error
}

func (e hiddenName) Error() string { return e.text }
func (e hiddenName) Unwrap() error { return e.err }

type envStore struct{}

func (envStore) Get(_ context.Context, key string) (string, error) {
	v, ok := os.LookupEnv(key)
	if !ok {
		return "", ErrNotFound
	}
	return v, nil
}

// systemdStore reads credentials systemd passes to the service, decrypted, in
// $CREDENTIALS_DIRECTORY. Encrypt them with systemd-creds (TPM-bound where present).
type systemdStore struct{}

func (systemdStore) elsewhere() bool { return runtime.GOOS != "linux" }

func (systemdStore) Get(_ context.Context, key string) (string, error) {
	dir := os.Getenv("CREDENTIALS_DIRECTORY")
	if dir == "" {
		return "", errors.New("CREDENTIALS_DIRECTORY is not set; run the relay as a systemd service with LoadCredentialEncrypted=")
	}
	if !keyRE.MatchString(key) || !filepath.IsLocal(key) {
		return "", errBadKey
	}
	b, err := os.ReadFile(filepath.Join(dir, key)) //nolint:gosec // key is checked above: one plain file name

	if errors.Is(err, os.ErrNotExist) {
		return "", ErrNotFound
	}
	return string(b), hideName(err, key)
}

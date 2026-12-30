// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package secrets

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Tests replace these.
var (
	// credstore is where systemd looks for LoadCredentialEncrypted= by itself.
	credstore = "/etc/credstore.encrypted" //nolint:gosec // a folder, not a credential
	// dates is where root leaves the day on which a secret was stored. The service can't look into
	// credstore, and the file that systemd gives it is new at each start.
	dates = "/etc/besfort/relay/stored"
	root  = func() bool { return os.Geteuid() == 0 }
)

func (s systemdStore) Set(ctx context.Context, key, value string) error {
	if value == "" {
		return errors.New("systemd: empty secret")
	}
	if !keyRE.MatchString(key) {
		return errBadKey
	}
	if !root() {
		return errors.New("systemd: only root can store credentials, so run this with sudo")
	}
	if err := os.MkdirAll(credstore, 0o700); err != nil {
		return err
	}
	path := filepath.Join(credstore, key)
	cmd := exec.CommandContext(ctx, "systemd-creds", "encrypt", "--name="+key, "-", path) //nolint:gosec // G204: a fixed program; the key is checked above and is its own argument, no shell
	cmd.Stdin = strings.NewReader(value)
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("systemd: systemd-creds did not store the secret (it needs systemd 251 or newer): %w", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return hideName(err, key)
	}
	return s.remember(key, time.Now())
}

// remember writes down when a secret was stored. Without it only the hint about its age is missing,
// so no fault here is an error. An older date must not stay, because it would be wrong.
func (systemdStore) remember(key string, at time.Time) error {
	path := filepath.Join(dates, key)
	err := os.Remove(path)
	if _, there := os.Lstat(path); there == nil {
		return fmt.Errorf("the secret is stored, but the date of the old one is still there: %w", hideName(err, key))
	}
	if MakeFolder(filepath.Dir(dates)) != nil || MakeFolder(dates) != nil { // the first one is the config's, and stays closed
		return nil
	}
	if os.WriteFile(path, []byte(at.UTC().Format(time.RFC3339)+"\n"), 0o600) == nil {
		// The service has to read them, whatever umask root has. They hold only names and days.
		_, _ = os.Chmod(dates, 0o755), os.Chmod(path, 0o644) //nolint:gosec // see above
	}
	return nil
}

func (systemdStore) Stored(_ context.Context, key string) (time.Time, error) {
	if !keyRE.MatchString(key) {
		return time.Time{}, errBadKey
	}
	b, err := os.ReadFile(filepath.Join(dates, key))
	if err != nil {
		return time.Time{}, hideName(err, key)
	}
	return time.Parse(time.RFC3339, strings.TrimSpace(string(b)))
}

// Open decrypts a stored secret for root, in a command outside of the service. The service itself uses Get.
func (systemdStore) Open(ctx context.Context, key string) (string, error) {
	if !keyRE.MatchString(key) {
		return "", errBadKey
	}
	if !root() {
		return "", errors.New("systemd: only root can read the stored credentials, so run this with sudo")
	}
	path := filepath.Join(credstore, key)
	if there, err := exists(path); err != nil {
		return "", hideName(err, key)
	} else if !there {
		return "", ErrNotFound
	}
	b, err := exec.CommandContext(ctx, "systemd-creds", "decrypt", "--name="+key, path, "-").Output() //nolint:gosec // G204: as in Set
	if err != nil {
		return "", fmt.Errorf("systemd: systemd-creds did not decrypt the secret: %w", err)
	}
	return string(b), nil
}

// Has looks at the stored file, because Get only works inside the service.
func (s systemdStore) Has(_ context.Context, key string) (bool, error) {
	there, err := exists(filepath.Join(credstore, key))
	return there, hideName(err, key)
}

func (s systemdStore) Delete(_ context.Context, key string) error {
	if !keyRE.MatchString(key) {
		return errBadKey
	}
	_ = os.Remove(filepath.Join(dates, key)) // a date without a secret does no harm
	err := os.Remove(filepath.Join(credstore, key))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return hideName(err, key)
}

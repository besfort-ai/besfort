// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/besfort-ai/besfort/internal/secrets"
)

// storeOf makes this system keep its keys in store until the test is over.
func storeOf(t *testing.T, store secrets.Store) {
	t.Helper()
	before := openStores
	t.Cleanup(func() { openStores = before })
	openStores = func() *secrets.Resolver { return secrets.NewResolver().With(ownStore[runtime.GOOS], store) }
}

// pairOf reads a stored key and a certificate, and says whether they belong together.
func pairOf(t *testing.T, stored, file string) (*rsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(stored)
	if err != nil {
		t.Fatal("the stored key is not base64")
	}
	key, err := x509.ParsePKCS8PrivateKey(raw)
	if err != nil {
		t.Fatal("the stored key can't be read")
	}
	der, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if private, ok := key.(*rsa.PrivateKey); ok && private.PublicKey.Equal(c.PublicKey) {
		return private, c
	}
	t.Fatal("the certificate doesn't belong to the stored key")
	return nil, nil
}

// noneOf fails when a text has a piece of the key, as it is stored or in another form.
func noneOf(t *testing.T, what, text, stored string) {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(stored)
	if err != nil || len(stored) < 2000 {
		t.Fatalf("no key to look for: %v", err)
	}
	inHex := hex.EncodeToString(raw)
	for i := 0; i+24 <= len(inHex); i += 24 {
		if strings.Contains(strings.ToLower(text), inHex[i:i+24]) {
			t.Fatalf("%s holds a piece of the key in hex", what)
		}
	}
	for i := 0; i+24 <= len(stored); i += 12 {
		if strings.Contains(text, stored[i:i+24]) {
			t.Fatalf("%s holds a piece of the key", what)
		}
	}
}

func TestEntraKey(t *testing.T) {
	keys, dir := t.TempDir(), filepath.Join(t.TempDir(), "new")
	storeOf(t, folderStore(keys))
	cfg, file, place := filepath.Join(dir, "config.json"), filepath.Join(dir, "entra-office.cer"), ownStore[runtime.GOOS]
	out, errOut, code := runCLI(t, "--config", cfg, "entra-key", "office")
	if code != 0 || errOut != "" {
		t.Fatalf("%d %s", code, errOut)
	}
	stored, err := os.ReadFile(filepath.Join(keys, "entra-office"))
	if err != nil {
		t.Fatal(err)
	}
	_, c := pairOf(t, string(stored), file)
	noneOf(t, "the output", out, string(stored))
	for _, want := range []string{"under " + place + ":entra-office.\n", "in the file " + file + " and ends on " + c.NotAfter.Local().Format("2 Jan 2006"), "Upload certificate. Choose this file."} {
		if !strings.Contains(out, want) {
			t.Errorf("%q is missing in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "LoadCredentialEncrypted=entra-office") != (runtime.GOOS == "linux") {
		t.Errorf("the line for systemd: %s", out)
	}
	if left, err := os.ReadDir(dir); err != nil || len(left) != 1 {
		t.Errorf("besides the certificate there is: %v %v", left, err)
	}
	if st, err := os.Stat(file); err != nil || runtime.GOOS != "windows" && st.Mode().Perm() != 0o644 {
		t.Errorf("the service has to read the certificate: %v %v", st.Mode(), err)
	}

	// Nothing is ever replaced.
	unchanged := func(what string, files int) {
		t.Helper()
		if now, err := os.ReadFile(filepath.Join(keys, "entra-office")); err != nil || !bytes.Equal(now, stored) {
			t.Errorf("%s: the key is another one now", what)
		}
		all, err := os.ReadDir(keys)
		if err != nil || len(all) != files {
			t.Errorf("%s: %d keys, want %d", what, len(all), files)
		}
	}
	certificate, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if out, errOut, code := runCLI(t, "--config", cfg, "entra-key", "office"); code != 1 || out != "" || !strings.Contains(errOut, "there is already a key entra-office in "+place) || !strings.Contains(errOut, "besfort entra-key office-2\n") {
		t.Errorf("a key that is there: %d %s%s", code, out, errOut)
	}
	if now, err := os.ReadFile(file); err != nil || !bytes.Equal(now, certificate) {
		t.Errorf("the certificate is another one now: %v", err)
	}
	unchanged("a key that is there", 1)
	other := filepath.Join(dir, "entra-shop.cer")
	if err := os.WriteFile(other, []byte("something of mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, errOut, code := runCLI(t, "--config", cfg, "entra-key", "shop"); code != 1 || out != "" || !strings.Contains(errOut, "there is already a file "+other+", so nothing was changed") || !strings.Contains(errOut, "besfort entra-key shop-2. ") {
		t.Errorf("a file that is there: %d %s%s", code, out, errOut)
	}
	if now, err := os.ReadFile(other); err != nil || string(now) != "something of mine" {
		t.Errorf("the file was changed: %q %v", now, err)
	}
	unchanged("a file that is there", 1)
	if runtime.GOOS != "windows" { // where links need a right of their own
		target := filepath.Join(t.TempDir(), "elsewhere")
		if err := os.Symlink(target, filepath.Join(dir, "entra-link.cer")); err != nil {
			t.Fatal(err)
		}
		if _, errOut, code := runCLI(t, "--config", cfg, "entra-key", "link"); code != 1 || !strings.Contains(errOut, "there is already a file") {
			t.Errorf("a link that leads nowhere: %d %s", code, errOut)
		}
		if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("the certificate went to where a link leads: %v", err)
		}
		unchanged("a link", 1)
	}
	if _, errOut, code := runCLI(t, "--config", cfg, "entra-key", "office-2"); code != 0 {
		t.Errorf("a second key: %d %s", code, errOut)
	}
	unchanged("a second key", 2)
}

func TestEntraKeyWithAWrongName(t *testing.T) {
	keys, dir := t.TempDir(), t.TempDir()
	storeOf(t, folderStore(keys))
	for _, name := range []string{"", "Office", "../office", "office.cer", "a b", "-x", "ö", strings.Repeat("a", 64), "keychain:office", "Pasted-7Hs2kW9c"} {
		if out, errOut, code := runCLI(t, "--config", filepath.Join(dir, "config.json"), "entra-key", name); code != 1 || out != "" || !strings.Contains(errOut, "the name may have only") || strings.Contains(errOut, "7Hs2") {
			t.Errorf("%q: %d %s%s", name, code, out, errOut)
		}
	}
	for _, args := range [][]string{{"entra-key"}, {"entra-key", "office", "shop"}} {
		if _, errOut, code := runCLI(t, append([]string{"--config", filepath.Join(dir, "config.json")}, args...)...); code != 1 || !strings.Contains(errOut, "usage: besfort entra-key NAME") {
			t.Errorf("%q: %d %s", args, code, errOut)
		}
	}
	for _, folder := range []string{keys, dir} {
		if left, err := os.ReadDir(folder); err != nil || len(left) != 0 {
			t.Errorf("something was written: %v %v", left, err)
		}
	}
}

// Without its certificate, a key is never stored.
func TestEntraKeyWithoutARoomForTheCertificate(t *testing.T) {
	keys, dir := t.TempDir(), t.TempDir()
	storeOf(t, folderStore(keys))
	blocked := filepath.Join(dir, "file")
	if err := os.WriteFile(blocked, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	folders := []string{blocked}
	if os.Geteuid() != 0 && runtime.GOOS != "windows" { // root can write everywhere, and Windows has other rights
		closed := filepath.Join(dir, "closed")
		if err := os.Mkdir(closed, 0o500); err != nil {
			t.Fatal(err)
		}
		folders = append(folders, closed)
	}
	for _, folder := range folders {
		if out, errOut, code := runCLI(t, "--config", filepath.Join(folder, "config.json"), "entra-key", "office"); code != 1 || out != "" || errOut == "" {
			t.Errorf("%s: %d %s%s", folder, code, out, errOut)
		}
	}
	if left, err := os.ReadDir(keys); err != nil || len(left) != 0 {
		t.Errorf("a key was stored: %v %v", left, err)
	}
}

// badStore can't do what it is asked for. It keeps what it was given.
type badStore struct {
	folderStore
	look, store, remove error
	during              func()
	got                 string
	stopped             bool // Delete was asked with a context that had ended
}

func (b *badStore) Has(ctx context.Context, key string) (bool, error) {
	if b.look != nil {
		return false, b.look
	}
	return b.folderStore.Has(ctx, key)
}

func (b *badStore) Set(ctx context.Context, key, value string) error {
	b.got = value
	_ = b.folderStore.Set(ctx, key, value[:100]) // half of it is there
	if b.during != nil {
		b.during()
	}
	if b.store != nil {
		// Only somebody who knows this key can see that this is one: in short words, and without the beginning that all keys share.
		var words []string
		for part := range slices.Chunk([]byte(value[200:]), 8) {
			words = append(words, string(part))
		}
		return errors.Join(b.store, errors.New("line 1: "+strings.Join(words, " ")))
	}
	return nil
}

func (b *badStore) Delete(ctx context.Context, key string) error {
	b.stopped = ctx.Err() != nil
	if b.remove != nil {
		return b.remove
	}
	return b.folderStore.Delete(ctx, key)
}

func TestEntraKeyThatCanNotBeStored(t *testing.T) {
	keys, dir := t.TempDir(), t.TempDir()
	cfg := filepath.Join(dir, "config.json")
	empty := func(what string, folders ...string) {
		t.Helper()
		for _, folder := range folders {
			if left, err := os.ReadDir(folder); err != nil || len(left) != 0 {
				t.Errorf("%s: left behind: %v %v", what, left, err)
			}
		}
	}
	s := &badStore{folderStore: folderStore(keys), look: errors.New("it is locked")}
	storeOf(t, s)
	if out, errOut, code := runCLI(t, "--config", cfg, "entra-key", "office"); code != 1 || out != "" || !strings.Contains(errOut, "no key was made, because the relay can't look into the place for keys: it is locked") {
		t.Errorf("a store that is locked: %d %s%s", code, out, errOut)
	}
	empty("a store that is locked", keys, dir)

	s.look, s.store = nil, errors.New("it is full")
	out, errOut, code := runCLI(t, "--config", cfg, "entra-key", "office")
	if code != 1 || out != "" || !strings.Contains(errOut, "the key could not be stored, so there is no certificate either") {
		t.Errorf("a store that is full: %d %s%s", code, out, errOut)
	}
	noneOf(t, "the error", strings.ReplaceAll(errOut, " ", ""), s.got)
	empty("a store that is full", keys, dir)

	s.remove = errors.New("it is closed")
	if _, errOut, code := runCLI(t, "--config", cfg, "entra-key", "office"); code != 1 || !strings.Contains(errOut, "A part of the key can still be in "+ownStore[runtime.GOOS]+" under the name entra-office: it is closed") {
		t.Errorf("half a key that stays: %d %s", code, errOut)
	}
	empty("half a key that stays", dir)

	// Somebody presses Ctrl+C in the middle.
	ctx, stop := context.WithCancel(t.Context())
	*s = badStore{folderStore: folderStore(t.TempDir()), store: context.Canceled, during: stop}
	var text bytes.Buffer
	if err := cmdEntraKey(ctx, cfg, []string{"office"}, &text); err == nil || s.stopped || text.Len() > 0 {
		t.Errorf("stopped: %v, and the half key was deleted with a context that had ended: %v", err, s.stopped)
	}
	empty("stopped", dir, string(s.folderStore))
}

// Two that run at once with the same name: one key and its own certificate.
func TestEntraKeyTwiceAtOnce(t *testing.T) {
	keys, dir := t.TempDir(), t.TempDir()
	storeOf(t, folderStore(keys))
	var all sync.WaitGroup
	results := make([]error, 4)
	for i := range results {
		all.Go(func() {
			results[i] = cmdEntraKey(t.Context(), filepath.Join(dir, "config.json"), []string{"office"}, new(bytes.Buffer))
		})
	}
	all.Wait()
	good := 0
	for _, err := range results {
		if err == nil {
			good++
		}
	}
	stored, err := os.ReadFile(filepath.Join(keys, "entra-office"))
	if good != 1 || err != nil {
		t.Fatalf("%d made a key: %v %v", good, results, err)
	}
	pairOf(t, string(stored), filepath.Join(dir, "entra-office.cer"))
}

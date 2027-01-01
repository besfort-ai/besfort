// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"strings"
	"testing"

	"github.com/besfort-ai/besfort/internal/change/passkey"
	"github.com/besfort-ai/besfort/internal/change/passkey/browser"
)

func TestApproverCheck(t *testing.T) {
	const page = "https://approve.example.com"
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b := &browser.Browser{Key: key, Origin: page}
	other := &browser.Browser{Key: otherKey, Origin: page}

	text := []byte("summary: add rule\ncommit: abcdef\n")
	sum := sha256.Sum256(text)
	good := b.Sign(sum[:])

	type question struct {
		Page      string         `json:"page"`
		ID        string         `json:"id"`
		PublicKey string         `json:"public_key"`
		Text      []byte         `json:"text"`
		Signed    passkey.Signed `json:"signed"`
	}
	base := question{
		Page:      page,
		ID:        b.ID(),
		PublicKey: b.Public(),
		Text:      text,
		Signed:    good,
	}
	ask := func(raw []byte) (int, string, string) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"approver", "check"}, bytes.NewReader(raw), &stdout, &stderr)
		return code, stdout.String(), stderr.String()
	}
	marshal := func(t *testing.T, q question) []byte {
		t.Helper()
		raw, err := json.Marshal(q)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}

	t.Run("valid signature", func(t *testing.T) {
		code, stdout, stderr := ask(marshal(t, base))
		if code != 0 || stdout != "This passkey signed this text.\n" || stderr != "" {
			t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
	})

	t.Run("page with uppercase and default port", func(t *testing.T) {
		q := base
		q.Page = "https://APPROVE.EXAMPLE.COM:443"
		code, stdout, stderr := ask(marshal(t, q))
		if code != 0 || stdout != "This passkey signed this text.\n" || stderr != "" {
			t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
	})

	t.Run("tampered text", func(t *testing.T) {
		q := base
		q.Text = []byte("summary: remove rule\ncommit: abcdef\n")
		code, stdout, stderr := ask(marshal(t, q))
		if code == 0 || stdout != "" || !strings.Contains(stderr, "signed something else") {
			t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
	})

	t.Run("wrong key", func(t *testing.T) {
		q := base
		q.Signed = other.Sign(sum[:])
		code, stdout, stderr := ask(marshal(t, q))
		if code == 0 || stdout != "" || stderr == "" {
			t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}

		forged := other.Sign(sum[:])
		forged.ID = b.ID()
		q.Signed = forged
		code, stdout, stderr = ask(marshal(t, q))
		if code == 0 || stdout != "" || !strings.Contains(stderr, "signature is wrong") {
			t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
	})

	t.Run("wrong page", func(t *testing.T) {
		q := base
		q.Page = "https://other.example.com"
		code, stdout, stderr := ask(marshal(t, q))
		if code == 0 || stdout != "" || !strings.Contains(stderr, "another address") {
			t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}

		q.Page = "http://approve.example.com"
		code, stdout, stderr = ask(marshal(t, q))
		if code == 0 || stdout != "" || stderr == "" {
			t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
	})

	t.Run("without user verification", func(t *testing.T) {
		noUV := *b
		noUV.Flags = 0x01
		q := base
		q.Signed = noUV.Sign(sum[:])
		code, stdout, stderr := ask(marshal(t, q))
		if code == 0 || stdout != "" || !strings.Contains(stderr, "without a fingerprint") {
			t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
	})

	t.Run("malformed json", func(t *testing.T) {
		validRaw := marshal(t, base)
		withUnknown := bytes.Replace(validRaw, []byte(`{"page":`), []byte(`{"extra":1,"page":`), 1)
		withTrailing := append(bytes.Clone(validRaw), []byte(" {}")...)
		emptyText := base
		emptyText.Text = nil

		for name, raw := range map[string][]byte{
			"empty":         nil,
			"invalid":       []byte("{not json"),
			"unknown field": withUnknown,
			"trailing json": withTrailing,
			"empty text":    marshal(t, emptyText),
		} {
			code, stdout, stderr := ask(raw)
			if code == 0 || stdout != "" || !strings.Contains(stderr, "the question can't be read") {
				t.Errorf("%s: code=%d stdout=%q stderr=%q", name, code, stdout, stderr)
			}
		}
	})

	t.Run("size limit", func(t *testing.T) {
		tooBig := bytes.Repeat([]byte(" "), (1<<20)+1)
		code, stdout, stderr := ask(tooBig)
		if code == 0 || stdout != "" || !strings.Contains(stderr, "the question can't be read") {
			t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
	})

	t.Run("extra argument rejected", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"approver", "check", "extra"}, bytes.NewReader(marshal(t, base)), &stdout, &stderr)
		if code == 0 || stdout.String() != "" || !strings.Contains(stderr.String(), "usage: besfort approver") {
			t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
		}
	})
}

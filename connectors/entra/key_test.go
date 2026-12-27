// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package entra_test

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"regexp"
	"testing"
	"time"

	"github.com/besfort-ai/relay/connectors/entra"
)

func TestNewKey(t *testing.T) {
	now := time.Date(2028, 2, 29, 12, 0, 0, 0, time.UTC)
	text, der, ends, err := entra.NewKey(now)
	if err != nil {
		t.Fatal(err)
	}
	// The keychain of macOS gets it in one line between quotes, with the names around it.
	if !regexp.MustCompile(`^[A-Za-z0-9+/]+=*$`).MatchString(text) || len(text) > 2500 {
		t.Errorf("%d characters, or one that doesn't fit into every store", len(text))
	}
	key, ok := must(x509.ParsePKCS8PrivateKey(must(base64.StdEncoding.DecodeString(text)))).(*rsa.PrivateKey)
	if !ok || key.N.BitLen() != 3072 {
		t.Fatalf("not an RSA key with 3072 bits: %T", key)
	}
	c := must(x509.ParseCertificate(der))
	if !key.PublicKey.Equal(c.PublicKey) || c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) != nil || c.SignatureAlgorithm != x509.SHA256WithRSA {
		t.Errorf("the certificate doesn't belong to the key, or has another signature: %v", c.SignatureAlgorithm)
	}
	if want := time.Date(2030, 3, 1, 12, 0, 0, 0, time.UTC); !c.NotAfter.Equal(want) || !ends.Equal(want) || !c.NotBefore.Equal(now.Add(-time.Hour)) {
		t.Errorf("good from %v to %v, and it says %v", c.NotBefore, c.NotAfter, ends)
	}
	if c.IsCA || c.KeyUsage != x509.KeyUsageDigitalSignature || c.Subject.String() != "CN=Besfort relay" || c.Issuer.String() != c.Subject.String() || c.SerialNumber.Sign() <= 0 {
		t.Errorf("the certificate can do more, or says more than it should: %v %v %v", c.IsCA, c.KeyUsage, c.Subject)
	}
	other, otherDER, _, err := entra.NewKey(now)
	if err != nil || other == text || must(x509.ParseCertificate(otherDER)).SerialNumber.Cmp(c.SerialNumber) == 0 {
		t.Errorf("the same key or number twice: %v", err)
	}
	// The connector takes both.
	cfg := usual
	cfg.Key, cfg.Certificate = key, c
	if _, err := entra.NewClient(cfg); err != nil {
		t.Error(err)
	}
}

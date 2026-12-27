// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package entra

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"math/big"
	"time"
)

const (
	keySize    = 3072 // bits
	validYears = 2
	// before is how long the certificate is good already when it is made. Another clock can be a bit behind.
	before = time.Hour
)

// NewKey makes a key and its certificate. The key is in PKCS#8 form and base64, one line of about 2,400 letters, digits,
// +, / and =, because every place for keys can keep that. The certificate is in DER form. It names nobody: Microsoft gets it.
func NewKey(now time.Time) (key string, certificate []byte, ends time.Time, err error) {
	private, err := rsa.GenerateKey(rand.Reader, keySize)
	if err != nil {
		return "", nil, ends, err
	}
	number, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return "", nil, ends, err
	}
	template := &x509.Certificate{
		SerialNumber: number.Add(number, big.NewInt(1)), Subject: pkix.Name{CommonName: "Besfort relay"},
		NotBefore: now.Add(-before), NotAfter: now.AddDate(validYears, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, BasicConstraintsValid: true, SignatureAlgorithm: x509.SHA256WithRSA,
	}
	if certificate, err = x509.CreateCertificate(rand.Reader, template, template, private.Public(), private); err != nil {
		return "", nil, ends, err
	}
	raw, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		return "", nil, ends, err
	}
	return base64.StdEncoding.EncodeToString(raw), certificate, template.NotAfter, nil
}

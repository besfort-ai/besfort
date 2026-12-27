// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package entra

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"strings"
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

// ReadKey reads a key in the form of NewKey. No error says anything about what is there instead.
func ReadKey(text string) (crypto.Signer, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(text))
	if err == nil {
		if key, err := x509.ParsePKCS8PrivateKey(raw); err == nil {
			if signer, ok := key.(crypto.Signer); ok {
				return signer, nil
			}
		}
	}
	return nil, errors.New("what is stored as its key is no key that the relay can read. It has to be the one that besfort entra-key stored, or an RSA key in PKCS#8 form and base64, in one line")
}

// ReadCertificate reads a certificate in DER or PEM form.
func ReadCertificate(b []byte) (*x509.Certificate, error) {
	if block, _ := pem.Decode(b); block != nil && block.Type == "CERTIFICATE" {
		b = block.Bytes
	}
	c, err := x509.ParseCertificate(b)
	if err != nil {
		return nil, errors.New("the file in certificate_file holds no certificate. It has to be the one that besfort entra-key wrote")
	}
	return c, nil
}

// NoKey stands in for the key of a certificate as long as nobody has looked for the key. It signs nothing.
func NoKey(c *x509.Certificate) crypto.Signer { return noKey{c.PublicKey} }

type noKey struct{ public crypto.PublicKey }

func (k noKey) Public() crypto.PublicKey { return k.public }

func (noKey) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("there is no key")
}

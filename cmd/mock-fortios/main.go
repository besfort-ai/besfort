// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Command mock-fortios serves the mock FortiOS REST API over HTTPS on this
// machine, so the relay can be tried without a FortiGate. Development only:
// it is not part of release packages.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/besfort-ai/besfort/internal/devicetls"
	"github.com/besfort-ai/besfort/mock/fortios"
)

func main() {
	addr := flag.String("listen", "127.0.0.1:8443", "address to listen on (keep it on localhost)")
	version := flag.String("version", strings.TrimPrefix(fortios.Version, "v"), "version of FortiOS that the answers name, such as 7.6.8 or 8.0.3; from 7.6.0 on they also have new fields from Fortinet's command reference")
	flag.Parse()
	if err := fortios.CheckVersion(*version); err != nil {
		log.Fatal(err)
	}
	token := os.Getenv("MOCK_FORTIOS_TOKEN")
	if token == "" {
		b := make([]byte, 15)
		if _, err := rand.Read(b); err != nil {
			log.Fatal(err)
		}
		token = hex.EncodeToString(b)
	}
	srv, err := fortios.New(token)
	if err != nil {
		log.Fatal(err)
	}
	srv.Version = "v" + strings.TrimPrefix(*version, "v")
	cert, err := selfSigned()
	if err != nil {
		log.Fatal(err)
	}
	sum := sha256.Sum256(cert.Certificate[0])
	fmt.Printf("Mock FortiOS %s on https://%s\n  token:      %s\n  pin_sha256: %s\n", srv.Version, *addr, token, devicetls.FormatPin(sum[:]))
	hs := &http.Server{
		Addr:              *addr,
		Handler:           srv,
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
		ReadHeaderTimeout: 10 * time.Second,
	}
	log.Fatal(hs.ListenAndServeTLS("", ""))
}

func selfSigned() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "FGVMLAB000000001", Organization: []string{"Mock FortiOS"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

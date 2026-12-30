// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package secrettest

import "strings"

// Key is a private key as a program writes it into a text.
type Key struct {
	Kind string
	Text string // the whole key, with line breaks
}

// PrivateKeys are keys in each format that package secret knows by its form, with body in the place of what nobody may see. No program
// takes them for real ones. The first line is put together here, so that a search for secrets in this code finds none.
func PrivateKeys(body string) []Key {
	block := func(kind string) Key {
		return Key{kind, "-----BEGIN " + kind + "-----\n" + body + "\n" + body + "\n-----END " + kind + "-----\n"}
	}
	ssh2 := "SSH2 ENCRYPTED " + "PRIVATE KEY"
	putty := func(version, encryption string) Key {
		return Key{"PuTTY " + version + " " + encryption, "PuTTY-User-" + "Key-File-" + version + ": ssh-ed25519\nEncryption: " + encryption + "\nComment: made up\nPublic-Lines: 1\nAAAA\n" +
			"Private-" + "Lines: 2\n" + body + "\n" + body + "\nPrivate-" + "MAC: 00\n"}
	}
	return []Key{
		block("OpenVPN " + "Static key V1"),
		block("OpenVPN " + "tls-crypt-v2 client key"),
		block("OpenVPN " + "tls-crypt-v2 server key"),
		block("OpenVPN " + "auth-token server key"),
		block("PRIVATE " + "KEY"),
		block("ENCRYPTED " + "PRIVATE KEY"),
		block("RSA " + "PRIVATE KEY"),
		block("EC " + "PRIVATE KEY"),
		block("TSS2 " + "PRIVATE KEY"),
		block("OPENSSH " + "PRIVATE KEY"),
		block("PGP " + "PRIVATE KEY BLOCK"),
		block("PGP " + "SECRET KEY BLOCK"),
		{ssh2, "---- BEGIN " + ssh2 + " ----\nComment: \"made up\"\n" + body + "\n---- END " + ssh2 + " ----\n"},
		putty("2", "none"),
		putty("3", "aes256-cbc"),
		{"WireGuard " + "PrivateKey", "[Interface]\nPrivate" + "Key = " + wireGuard(body) + "\nListenPort = 51820\n"},
		{"WireGuard " + "PresharedKey", "[Peer]\nPreshared" + "Key = " + wireGuard(body) + "\nAllowedIPs = 192.0.2.0/24\n"},
	}
}

// wireGuard makes body as long as a key of WireGuard, which has 43 signs and a "=".
func wireGuard(body string) string { return (body + strings.Repeat("k7Q", 15))[:43] + "=" }

// PublicKeys are texts that look similar and that everybody may read.
var PublicKeys = []string{
	"-----BEGIN CERTIFICATE-----\nTUFERSBVUA==\n-----END CERTIFICATE-----\n",
	"-----BEGIN CERTIFICATE REQUEST-----\nTUFERSBVUA==\n-----END CERTIFICATE REQUEST-----\n",
	"-----BEGIN X509 CRL-----\nTUFERSBVUA==\n-----END X509 CRL-----\n",
	"-----BEGIN PUBLIC KEY-----\nTUFERSBVUA==\n-----END PUBLIC KEY-----\n",
	"-----BEGIN RSA PUBLIC KEY-----\nTUFERSBVUA==\n-----END RSA PUBLIC KEY-----\n",
	"-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nTUFERSBVUA==\n=AAAA\n-----END PGP PUBLIC KEY BLOCK-----\n",
	"---- BEGIN SSH2 PUBLIC KEY ----\nComment: \"made up\"\nTUFERSBVUA==\n---- END SSH2 PUBLIC KEY ----\n",
	"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITUFERSBVUA made@up",
	"[Peer]\nPublicKey = mC8zq0pYt3Kf7dLw2Xn9Vb4Rj6Hs1Ga5Ue8To0Ic3E0=\nAllowedIPs = 192.0.2.0/24\n",
	"SHA256:mC8zq0pYt3Kf7dLw2Xn9Vb4Rj6Hs1Ga5Ue8To0Ic3E0",
	"SHA256 Fingerprint=3F:9A:11:C0:5E:77:21:AB:00:12:34:56:78:9A:BC:DE:F0:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF",
	"OpenVPN static key V1 is in use", "The private key begins with a line of its own", "PuTTY user key file",
}

// Inside are the ways in which a key stands in a text. Each one keeps something of the key that nobody may see.
var Inside = map[string]func(key string) string{
	"whole":               func(key string) string { return key },
	"in the middle":       func(key string) string { return "remote 192.0.2.1 1194\nverb 3 " + key + "cipher AES-256-GCM\n" },
	"cut off":             func(key string) string { return key[:strings.LastIndex(key, Value)+len(Value)] },
	"escaped line breaks": func(key string) string { return strings.ReplaceAll(key, "\n", `\n`) },
	"escaped twice":       func(key string) string { return strings.ReplaceAll(key, "\n", `\\r\\n`) },
	"Windows line breaks": func(key string) string { return strings.ReplaceAll(key, "\n", "\r\n") },
	"on one line":         func(key string) string { return strings.ReplaceAll(key, "\n", " ") },
	"small letters":       strings.ToLower,
	"behind a certificate": func(key string) string {
		return "-----BEGIN CERTIFICATE-----\nTUFERSBVUA==\n-----END CERTIFICATE-----\n" + key
	},
}

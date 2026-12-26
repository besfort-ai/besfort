// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package snmp

import (
	"bytes"
	"fmt"
	"maps"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestRealServer asks the snmpd of Net-SNMP, if it is installed. The operating system says what
// the right answer is. Before version 5.8 snmpd knows none of the sign-ins that the relay has.
func TestRealServer(t *testing.T) {
	program, err := exec.LookPath("snmpd")
	if err != nil {
		t.Skip("snmpd is not installed")
	}
	about, err := exec.Command(program, "-v").CombinedOutput()
	if err != nil {
		t.Fatalf("snmpd does not tell its version: %v %s", err, about)
	}
	var major, minor int
	_, version, _ := strings.Cut(string(about), "version:")
	if _, err := fmt.Sscanf(strings.TrimSpace(version), "%d.%d", &major, &minor); err != nil {
		t.Fatalf("snmpd has the version %q", about)
	}
	if major < 5 || major == 5 && minor < 8 {
		t.Skipf("this snmpd is older than 5.8: %s", strings.TrimSpace(string(about)))
	}
	free, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := free.LocalAddr().String()
	_ = free.Close()
	dir := t.TempDir()
	file := filepath.Join(dir, "test.conf")
	text := fmt.Sprintf("agentaddress udp:%s\nsysName real\nrocommunity readable 127.0.0.1\n", address)
	for _, user := range []string{"SHA AES", "SHA-224 AES", "SHA-256 AES", "SHA-256 AES-256", "SHA-384 AES-256", "SHA-512 AES-256"} {
		var auth, priv string
		_, _ = fmt.Sscan(user, &auth, &priv)
		text += fmt.Sprintf("createUser %s%s %s %q %s %q\nrouser %s%s authpriv\n", auth, priv, auth, first, priv, second, auth, priv)
	}
	text += fmt.Sprintf("createUser readable SHA-256 %q\nrouser readable auth\n", first)
	if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(program, "-f", "-Lo", "-C", "-c", file, "-I", "-smux,agentx")
	cmd.Env = append(os.Environ(), "SNMP_PERSISTENT_DIR="+dir, "MIBS=")
	var said bytes.Buffer
	cmd.Stdout, cmd.Stderr, cmd.WaitDelay = &said, &said, time.Second
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if t.Failed() {
			t.Logf("snmpd said:\n%s", &said)
		}
	})
	waiting, err := NewClient(Config{Community: "readable", Address: address, Timeout: 300 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	for begin := time.Now(); ; time.Sleep(100 * time.Millisecond) {
		if _, err := open(t, waiting).Get(MustOID("1.3.6.1.2.1.1.5.0")); err == nil {
			break
		} else if time.Since(begin) > 20*time.Second {
			t.Fatalf("snmpd does not answer: %v", err)
		}
	}

	links, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, l := range links {
		want = append(want, l.Name)
	}
	slices.Sort(want)
	for _, cfg := range []Config{
		{Community: "readable"},
		{User: "SHAAES", Auth: "sha1", Priv: "aes128"},
		{User: "SHA-224AES", Auth: "sha224", Priv: "aes128"},
		{User: "SHA-256AES", Auth: "sha256", Priv: "aes128"},
		{User: "SHA-256AES-256", Auth: "sha256", Priv: "aes256"},
		{User: "SHA-384AES-256", Auth: "sha384", Priv: "aes256"},
		{User: "SHA-512AES-256", Auth: "sha512", Priv: "aes256"},
	} {
		cfg.Address, cfg.Timeout = address, 10*time.Second
		if cfg.User != "" {
			cfg.AuthPassword, cfg.PrivPassword = first, second
		}
		c, err := NewClient(cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Run(cfg.Auth+cfg.Priv+cfg.Community, func(t *testing.T) { asksServer(t, c, want) })
	}
	mistakes := maps.Clone(wrong)
	mistakes["does not allow this user"] = func(c *Config) { c.User = "readable" }
	for text, change := range mistakes {
		cfg := Config{Address: address, User: "SHA-256AES", Auth: "sha256", AuthPassword: first, Priv: "aes128", PrivPassword: second, Timeout: time.Second}
		change(&cfg)
		c, err := NewClient(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := open(t, c).Get(MustOID("1.3.6.1.2.1.1.5.0")); err == nil || !strings.Contains(err.Error(), text) {
			t.Errorf("got %v, want %q", err, text)
		}
	}
}

// asksServer reads the server's name, its interfaces and everything else it has.
func asksServer(t *testing.T, c *Client, interfaces []string) {
	t.Helper()
	s := open(t, c)
	rows, err := s.Get(MustOID("1.3.6.1.2.1.1.5.0"))
	if err != nil || string(rows[0].Value.Bytes) != "real" {
		t.Fatalf("the name is %v, %v", rows, err)
	}
	var got []string
	err = s.Walk(MustOID("1.3.6.1.2.1.31.1.1.1.1"), func(_ OID, v Value) error { got = append(got, string(v.Bytes)); return nil })
	slices.Sort(got)
	if err != nil || !slices.Equal(got, interfaces) {
		t.Errorf("the interfaces are %q, %v, want %q", got, err, interfaces)
	}
	var rest []string
	err = s.WalkAll([]OID{MustOID("1.3.6.1.2.1.31.1.1.1.1"), MustOID("1.3.6.1.2.1.31.1.1.1.6")}, func(table int, _ OID, v Value) error {
		if table == 0 {
			rest = append(rest, string(v.Bytes))
		} else if v.Kind != Counter64 {
			t.Errorf("a counter came as %+v", v)
		}
		return nil
	})
	slices.Sort(rest)
	if err != nil || !slices.Equal(rest, interfaces) {
		t.Errorf("next to another table the interfaces are %q, %v, want %q", rest, err, interfaces)
	}
	all := 0
	if err := s.Walk(MustOID("1.3.6.1.2.1"), func(OID, Value) error { all++; return nil }); err != nil || all < 500 {
		t.Errorf("read %d values, %v", all, err)
	}
}

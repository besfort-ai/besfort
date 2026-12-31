// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package devicetls

import (
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"syscall"
	"testing"

	"github.com/besfort-ai/besfort/internal/secrets"
)

// busyFile is an error with a text of its own around the reason, as Windows needs it.
type busyFile struct {
	path string
	why  error
}

func (e busyFile) Error() string { return fmt.Sprintf("can't read %s now: %v", e.path, e.why) }
func (e busyFile) Unwrap() error { return e.why }

// A file that can't be read is named when it ends like a certificate. The reason always stands there.
func TestFileThatCantBeRead(t *testing.T) {
	odd := rand.Text()
	for path, shown := range map[string]bool{
		"/etc/besfort/ca.pem": true, "ca.crt": true, `C:\Besfort\CA.CER`: true, "/etc/ca.der": true,
		odd: false, "abc." + odd: false, odd + "/" + odd + "." + odd: false, "https://abc:" + odd + "@192.0.2.1": false, odd + "?": false, odd + ".pem.txt": false, "/etc/" + odd + ".": false,
		"/etc/besfort/https:/abc:" + odd + "@192.0.2.1/ca.pem": false, "/etc/https:/" + odd + "/ca.pem": false, "abc@" + odd + ".crt": false,
	} {
		for _, err := range []error{
			&os.PathError{Op: "open", Path: path, Err: syscall.ENOENT},
			busyFile{path, syscall.ENOENT},
			fmt.Errorf("%s: %w", path, busyFile{path, syscall.ENOENT}),
		} {
			got := unread(path, err)
			if strings.Contains(got.Error(), path) != shown || !shown && strings.Contains(got.Error(), odd) || !strings.HasPrefix(got.Error(), "read ca_file: ") ||
				!strings.HasSuffix(got.Error(), syscall.ENOENT.Error()) || !errors.Is(got, os.ErrNotExist) {
				t.Errorf("%T for %s: %v", err, path, got)
			}
		}
		// One that names no reason of the system.
		if got := unread(path, busyFile{path, errors.New("busy: " + path)}); strings.Contains(got.Error(), path) != shown || !shown && got.Error() != "read ca_file: the relay can't read this file" {
			t.Errorf("%s: %v", path, got)
		}
		// One of somebody else on Windows.
		if got := CertificateFile(path, busyFile{path, secrets.ErrForeign}); !errors.Is(got, secrets.ErrForeign) || strings.Contains(got.Error(), path) != shown {
			t.Errorf("%s: %v", path, got)
		}
		if got := unread(path, busyFile{path, secrets.ErrForeign}).Error(); !strings.HasPrefix(got, "ca_file"+map[bool]string{true: " " + path}[shown]+": "+secrets.ErrForeign.Error()+", so the relay does not use it.") || !shown && strings.Contains(got, odd) {
			t.Errorf("%s: %q", path, got)
		}
	}
}

// A host that the network doesn't know is named, but not a long word that somebody put there by mistake.
func TestHostThatIsNotKnown(t *testing.T) {
	odd := rand.Text()
	for name, shown := range map[string]bool{"fw1": true, "fw-headquarters": true, "firewall-in-the-cellar.example.lan": true, "fw1.example.lan.": true, odd: false, odd[:16]: false, odd[:15]: true, "abc." + odd: false, odd + ".": false} {
		for _, notFound := range []bool{true, false} {
			for _, say := range []func(error) error{func(err error) error { return Error(err) }, ErrorLDAPS} {
				got := say(&net.DNSError{Name: name, IsNotFound: notFound}).Error()
				if strings.Contains(got, name) != shown || !strings.Contains(got, "check") || !shown && !strings.Contains(got, map[bool]string{true: "the name in the address is not known", false: "could not say where this name is"}[notFound]) {
					t.Errorf("%s: %s", name, got)
				}
			}
		}
	}
}

// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package secrets_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/devicetls"
	"github.com/besfort-ai/besfort/internal/secrets"
)

const users = "S-1-5-32-545" // the group of all users

// The audit file is a record, so nobody but Administrators may have a hand in it.
func TestAuditFileOfTheService(t *testing.T) {
	secrets.NeedAdmin(t)
	const file, folder = "rename the file and keep it", "rename the folder"
	for _, c := range []struct {
		name   string
		change func(t *testing.T, path string)
		want   string // a part of the error, or empty
	}{
		{"a new one", func(*testing.T, string) {}, ""},
		{"an older one of the service", func(t *testing.T, path string) {
			log, err := audit.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := log.Append(audit.Event{Tool: "x"}); err != nil {
				t.Fatal(err)
			}
			log.Close()
		}, ""},
		{"made by somebody else", func(t *testing.T, path string) {
			write(t, path, "")
			secrets.GiveTo(t, path, secrets.SID(t, users))
		}, file},
		{"others can change it", func(t *testing.T, path string) {
			write(t, path, "")
			secrets.Allow(t, path, "D:P(A;;FA;;;BA)(A;;FW;;;BU)")
		}, file},
		{"others can change it through its folder", func(t *testing.T, path string) {
			write(t, path, "")
			secrets.Allow(t, filepath.Dir(path), "D:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;BU)")
		}, folder},
		{"a link to a file of the service", func(t *testing.T, path string) {
			target := filepath.Join(t.TempDir(), "target")
			write(t, target, "")
			secrets.GiveTo(t, target, secrets.SID(t, "S-1-5-32-544"))
			symlink(t, target, path)
		}, file},
		{"a link to nothing", func(t *testing.T, path string) {
			target := filepath.Join(t.TempDir(), "target")
			symlink(t, target, path)
			t.Cleanup(func() {
				if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("the relay made a file behind the link: %v", err)
				}
			})
		}, file},
		{"nobody may open it", func(t *testing.T, path string) {
			write(t, path, "")
			secrets.Allow(t, path, "D:P(D;;GA;;;WD)")
		}, file},
		{"in a folder of somebody else", func(t *testing.T, path string) {
			secrets.GiveTo(t, filepath.Dir(path), secrets.SID(t, users))
		}, folder},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, dir, _ := secrets.FakeProgramData(t)
			path := filepath.Join(dir, "audit.jsonl")
			c.change(t, path)
			log, err := audit.Open(path)
			if err == nil {
				defer log.Close()
			}
			if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
				t.Errorf("%v, want %q", err, c.want)
			}
			if err != nil && strings.Contains(err.Error(), file) && strings.Contains(err.Error(), folder) {
				t.Errorf("two pieces of advice: %v", err)
			}
		})
	}
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	write(t, path, "")
	secrets.GiveTo(t, path, secrets.SID(t, users))
	log, err := audit.Open(path)
	if err != nil {
		t.Fatalf("in another folder: %v", err)
	}
	log.Close()
}

// Whoever can change a certificate authority decides which device the relay trusts.
func TestCAFileOfTheService(t *testing.T) {
	secrets.NeedAdmin(t)
	_, dir, _ := secrets.FakeProgramData(t)
	me, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	const admins, advice = "S-1-5-32-544", `copy it into %ProgramData%\Besfort\relay under a new name`
	const closed = "D:P(A;;FA;;;SY)(A;;FA;;;BA)"
	other := t.TempDir()
	for _, c := range []struct{ name, folder, owner, rights, want string }{
		{"of the service", dir, admins, "", ""},
		{"of somebody else", dir, users, "", advice},
		{"a link", dir, "", "", advice},
		{"of an Administrator in another folder", other, admins, closed, ""},
		{"that others can read, in another folder", other, admins, closed + "(A;;FR;;;BU)", ""},
		{"that others can change, in another folder", other, admins, closed + "(A;;FW;;;BU)", advice},
		{"of somebody else in another folder", other, users, closed, advice},
		// The service runs as another account, so a check in a terminal must say it, too.
		{"of the person who asks, in another folder", other, me.User.Sid.String(), closed, advice},
		{"that the person who asks can change, in another folder", other, admins, closed + "(A;;FA;;;" + me.User.Sid.String() + ")", advice},
	} {
		path := filepath.Join(c.folder, strings.ReplaceAll(c.name, " ", "-")+".pem")
		if c.owner == "" {
			target := filepath.Join(other, "target.pem")
			write(t, target, authority(t))
			secrets.GiveTo(t, target, secrets.SID(t, admins))
			symlink(t, target, path)
		} else {
			write(t, path, authority(t))
			secrets.GiveTo(t, path, secrets.SID(t, c.owner))
			if c.rights != "" {
				secrets.Allow(t, path, c.rights)
			}
		}
		_, err := devicetls.Config("", path)
		if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), "besfort init")) {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
}

func write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func symlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
}

func authority(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, c, c, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

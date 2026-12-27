// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package secrets

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// rightsOf is what Windows says about a file or folder.
func rightsOf(t *testing.T, path string) string {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	return sd.String()
}

// open gives everybody on the computer the right to read, as in a new folder of ProgramData.
func open(t *testing.T, path string) {
	t.Helper()
	allow(t, path, "D:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FR;;;BU)")
}

// allow sets the list of who may do what. An empty text takes the list away. Without "D:P" the rights
// of the folder above come on top.
func allow(t *testing.T, path, rights string) {
	t.Helper()
	var list *windows.ACL
	info := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION)
	if strings.HasPrefix(rights, "D:P") {
		info |= windows.PROTECTED_DACL_SECURITY_INFORMATION
	}
	if rights != "" {
		sd, err := windows.SecurityDescriptorFromString(rights)
		if err != nil {
			t.Fatal(err)
		}
		if list, _, err = sd.DACL(); err != nil {
			t.Fatal(err)
		}
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, info, nil, nil, list, nil); err != nil {
		t.Fatal(err)
	}
}

// needAdmin skips a test for somebody without the rights of an Administrator, but not on GitHub.
func needAdmin(t *testing.T) {
	t.Helper()
	if admin, err := isAdmin(); err != nil || !admin {
		if os.Getenv("CI") != "" {
			t.Fatal("the checks on Windows have to run as Administrator", err)
		}
		t.Skip("needs an Administrator", err)
	}
}

// giveTo makes somebody else the owner. Windows allows that to who may restore files.
func giveTo(t *testing.T, path string, owner *windows.SID) {
	t.Helper()
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &token); err != nil {
		t.Fatal(err)
	}
	defer token.Close()
	right := windows.Tokenprivileges{PrivilegeCount: 1}
	right.Privileges[0].Attributes = windows.SE_PRIVILEGE_ENABLED
	if err := windows.LookupPrivilegeValue(nil, windows.StringToUTF16Ptr("SeRestorePrivilege"), &right.Privileges[0].Luid); err != nil {
		t.Fatal(err)
	}
	if err := windows.AdjustTokenPrivileges(token, false, &right, 0, nil, nil); err != nil {
		t.Fatal(err)
	}
	defer func() { // with it the tests could open what the relay can't
		right.Privileges[0].Attributes = 0
		if err := windows.AdjustTokenPrivileges(token, false, &right, 0, nil, nil); err != nil {
			t.Error(err)
		}
	}()
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, owner, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
}

func TestWindowsPlaces(t *testing.T) {
	needAdmin(t)
	service, err := servicePlace()
	if err != nil {
		t.Fatal(err)
	}
	own, err := ownPlace()
	if err != nil {
		t.Fatal(err)
	}
	if p, err := current(); err != nil || p.dir != service.dir || p.dir == own.dir {
		t.Fatalf("an Administrator uses %q, %v", p.dir, err)
	}
	if s := (dpapiStore{}).ReadableBy(); s != service.who || !strings.HasPrefix(s, "the relay's service") || !strings.HasPrefix(own.who, "programs that you start") {
		t.Errorf("what an Administrator stores is for %s", s)
	}
	for name, p := range map[string]place{"service": service, "own": own} {
		p.dir = filepath.Join(t.TempDir(), "secrets")
		if err := os.Mkdir(p.dir, 0o700); err != nil {
			t.Fatal(err)
		}
		open(t, p.dir) // somebody made the folder before
		// A file of an older version has only the rights of its folder.
		blob, err := p.crypt([]byte("old"), true)
		if err != nil {
			t.Fatal(name, err)
		}
		if err := os.WriteFile(p.file("old"), blob, 0o600); err != nil {
			t.Fatal(name, err)
		}
		if err := p.set("fw1", "first"); err != nil {
			t.Fatal(name, err)
		}
		// The date is the one of the file, and storing the secret again makes it new.
		last := time.Now().AddDate(-1, 0, 0)
		if err := os.Chtimes(p.file("fw1"), last, last); err != nil {
			t.Fatal(name, err)
		}
		if at, err := p.stored("fw1"); err != nil || at.Sub(last).Abs() > time.Second {
			t.Errorf("%s: a key stored on %v has the date %v, %v", name, last, at, err)
		}
		if err := p.set("fw1", "first"); err != nil {
			t.Fatal(name, err)
		}
		if at, err := p.stored("fw1"); err != nil || time.Since(at) > time.Hour {
			t.Errorf("%s: a key stored again has the date %v, %v", name, at, err)
		}
		if err := p.set("fw1", "second"); err != nil {
			t.Fatal(name, err)
		}
		if v, err := p.get("fw1"); err != nil || v != "second" {
			t.Errorf("%s: %q, %v", name, v, err)
		}
		if files, _ := os.ReadDir(p.dir); len(files) != 2 {
			t.Errorf("%s: %d files for two secrets", name, len(files))
		}
		if _, err := p.get("old"); !errors.Is(err, errOthers) {
			t.Errorf("%s: a secret that others could read until the folder was closed: %v", name, err)
		}
		if b, err := os.ReadFile(p.file("fw1")); err != nil || strings.Contains(string(b), "second") {
			t.Errorf("%s: the file holds the plain secret, or: %v", name, err)
		}
		for _, path := range []string{p.dir, p.file("fw1")} {
			got := rightsOf(t, path)
			if strings.Count(got, "(") != len(p.may) || strings.Contains(got, ";BU)") || !strings.Contains(got, "D:P") {
				t.Errorf("%s: who may open %s: %s", name, filepath.Base(path), got)
			}
		}
		if _, err := p.get("missing"); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: a missing secret: %v", name, err)
		}
		// What others could read is not used, until it is stored again.
		open(t, p.file("fw1"))
		if _, err := p.get("fw1"); !errors.Is(err, errOthers) {
			t.Errorf("%s: a secret others can read: %v", name, err)
		}
		// The same for one that belongs to somebody else, whatever its rights are.
		if err := p.set("theirs", "planted"); err != nil {
			t.Fatal(name, err)
		}
		users, err := windows.StringToSid("S-1-5-32-545") // the group of all users
		if err != nil {
			t.Fatal(err)
		}
		giveTo(t, p.file("theirs"), users)
		if _, err := p.get("theirs"); !errors.Is(err, errOthers) {
			t.Errorf("%s: a secret of somebody else: %v", name, err)
		}
		if err := p.set("fw1", "third"); err != nil {
			t.Fatal(name, err)
		}
		if v, err := p.get("fw1"); err != nil || v != "third" {
			t.Errorf("%s: stored again: %q, %v", name, v, err)
		}
	}
}

// An older version stored a token where others can read it. Who now starts an AI client normally
// reads what to do. Storing the token again deletes the old copy, or says that it is still there.
func TestOldCopy(t *testing.T) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	own := place{dir: filepath.Join(t.TempDir(), "own"), may: []string{user.User.Sid.String()}, open: "a normal terminal"}
	service := place{dir: t.TempDir()}
	old, shown := service.file("fw1"), service.file("NAME") // no error shows the name, it could be the token
	if _, err := own.getOr("fw1", service); !errors.Is(err, ErrNotFound) || !strings.Contains(err.Error(), "besfort secret set") || strings.Contains(err.Error(), "fw1") || strings.Contains(err.Error(), "del ") {
		t.Errorf("no secret: %v", err)
	}
	if err := os.WriteFile(old, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := own.getOr("fw1", service); !errors.Is(err, ErrNotFound) || !strings.Contains(err.Error(), shown) || strings.Contains(err.Error(), "fw1") || !strings.Contains(err.Error(), "make a new one on the device") || !strings.Contains(err.Error(), "besfort disconnect") {
		t.Errorf("only an old copy: %v", err)
	}
	// Somebody holds it open, so it can't be deleted. For a normal user a file of an Administrator is
	// the same.
	name, err := windows.UTF16PtrFromString(old)
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := own.setAndClean("fw1", "new", service); err == nil || !strings.Contains(err.Error(), "is stored") || !strings.Contains(err.Error(), shown) || strings.Contains(err.Error(), "fw1") {
		t.Errorf("an old copy that can't be deleted: %v", err)
	}
	if err := windows.CloseHandle(h); err != nil {
		t.Fatal(err)
	}
	if err := own.setAndClean("fw1", "new", service); err != nil {
		t.Error(err)
	}
	if there, _ := exists(old); there {
		t.Error("the old copy is still there")
	}
	if v, err := own.getOr("fw1", service); err != nil || v != "new" {
		t.Errorf("stored again: %q, %v", v, err)
	}
	// Somebody made the older folder lead to this one. What was just stored is no old copy.
	service.dir = filepath.Join(t.TempDir(), "link")
	junction(t, service.dir, own.dir)
	if err := own.setAndClean("fw1", "newer", service); err != nil {
		t.Error(err)
	}
	if v, err := own.get("fw1"); err != nil || v != "newer" {
		t.Errorf("stored with a link to it: %q, %v", v, err)
	}
}

// A key that the relay makes for a directory is where Get looks for it, also for a person who is no Administrator. The
// relay's own key is only for the service.
func TestPlaceOfAKeyThatTheRelayMakes(t *testing.T) {
	admin, err := isAdmin()
	if err != nil {
		t.Fatal(err)
	}
	now, err := current()
	if err != nil {
		t.Fatal(err)
	}
	if p, err := forKey("entra-office"); err != nil || p.dir != now.dir {
		t.Errorf("a key for a directory is in %q, want %q: %v", p.dir, now.dir, err)
	}
	for _, key := range []string{RelayKey, RelayKey + "-x"} {
		if _, err := forKey(key); (err == nil) != admin || !admin && !errors.Is(err, errOnlyAdmin) {
			t.Errorf("%s, asked by an Administrator (%v): %v", key, admin, err)
		}
	}
	if !admin {
		return // the folder would be the real one of this person
	}
	fakeProgramData(t)
	long, s := strings.Repeat("MIIG/wIBADANBgkqhkiG9w0BAQE+", 86), dpapiStore{}
	if there, err := s.Has(t.Context(), "entra-office"); there || err != nil {
		t.Errorf("before: %v %v", there, err)
	}
	if err := s.Set(t.Context(), "entra-office", long); err != nil {
		t.Fatal(err)
	}
	if there, err := s.Has(t.Context(), "entra-office"); !there || err != nil {
		t.Errorf("stored: %v %v", there, err)
	}
	if v, err := s.Get(t.Context(), "entra-office"); err != nil || v != long {
		t.Errorf("%d of %d characters came back: %v", len(v), len(long), err)
	}
	if err := s.Delete(t.Context(), "entra-office"); err != nil {
		t.Error(err)
	}
	if there, err := s.Has(t.Context(), "entra-office"); there || err != nil {
		t.Errorf("deleted: %v %v", there, err)
	}
}

// In a normal terminal, a key for a directory is in the folder of this person. As an Administrator it can't be told apart from
// the place of the service.
func TestPlaceOfAKeyInANormalTerminal(t *testing.T) {
	needAdmin(t)
	asNormalUser(t, func() {
		own, err := ownPlace()
		if err != nil {
			t.Error(err)
			return
		}
		if p, err := forKey("entra-office"); err != nil || p.dir != own.dir {
			t.Errorf("a key for a directory is in %q, want %q: %v", p.dir, own.dir, err)
		}
		if _, err := forKey(RelayKey); !errors.Is(err, errOnlyAdmin) {
			t.Errorf("the relay's own key: %v", err)
		}
	})
}

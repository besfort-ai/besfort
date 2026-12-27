// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package secrets

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// dpapiStore keeps each secret in a file encrypted with DPAPI. There are two places, and who runs
// the program decides which one it uses: the relay's service and programs started as Administrator
// share one, and everybody else has their own.
type dpapiStore struct{}

var (
	errOnlyAdmin = errors.New("only an Administrator can do this: open the terminal with \"Run as administrator\"")
	errLink      = errors.New("it is a file or a link to another folder")
	errOthers    = errors.New("other people on this computer could read this secret, so the relay does not use it. " +
		"Make a new key on the device and store it with \"besfort secret set\". For the relay's own key, run \"besfort disconnect\" and connect it again")
)

// place is a folder for secrets and who may open it.
type place struct {
	dir   string
	may   []string // SIDs. The first one owns the files.
	flags uint32   // for whom Windows encrypts
	who   string
	open  string // how to get a terminal that stores here
}

// programData is a variable for the tests.
var programData = func() (string, error) { return windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0) }

func servicePlace() (place, error) {
	base, err := programData()
	return place{
		dir: filepath.Join(base, "Besfort", "relay", "secrets"),
		// Administrators and SYSTEM. The computer's key encrypts, because an Administrator stores
		// what the service reads. So the rights on the files keep others out.
		may: []string{"S-1-5-32-544", "S-1-5-18"}, flags: windows.CRYPTPROTECT_LOCAL_MACHINE,
		open: "a terminal with \"Run as administrator\"",
		who:  "the relay's service and programs that run as Administrator. Claude Desktop and other programs that you start normally can't read it",
	}, err
}

func ownPlace() (place, error) {
	base, err := windows.KnownFolderPath(windows.FOLDERID_LocalAppData, 0)
	if err != nil {
		return place{}, err
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return place{}, err
	}
	return place{
		dir: filepath.Join(base, "Besfort", "relay", "secrets"), may: []string{user.User.Sid.String()},
		open: "a normal terminal",
		who:  "programs that you start, such as Claude Desktop. The relay's service can't read it",
	}, nil
}

func isAdmin() (bool, error) {
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return false, err
	}
	return windows.Token(0).IsMember(admins) // false until the person agreed to run as Administrator
}

func current() (place, error) {
	admin, err := isAdmin()
	if err != nil {
		return place{}, err
	}
	if admin {
		return servicePlace()
	}
	return ownPlace()
}

// forKey is the place for a key that the relay makes. Only the service uses the relay's own key. Every other one is where
// Get looks for it.
func forKey(key string) (place, error) {
	if !ownKey(key) {
		return current()
	}
	if admin, err := isAdmin(); err != nil || !admin {
		return place{}, errors.Join(err, errOnlyAdmin)
	}
	return servicePlace()
}

func (dpapiStore) Get(_ context.Context, key string) (string, error) {
	p, err := current()
	if err != nil {
		return "", err
	}
	service, err := servicePlace()
	if err != nil {
		return "", err
	}
	v, err := p.getOr(key, service)
	return v, hideName(err, key)
}

// getOr is get. If there is nothing, the error says what to do, also about a copy of an older
// version in the service's place.
func (p place) getOr(key string, service place) (string, error) {
	v, err := p.get(key)
	if !errors.Is(err, ErrNotFound) {
		return v, err
	}
	err = fmt.Errorf("%w. If it is a device token, open %s and run \"besfort secret set\" with the credential from the config. "+
		"If it is the relay's own key, use a terminal opened with \"Run as administrator\": when it is missing there too, run \"besfort disconnect\" and connect the relay again", ErrNotFound, p.open)
	if p.dir == service.dir {
		return "", err
	}
	if _, old := os.ReadFile(service.file(key)); old == nil {
		err = fmt.Errorf("%w. Other people on this computer can read an old copy. If it is a device token, make a new one on the device. %s. "+
			"If it is the relay's own key, \"besfort disconnect\" deletes it", err, service.deleteOld())
	}
	return "", err
}

// Stored is when the file was written. Storing a secret again makes a new file.
func (dpapiStore) Stored(_ context.Context, key string) (time.Time, error) {
	p, err := current()
	if err != nil {
		return time.Time{}, err
	}
	return p.stored(key)
}

func (p place) stored(key string) (time.Time, error) {
	st, err := os.Stat(p.file(key))
	if err != nil {
		return time.Time{}, hideName(err, key)
	}
	return st.ModTime(), nil
}

func (dpapiStore) Set(_ context.Context, key, value string) error {
	p, err := current()
	if err != nil {
		return err
	}
	service, err := servicePlace()
	if err != nil {
		return err
	}
	if p.dir == service.dir {
		if err := MakeFolder(filepath.Dir(p.dir)); err != nil {
			return err
		}
		if err := os.MkdirAll(p.dir, 0o700); err != nil {
			return err
		}
		if err := p.closeOwn(); err != nil {
			return err
		}
	}
	return hideName(p.setAndClean(key, value, service), key)
}

// setAndClean is set. Older versions left copies in the service's place that everybody can read.
// Such a copy goes, or the error says that it is still there: Windows lets a normal user delete
// only their own files.
func (p place) setAndClean(key, value string, service place) error {
	if err := p.set(key, value); err != nil || p.dir == service.dir {
		return err
	}
	old := service.file(key)
	if _, err := os.ReadFile(old); err != nil {
		return nil //nolint:nilerr // not there, or closed as it should be
	}
	if err := os.Remove(old); err != nil {
		return errors.New("the secret is stored, but other people on this computer can still read an old copy. If it is the same token, make a new one on the device. " + service.deleteOld())
	}
	if there, err := exists(p.file(key)); err != nil || !there { // the older folder leads to this one
		return p.set(key, value)
	}
	return nil
}

func (p place) deleteOld() string {
	return fmt.Sprintf("Delete the old copy in a terminal opened with \"Run as administrator\": del \"%s\", with the name from the credential in the config for NAME", p.file("NAME"))
}

func (dpapiStore) Has(_ context.Context, key string) (bool, error) {
	p, err := forKey(key)
	if err != nil {
		return false, err
	}
	there, err := exists(p.file(key))
	return there, hideName(err, key)
}

func (dpapiStore) Delete(_ context.Context, key string) error {
	p, err := forKey(key)
	if err != nil {
		return err
	}
	service, err := servicePlace()
	if err != nil {
		return err
	}
	if p.dir == service.dir {
		above := p
		above.dir = filepath.Dir(p.dir)
		for _, folder := range []place{above, p} {
			if err := folder.closeOwn(); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
	}
	if err := os.Remove(p.file(key)); !errors.Is(err, os.ErrNotExist) {
		return hideName(err, key)
	}
	return nil
}

// ReadableBy says who can read what is stored now.
func (dpapiStore) ReadableBy() string {
	p, err := current()
	if err != nil {
		return ""
	}
	return p.who
}

func (p place) file(key string) string { return filepath.Join(p.dir, key+".dpapi") }

func (p place) get(key string) (string, error) {
	f, err := os.Open(p.file(key))
	if errors.Is(err, os.ErrNotExist) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	defer f.Close()
	if ok, err := p.onlyOurs(windows.Handle(f.Fd())); err != nil {
		return "", err
	} else if !ok {
		return "", errOthers
	}
	blob, err := io.ReadAll(io.LimitReader(f, 64<<10))
	if err != nil || len(blob) == 0 {
		return "", errors.New("dpapi: the file of the secret is empty or can't be read")
	}
	text, err := p.crypt(blob, false)
	return string(text), err
}

// set writes the secret into a new file that nobody else could open at any moment, and puts it in
// the place of the old one.
func (p place) set(key, value string) error {
	if value == "" {
		return errors.New("dpapi: empty secret")
	}
	blob, err := p.crypt([]byte(value), true)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(p.dir, 0o700); err != nil {
		return err
	}
	if err := p.lock(); err != nil {
		return fmt.Errorf("the folder for secrets can't be closed for others: %w", err)
	}
	sd, err := windows.SecurityDescriptorFromString(p.rights(""))
	if err != nil {
		return err
	}
	fresh := filepath.Join(p.dir, rand.Text()+".new")
	name, err := windows.UTF16PtrFromString(fresh)
	if err != nil {
		return err
	}
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa))
	h, err := windows.CreateFile(name, windows.GENERIC_WRITE, 0, sa, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(h), fresh)
	defer os.Remove(fresh) // gone after the rename
	_, err = f.Write(blob)
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	return os.Rename(fresh, p.file(key))
}

// rights is the owner and the list of who may do what, in Windows' own notation. Nothing is
// inherited from the folder above.
func (p place) rights(inherit string) string {
	s := "O:" + p.may[0] + "D:P"
	for _, sid := range p.may {
		s += "(A;" + inherit + ";FA;;;" + sid + ")"
	}
	return s
}

// lock closes the folder for everybody else, also when somebody else made it.
func (p place) lock() error {
	name, err := windows.UTF16PtrFromString(p.dir)
	if err != nil {
		return err
	}
	// Look at the folder and change it through the same handle, so that nobody can swap it between.
	h, err := windows.CreateFile(name, windows.READ_CONTROL|windows.WRITE_DAC|windows.WRITE_OWNER|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return err
	}
	defer func() { _ = windows.CloseHandle(h) }()
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 || info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return errLink
	}
	sd, err := windows.SecurityDescriptorFromString(p.rights("OICI"))
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	list, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, owner, nil, list, nil)
}

// onlyOurs reports whether nobody but those of the place has a right on the file or owns it. An
// owner could give the rights back to themselves. Rights that come from the folder don't count:
// closing the folder closes its old files too, but others may have read them before.
func (p place) onlyOurs(h windows.Handle) (bool, error) {
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false, err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return false, err
	}
	list, _, err := sd.DACL()
	if err != nil {
		return false, err
	}
	control, _, err := sd.Control()
	if err != nil {
		return false, err
	}
	if owner == nil || !slices.Contains(p.may, owner.String()) || control&windows.SE_DACL_PROTECTED == 0 || list == nil { // no list means everybody
		return false, nil
	}
	for i := range uint32(list.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(list, i, &ace); err != nil {
			return false, err
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || !slices.Contains(p.may, (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String()) {
			return false, nil
		}
	}
	return true, nil
}

var entropy = []byte("besfort/v1")

// crypt encrypts or decrypts with a key that Windows keeps.
func (p place) crypt(data []byte, encrypt bool) ([]byte, error) {
	in := windows.DataBlob{Size: uint32(len(data)), Data: &data[0]}
	ent := windows.DataBlob{Size: uint32(len(entropy)), Data: &entropy[0]}
	var out windows.DataBlob
	var err error
	if encrypt {
		err = windows.CryptProtectData(&in, nil, &ent, 0, nil, p.flags|windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	} else {
		err = windows.CryptUnprotectData(&in, nil, &ent, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	}
	if err != nil {
		return nil, fmt.Errorf("dpapi: %w", err)
	}
	defer func() { _, _ = windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data))) }()
	return []byte(strings.Clone(unsafe.String(out.Data, out.Size))), nil
}

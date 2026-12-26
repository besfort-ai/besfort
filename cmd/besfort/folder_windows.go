// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"unsafe"

	"golang.org/x/sys/windows"
)

// madeRE is the form of an account or a group that belongs to one computer, one domain or one directory of Microsoft
// Entra. The first number behind the three is what Windows itself makes, up to 999, such as 513 for Domain Users.
var madeRE = regexp.MustCompile(`^S-1-5-21-[0-9]+-[0-9]+-[0-9]+-([0-9]+)$|^S-1-12-1-[0-9]+-[0-9]+-[0-9]+-[0-9]+$`)

// madeForSomebody says whether a person made this account or group. What Windows makes itself can stand for everybody,
// for example Users, Everyone, Domain Users or Local account, so it doesn't count. Only the first Administrator does.
func madeForSomebody(sid string) bool {
	m := madeRE.FindStringSubmatch(sid)
	if m == nil {
		return false
	}
	number, err := strconv.Atoi(m[1])
	return m[1] == "" || err == nil && (number >= 1000 || number == 500)
}

// closedFolder makes sure that only accounts that somebody named get to a socket in this folder. A group that somebody
// made can hold everybody, too. Nothing here can see that.
func closedFolder(path string) error {
	dir := filepath.Dir(path)
	what := ""
	if info, err := os.Lstat(dir); err != nil {
		return err
	} else if !info.IsDir() {
		what = "is a link"
	} else {
		sd, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			return err
		}
		me, err := windows.GetCurrentProcessToken().GetTokenUser()
		if err != nil {
			return err
		}
		if what, err = whyOpen(sd, me.User.Sid); err != nil {
			return err
		}
	}
	if what != "" {
		return fmt.Errorf("the folder %s %s, so others on this computer could ask this relay. The guide for AI clients on Windows shows the rights it needs", dir, what)
	}
	return nil
}

// whyOpen says what in these rights could let others in, or nothing.
func whyOpen(sd *windows.SECURITY_DESCRIPTOR, me *windows.SID) (string, error) {
	own := func(sid *windows.SID) bool {
		return sid.IsWellKnown(windows.WinLocalSystemSid) || sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) || sid.Equals(me)
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return "", err
	}
	if owner == nil || !own(owner) { // an owner can always change the rights
		return "belongs to somebody else", nil
	}
	list, _, err := sd.DACL()
	if err != nil {
		return "", err
	}
	if list == nil {
		return "has no list of rights, and that means everybody", nil
	}
	for i := range uint32(list.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(list, i, &ace); err != nil {
			return "", err
		}
		switch ace.Header.AceType {
		case windows.ACCESS_DENIED_ACE_TYPE:
			continue
		case windows.ACCESS_ALLOWED_ACE_TYPE:
		default:
			return "has a right of a kind that the relay doesn't know", nil
		}
		if sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart)); !own(sid) && !madeForSomebody(sid.String()) {
			return "is open to " + sid.String() + ", which can stand for everybody", nil
		}
	}
	return "", nil
}

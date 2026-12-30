//go:build !windows

// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// Another one in tests.
var (
	myUser = os.Geteuid
	admin  = uint32(0) // beside root
)

// onlyForAdmins checks that the relay doesn't run as root, and the rights of its files.
func onlyForAdmins(cfgPath string) error {
	if myUser() == 0 {
		return errors.New("changes only work under the user of the relay's service, not as root. The guide for the service shows how to start a command as this user")
	}
	return checkRights(cfgPath)
}

// checkRights checks that the config and changes.json belong to root, and that others have no rights to change them or the
// folders above them. Root can call it, too.
func checkRights(cfgPath string) error { return checkFiles(cfgPath, "changes.json") }

// checkFiles looks at the config, at these files next to it, and at the folders above.
func checkFiles(cfgPath string, others ...string) error {
	folder, err := filepath.Abs(filepath.Dir(cfgPath))
	if err != nil {
		return err
	}
	if folder, err = filepath.EvalSymlinks(folder); err != nil {
		return err
	}
	for _, name := range append([]string{filepath.Base(cfgPath)}, others...) {
		path := filepath.Join(folder, name)
		// 0o027: the relay's user reads them over the group. Nobody else does, and only root writes.
		if err := belongsToRoot(path, 0o027, false); err != nil {
			return err
		}
	}
	// The folders above count, too.
	for {
		if err := belongsToRoot(folder, 0o022, true); err != nil {
			return err
		}
		up := filepath.Dir(folder)
		if up == folder {
			return nil
		}
		folder = up
	}
}

// belongsToRoot refuses a link, another owner, and each of these rights.
func belongsToRoot(path string, no os.FileMode, dir bool) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	s, ok := info.Sys().(*syscall.Stat_t)
	switch {
	case !ok || info.IsDir() != dir || !dir && !info.Mode().IsRegular():
		return fmt.Errorf("changes are not possible: %s is not what it should be", path)
	case s.Uid != 0 && s.Uid != admin:
		return fmt.Errorf("changes are not possible: %s has to belong to root", path)
	case info.Mode().Perm()&no != 0 && info.Mode()&os.ModeSticky == 0: // as /tmp, where nobody can move what others own
		return fmt.Errorf("changes are not possible: others on this computer have too many rights on %s", path)
	}
	return nil
}

// putInPlace puts a new content in place of a file, all of it or nothing. Owner, group and rights are those of the file like.
func putInPlace(path, like string, b []byte) error {
	info, err := os.Lstat(like)
	if err != nil {
		return err
	}
	s, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() {
		return fmt.Errorf("%s is no file of its own", like)
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".changes-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }() // when it is in place, there is nothing to remove
	_, err = f.Write(b)
	if err := errors.Join(err, f.Chown(int(s.Uid), int(s.Gid)), f.Chmod(info.Mode().Perm()), f.Sync(), f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// asAdmin is for commands that turn changes on or off. The files belong to root, so only root gets on.
func asAdmin() error {
	if myUser() != 0 {
		return errors.New("only root can turn changes on or off, at the relay's own computer. Start the command with sudo. Nothing was done")
	}
	return nil
}

// asOwner runs do with the rights of the user whose folder this is. So root writes no file there that the relay can't read, and a
// link that somebody put there leads root nowhere.
func asOwner(folder string, do func() error) (err error) {
	info, err := os.Lstat(folder)
	if err != nil {
		return err
	}
	s, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() {
		return fmt.Errorf("%s is no folder of its own", folder)
	}
	if os.Geteuid() != 0 || s.Uid == 0 {
		return do()
	}
	defer func() { err = errors.Join(err, syscall.Setregid(-1, 0)) }() // after the user is root again
	if err := syscall.Setregid(-1, int(s.Gid)); err != nil {
		return err
	}
	if err := syscall.Setreuid(-1, int(s.Uid)); err != nil {
		return err
	}
	defer func() { err = errors.Join(err, syscall.Setreuid(-1, 0)) }()
	return do()
}

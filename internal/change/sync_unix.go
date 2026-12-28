//go:build !windows

// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package change

import (
	"errors"
	"io"
	"os"
	"syscall"
)

// syncDir makes sure that a new name in the folder is still there after the computer stopped.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}

// small reads a file of the relay's own user for an administrator. It takes only a normal file and no link, up
// to this size. It opens the file once, without waiting, and asks the open file what it is.
func small(path string, most int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() || info.Size() > most {
		return nil, errors.New("this is no file of the relay")
	}
	return io.ReadAll(io.LimitReader(f, most))
}

// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"time"

	"github.com/besfort-ai/besfort/connectors/entra"
	"github.com/besfort-ai/besfort/internal/guard"
	"github.com/besfort-ai/besfort/internal/secrets"
)

// entraNameRE is the form of a name in the config, too. It becomes the name of a file and of a key.
var entraNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)

// cmdEntraKey makes the key with which the relay signs in to Microsoft Entra. The key goes only into the store of this
// system, and the certificate into a file next to the config. A key without its certificate is never left behind.
func cmdEntraKey(ctx context.Context, cfgPath string, args []string, stdout io.Writer) error {
	if len(args) != 1 {
		return errors.New("usage: besfort entra-key NAME")
	}
	if !entraNameRE.MatchString(args[0]) { // no error repeats it: it could be something that somebody pasted
		return errors.New("the name may have only small letters, digits, dash and underscore, and it begins with a letter or a digit, for example office")
	}
	name := "entra-" + args[0]
	backend := ownStore[runtime.GOOS]
	store, err := keyStore(backend)
	if err != nil {
		return err
	}
	noPlace := func(what string, err error) error {
		if backend == "systemd" {
			err = fmt.Errorf("%w. On Linux, only root can store this key, and only the relay's service can read it then. In a container there is no safe place for it, and the relay writes it into no file that nothing encrypts", err)
		}
		return fmt.Errorf("%s: %w", what, err)
	}
	if taken, err := store.Has(ctx, name); err != nil {
		return noPlace("no key was made, because the relay can't look into the place for keys", err)
	} else if taken {
		return fmt.Errorf("there is already a key %s in %s. The relay may sign in with it, so nothing was changed. For a new key, take another name, for example: besfort entra-key %s-2", name, backend, args[0])
	}
	if err := secrets.MakeFolder(filepath.Dir(cfgPath)); err != nil {
		return err
	}
	path := filepath.Join(filepath.Dir(cfgPath), name+".cer")
	key, certificate, ends, err := entra.NewKey(time.Now())
	if err != nil {
		return err
	}
	guard.Own(key) // so that no error below can show it
	// The certificate goes first. If the relay is stopped between the two, nothing secret is left behind.
	switch err := writeCertificate(path, certificate); {
	case errors.Is(err, os.ErrExist):
		return fmt.Errorf("there is already a file %s, so nothing was changed. Take another name, for example: besfort entra-key %s-2. Or move the file to another folder first", path, args[0])
	case err != nil:
		return fmt.Errorf("the certificate could not be written, so no key was stored: %w", err)
	}
	if err := store.Set(ctx, name, key); err != nil {
		err = noPlace("the key could not be stored, so there is no certificate either", shownError(err))
		// Some of it can be there all the same. This also has to work after Ctrl+C.
		if left := store.Delete(context.WithoutCancel(ctx), name); left != nil {
			err = fmt.Errorf("%w. A part of the key can still be in %s under the name %s: %w", err, backend, name, shownError(left))
		}
		if left := os.Remove(path); left != nil {
			err = fmt.Errorf("%w. This file is of no use any more, so delete it: %w", err, left)
		}
		return err
	}
	fmt.Fprintf(stdout, "The key is made and stored, and it was never shown. The relay finds it under %s:%s.\n", backend, name)
	if s, ok := store.(interface{ ReadableBy() string }); ok {
		fmt.Fprintf(stdout, "It is stored for %s.\n", s.ReadableBy())
	}
	fmt.Fprintf(stdout, "The certificate is in the file %s and ends on %s. It is no secret.\n\nNext:\n"+
		"  1. In Microsoft's portal, open the app that you registered for the relay, then Certificates & secrets, Certificates,\n"+
		"     Upload certificate. Choose this file. Leave the file where it is, too.\n", path, ends.Local().Format("2 Jan 2006"))
	fmt.Fprintf(stdout, "  2. In the config, the part for this directory needs \"credential\": \"%s:%s\" and \"certificate_file\": \"%s\".\n", backend, name, name+".cer")
	if backend == "systemd" {
		fmt.Fprintf(stdout, "  3. The relay's service needs the line LoadCredentialEncrypted=%s, see systemctl edit besfort.\n", name)
	}
	fmt.Fprintln(stdout, "The guide: https://github.com/besfort-ai/besfort/blob/main/docs/entra-setup.md\nIs the key for Azure? https://github.com/besfort-ai/besfort/blob/main/docs/azure-setup.md")
	return nil
}

// writeCertificate writes a new file, or none. It never writes over one.
func writeCertificate(path string, certificate []byte) error {
	f, err := secrets.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	_, err = f.Write(certificate)
	// The service runs as another user than the person here, and has to read it. Everybody may.
	if err = errors.Join(err, f.Chmod(0o644), f.Sync(), f.Close()); err != nil {
		return errors.Join(err, os.Remove(path))
	}
	return nil
}

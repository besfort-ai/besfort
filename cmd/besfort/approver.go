// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base32"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/besfort-ai/relay/internal/change"
	"github.com/besfort-ai/relay/internal/config"
)

// approverCode is what the page of the Besfort server shows, too. An administrator compares them.
func approverCode(app, person, id, public string) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{app, person, id, public}, "\n")))
	s := base32.StdEncoding.EncodeToString(sum[:])
	return s[:4] + " " + s[4:8] + " " + s[8:12] + " " + s[12:16]
}

// cmdApprover adds the passkey of a person to changes.json, after an administrator typed the start of its code.
func cmdApprover(ctx context.Context, cfgPath string, args []string, stdin io.Reader, stdout io.Writer) error {
	if !slices.Equal(args, []string{"add"}) {
		return errors.New("usage: besfort approver add")
	}
	path := filepath.Join(filepath.Dir(cfgPath), "changes.json")
	before, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return errOff
	}
	if err != nil {
		return err
	}
	file, settings, err := readChanges(before)
	if err != nil {
		return fmt.Errorf("changes.json can't be read, so nothing was added: %w", err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	wait := &change.Relay{Dir: changesDir(cfg), Now: changeClock}
	all, err := wait.Offers()
	if err != nil {
		return err
	}
	all = slices.DeleteFunc(all, func(o change.Offer) bool {
		return file.App != "" && file.App != o.App || slices.ContainsFunc(file.Passkeys, func(p passkeyConfig) bool { return p.ID == o.ID })
	})
	if len(all) == 0 {
		return errors.New("no new passkey waits here. The person makes it on the page of the Besfort server. It waits for an hour")
	}
	if !atTerminal(stdin) {
		return errors.New("a passkey can only be added in a terminal. Nothing was done")
	}
	for _, o := range all {
		fmt.Fprintf(stdout, "App:     %s\nPerson:  %q %q\nCode:    %s\n\n", o.App, o.For.Name, o.For.ID, approverCode(o.App, o.For.ID, o.ID, o.Public))
	}
	fmt.Fprint(stdout, `With such a passkey, the person can approve the changes that the relay prepares for them, on the page of the app. That
goes for every kind of change, such as a new firewall rule or one that is switched off. With "only_at_the_relay": true
in changes.json, a passkey is not enough.

Look at the page where the passkey was made. Is its whole code here, next to the right person?
Then type the first 4 characters of it. Anything else does nothing: `)
	line, _ := unlessStopped(ctx, func() (string, error) { return bufio.NewReader(stdin).ReadString('\n') })
	word := strings.ToUpper(strings.TrimSpace(line))
	all = slices.DeleteFunc(all, func(o change.Offer) bool {
		return approverCode(o.App, o.For.ID, o.ID, o.Public)[:4] != word
	})
	if len(all) != 1 || ctx.Err() != nil {
		fmt.Fprintln(stdout, "\nNothing was done.")
		return nil
	}
	file.App = all[0].App
	file.Passkeys = append(file.Passkeys, passkeyConfig{all[0].For.ID, all[0].ID, all[0].Public})
	after, err := json.MarshalIndent(file, "", "  ")
	if err != nil {
		return err
	}
	if settings != nil { // back to where they were read from
		own, err := json.Marshal(change.Extra.Setting)
		if err != nil {
			return err
		}
		var all bytes.Buffer
		with := slices.Concat(after[:len(after)-1], []byte(","), own, []byte(":"), settings, []byte("}"))
		if err := json.Indent(&all, with, "", "  "); err != nil {
			return err
		}
		after = all.Bytes()
	}
	if err := putInPlace(path, append(after, '\n')); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Added for %q. The relay knows it after its next start.\n", all[0].For.Name)
	return nil
}

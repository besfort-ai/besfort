// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/base32"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/besfort-ai/besfort/internal/change"
	"github.com/besfort-ai/besfort/internal/change/passkey"
	"github.com/besfort-ai/besfort/internal/config"
)

// approverCode is what the page of the Besfort server shows, too. An administrator compares them.
func approverCode(app, person, id, public string) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{app, person, id, public}, "\n")))
	s := base32.StdEncoding.EncodeToString(sum[:])
	return s[:4] + " " + s[4:8] + " " + s[8:12] + " " + s[12:16]
}

// pageFile is next to changes.json. It names the page for approving while the first passkey for it is made there.
const pageFile = "approver-page.json"

type pageConfig struct {
	Page  string    `json:"page"`
	Until time.Time `json:"until"`
}

// expectedPage is the page that an administrator named in the last hour. Without one it is empty. Only root can write into
// this folder: the relay checks that at its start.
func expectedPage(folder string) string {
	b, err := os.ReadFile(filepath.Join(folder, pageFile))
	var p pageConfig
	if err != nil || json.Unmarshal(b, &p) != nil || !changeClock().Before(p.Until) {
		return ""
	}
	page, err := passkey.Page(p.Page)
	if err != nil {
		return ""
	}
	return page
}

// checkSigned says whether a passkey signed a text on the page for approving. Everything comes as JSON on stdin, so it needs no
// settings and changes nothing. What is signed is the SHA-256 of the text. Whoever calls this decides whose passkeys count, for
// how long, and that a text counts only once.
func checkSigned(stdin io.Reader, stdout io.Writer) error {
	const most = 1 << 20
	b, err := io.ReadAll(io.LimitReader(stdin, most+1))
	if err != nil || len(b) > most {
		return errors.New("the question can't be read")
	}
	var asked struct {
		Page      string         `json:"page"`
		ID        string         `json:"id"`
		PublicKey string         `json:"public_key"`
		Text      []byte         `json:"text"` // in base64
		Signed    passkey.Signed `json:"signed"`
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(&asked) != nil || d.Decode(new(any)) != io.EOF || len(asked.Text) == 0 {
		return errors.New("the question can't be read")
	}
	page, err := passkey.Page(asked.Page)
	if err != nil {
		return err
	}
	key, err := passkey.Parse(asked.ID, asked.PublicKey)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(asked.Text)
	if err := key.Verify(page, sum[:], asked.Signed); err != nil {
		return err
	}
	_, err = fmt.Fprintln(stdout, "This passkey signed this text.")
	return err
}

// cmdApprover adds the passkey of a person to changes.json, after an administrator typed the start of its code.
func cmdApprover(ctx context.Context, cfgPath string, args []string, stdin io.Reader, stdout io.Writer) error {
	fs := flag.NewFlagSet("approver", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	address := fs.String("page", "", "the address of the page for approving")
	if len(args) == 1 && args[0] == "check" {
		return checkSigned(stdin, stdout)
	}
	if len(args) == 0 || args[0] != "add" {
		return errors.New("usage: besfort approver add, besfort approver add --page ADDRESS, or besfort approver check")
	}
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("usage: besfort approver add, or besfort approver add --page ADDRESS")
	}
	page := ""
	if fs.NFlag() != 0 { // also an empty one, which is no address
		var err error
		if page, err = passkey.Page(*address); err != nil {
			return err
		}
	}
	path := filepath.Join(filepath.Dir(cfgPath), "changes.json")
	before, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return errOff
	}
	if err != nil {
		return err
	}
	// The relay checks the same files and folders at its start. Unlike there, root can run this command.
	if err := checkRights(cfgPath); err != nil {
		return err
	}
	file, settings, err := readChanges(before)
	if err != nil {
		return fmt.Errorf("changes.json can't be read, so nothing was added: %w", err)
	}
	ends, err := file.appEnds()
	if err != nil {
		return fmt.Errorf("changes.json: %w. Nothing was added", err)
	}
	if page != "" && file.App == "" {
		return errors.New(`changes.json doesn't say where people read a change. Write the address of the Besfort server into it, such as "app": "https://besfort.example.com", restart the relay, and start this command again`)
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
		return !file.takes(o.App, page) || file.ofAnother(o) == 0 && slices.ContainsFunc(file.Passkeys, func(p passkeyConfig) bool { return p.ID == o.ID })
	})
	if len(all) == 0 && page != "" {
		return openPage(path, page, stdin, stdout)
	}
	if page == "" && !ends.IsZero() && !changeClock().Before(ends) {
		n := len(all)
		// Without an app in the file, the address of each of them would become it.
		if all = slices.DeleteFunc(all, func(o change.Offer) bool { return o.App == cmp.Or(file.App, o.App) }); n > 0 && len(all) == 0 {
			why := "the last day of the passkeys without a page of their own is over, so nothing was added. "
			if file.App == "" {
				return errors.New(why + `Write the address of the Besfort server into changes.json as "app", restart the relay, and name the page with --page`)
			}
			return errors.New(why + "Name the page with --page")
		}
	}
	if len(all) == 0 {
		return errors.New("no new passkey waits here. The person makes it on the page of the Besfort server. It waits for an hour")
	}
	if !atTerminal(stdin) {
		return errors.New("a passkey can only be added in a terminal. Nothing was done")
	}
	for _, o := range all {
		where := "App: "
		if page != "" || file.App != "" && o.App != file.App {
			where = "Page:"
		}
		fmt.Fprintf(stdout, "%s    %s\nPerson:  %q %q\nCode:    %s\n\n", where, o.App, o.For.Name, o.For.ID, approverCode(o.App, o.For.ID, o.ID, o.Public))
	}
	fmt.Fprint(stdout, `With such a passkey, the person can approve the changes that the relay prepares for them, on the page named above. That
goes for every kind of change, such as a new firewall rule or one that is switched off. With "only_at_the_relay": true
in changes.json, a passkey is not enough.

Look at the page where the passkey was made. Is its whole code here, next to the right person?
Then type the first 4 characters of it. Anything else does nothing: `)
	typed := bufio.NewReader(stdin)
	line, _ := unlessStopped(ctx, func() (string, error) { return typed.ReadString('\n') })
	word := strings.ToUpper(strings.TrimSpace(line))
	all = slices.DeleteFunc(all, func(o change.Offer) bool {
		return approverCode(o.App, o.For.ID, o.ID, o.Public)[:4] != word
	})
	if len(all) != 1 || ctx.Err() != nil {
		fmt.Fprintln(stdout, "\nNothing was done.")
		return nil
	}
	o := all[0]
	if n := file.ofAnother(o); n != 0 {
		return fmt.Errorf("another person already has this passkey: it is passkey %d in changes.json. One passkey counts for one person only, so %q needs one of their own. Nothing was added", n, o.For.Name)
	}
	theirs := func(p passkeyConfig) bool { return p.Person == o.For.ID }
	left, replaced := slices.DeleteFunc(slices.Clone(file.Passkeys), theirs), ""
	if old := len(file.Passkeys) - len(left); old > 0 {
		fmt.Fprintf(stdout, "\nOf such passkeys, %q has %d already. Keep them, too? Type yes. Anything else replaces them with the new one: ", o.For.Name, old)
		line, _ := unlessStopped(ctx, func() (string, error) { return typed.ReadString('\n') })
		if ctx.Err() != nil {
			fmt.Fprintln(stdout, "\nNothing was done.")
			return nil
		}
		if strings.EqualFold(strings.TrimSpace(line), "yes") {
			left = file.Passkeys
		} else {
			replaced = " Then it takes the place of the older ones."
		}
	}
	file.App = cmp.Or(file.App, o.App)
	if o.App != file.App {
		page = o.App
	}
	added := passkeyConfig{Person: o.For.ID, ID: o.ID, PublicKey: o.Public}
	if page != "" {
		added.Page = &page
	}
	file.Passkeys = append(left, added)
	after, err := file.text(settings)
	if err != nil {
		return err
	}
	if err := putInPlace(path, path, after); err != nil {
		return err
	}
	when := "after its next start"
	if _, live := takesOver(cfgPath, cfg); live {
		when = "now, without a restart"
	}
	fmt.Fprintf(stdout, "Added for %q. The relay knows it %s.%s\n", o.For.Name, when, replaced)
	return nil
}

// takes says whether a passkey from this address can be added. With a page named, only one from there.
func (c changesConfig) takes(address, page string) bool {
	if page != "" {
		return address == page
	}
	return c.App == "" || address == c.App || slices.ContainsFunc(c.Passkeys, func(p passkeyConfig) bool {
		if p.Page == nil {
			return false
		}
		known, err := passkey.Page(*p.Page)
		return err == nil && known == address
	})
}

// openPage lets the relay that runs take passkeys from this page for an hour, and says where the person makes one.
func openPage(path, page string, stdin io.Reader, stdout io.Writer) error {
	if !atTerminal(stdin) {
		return errors.New("a page can only be named in a terminal. Nothing was done")
	}
	b, err := json.Marshal(pageConfig{page, changeClock().UTC().Truncate(time.Second).Add(time.Hour)})
	if err != nil {
		return err
	}
	if err := putInPlace(filepath.Join(filepath.Dir(path), pageFile), path, append(b, '\n')); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "No new passkey from this page waits here yet. The person makes it within an hour, on the page Changes of the Besfort server, which leads to this address: %s\nWithout the link from there, the address shows nothing. Then start the same command again.\n", page)
	return nil
}

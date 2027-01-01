// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/besfort-ai/besfort/internal/change"
	fortichange "github.com/besfort-ai/besfort/internal/change/fortigate"
	"github.com/besfort-ai/besfort/internal/config"
	"github.com/besfort-ai/besfort/internal/guard"
	"github.com/besfort-ai/besfort/internal/secrets"
)

const restartIt = "sudo systemctl restart besfort"

// Tests replace these.
var (
	// unitLines is a file beside the unit of the service. It names the second keys, so that systemd hands them to the relay.
	unitLines = "/etc/systemd/system/besfort.service.d/besfort-changes.conf"
	systemctl = func(ctx context.Context, args ...string) (string, error) {
		b, err := exec.CommandContext(ctx, "systemctl", args...).Output() //nolint:gosec // G204: a fixed program with fixed words
		return strings.TrimSpace(string(b)), err
	}
	// startsWithin is how long a relay may take until it runs again.
	startsWithin = time.Minute
)

// dialog asks a person one question after the other.
type dialog struct {
	ctx   context.Context
	typed *bufio.Reader
	out   io.Writer
}

// ask returns what the person typed. Without a line there is no answer.
func (d dialog) ask(question string) (string, error) {
	fmt.Fprint(d.out, question)
	line, err := unlessStopped(d.ctx, func() (string, error) { return d.typed.ReadString('\n') })
	if err != nil && strings.TrimSpace(line) == "" {
		fmt.Fprintln(d.out)
		return "", errNoAnswer
	}
	return strings.TrimSpace(line), nil
}

// yes is true only for this word.
func (d dialog) yes(question string) (bool, error) {
	line, err := d.ask(question + " Type yes. Anything else does nothing: ")
	return strings.EqualFold(line, "yes"), err
}

// cmdChanges turns changes on or off. It is only for root at the relay's own computer: no tool and no call of a server leads here.
func cmdChanges(ctx context.Context, cfgPath string, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if len(args) == 0 || len(args) > 2 || args[0] != "on" && args[0] != "off" || len(args) == 2 && (args[1] == "" || args[1][0] == '-') {
		return errors.New("usage: besfort changes on [DEVICE], or besfort changes off [DEVICE]")
	}
	if err := asAdmin(); err != nil {
		return err
	}
	device := ""
	if len(args) == 2 {
		device = args[1]
	}
	d := dialog{ctx, bufio.NewReader(stdin), stdout}
	if args[0] == "off" {
		return turnOff(d, cfgPath, device, atTerminal(stdin))
	}
	if !atTerminal(stdin) {
		return errors.New("changes can only be turned on in a terminal. Nothing was done")
	}
	hidden := io.Reader(d.typed)
	if _, ok := stdin.(*os.File); ok {
		hidden = stdin // the terminal itself, so that it doesn't show the key
	}
	return turnOn(d, cfgPath, device, func(what string) (string, error) {
		key, err := readSecret(ctx, what, hidden, stderr)
		if err == nil && key == "" {
			err = errNoAnswer
		}
		if key != "" {
			guard.Own(key) // so that no text below can show it
		}
		return key, err
	})
}

// openChanges reads changes.json for a command that writes it. Without a file, before is nil.
func openChanges(cfgPath string) (file changesConfig, settings, before []byte, err error) {
	before, err = os.ReadFile(filepath.Join(filepath.Dir(cfgPath), "changes.json"))
	if errors.Is(err, fs.ErrNotExist) {
		return file, nil, nil, checkFiles(cfgPath)
	}
	if err == nil {
		err = checkRights(cfgPath)
	}
	if err != nil {
		return file, nil, nil, err
	}
	if file, settings, err = readChanges(before); err == nil {
		_, err = file.approvers()
	}
	if err != nil {
		return file, nil, nil, fmt.Errorf("changes.json can't be read, so it stays as it is, and changes are off until somebody repairs it: %w", err)
	}
	return file, settings, before, nil
}

// writeChanges writes changes.json, unless somebody else changed it since before. A new one gets the owner and the rights of the config,
// which the relay reads, too.
func writeChanges(cfgPath string, before, after []byte) error {
	path := filepath.Join(filepath.Dir(cfgPath), "changes.json")
	now, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if !bytes.Equal(now, before) || (err == nil) != (before != nil) {
		return errors.New("somebody else changed changes.json in the meantime, so it stays as it is. Start the command again")
	}
	like := path
	if before == nil {
		like = cfgPath
	}
	return putInPlace(path, like, after)
}

func turnOff(d dialog, cfgPath, device string, person bool) error {
	file, settings, before, err := openChanges(cfgPath)
	if err != nil {
		return err
	}
	off := file.names()
	if device != "" && slices.Contains(off, device) {
		off = []string{device}
	} else if device != "" || len(off) == 0 {
		fmt.Fprintf(d.out, "Changes are off there already. They are on for: %s.\n", orNone(off))
		return nil
	}
	for _, name := range off {
		file.without(name)
	}
	after, err := file.text(settings)
	if err != nil {
		return err
	}
	if err := writeChanges(cfgPath, before, after); err != nil {
		return err
	}
	fmt.Fprintf(d.out, "changes.json no longer names: %s. Still on for: %s.\n", strings.Join(off, ", "), orNone(file.names()))
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return fmt.Errorf("the file is written, but the config can't be read, so nobody knows which changes wait: %w. Restart the relay: %s", err, restartIt)
	}
	runs, live := takesOver(cfgPath, cfg)
	if live || !runs {
		fmt.Fprintln(d.out, "This counts at once. Changes that waited there can't be approved any more.")
	}
	var ended int
	var begun []string
	r := &change.Relay{Dir: changesDir(cfg), Now: changeClock}
	err = asOwner(r.Dir, func() (err error) {
		ended, begun, err = r.TurnedOff(func(name string) bool { return slices.Contains(off, name) })
		return err
	})
	switch {
	case err != nil && !errors.Is(err, fs.ErrNotExist): // without the folder, there never was a change
		fmt.Fprintln(d.out, "note: the changes that wait could not be ended. When somebody turns changes on again, each of them can still be approved until the time that stands in its text after \"Valid to\":", shownError(err))
	case ended != 0:
		fmt.Fprintf(d.out, "Changes that waited and are ended now: %d.\n", ended)
	}
	for _, id := range begun {
		fmt.Fprintf(d.out, "Change %s has begun already, and it goes on to its end. Look at the device.\n", id)
	}
	fmt.Fprintln(d.out, "The second key is still stored here. Delete it on the device, too.")
	if live || !runs {
		return nil
	}
	fmt.Fprintln(d.out, "The relay that runs now read changes.json only at its start. It has to restart before this counts.")
	if !person {
		return errors.New("changes are not off yet. Restart the relay: " + restartIt)
	}
	if again, err := restart(d, cfgPath, cfg); err != nil || !again {
		return errors.Join(errors.New("changes are not off yet. They are after a restart of the relay: "+restartIt), err)
	}
	return nil
}

func orNone(names []string) string { return cmp.Or(strings.Join(names, ", "), "none") }

func turnOn(d dialog, cfgPath, device string, secret func(what string) (string, error)) error {
	const nothing = ". Nothing was changed"
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	if _, err := loadConnection(cfgPath); err != nil {
		return fmt.Errorf("changes need a relay that is connected to a Besfort server: %w", err)
	}
	file, settings, before, err := openChanges(cfgPath)
	if err != nil {
		return err
	}
	store, err := keyStore("systemd")
	if err != nil {
		return errors.New("changes need a relay that runs as a service on Linux. The guide: " + docs + "connect.md#linux")
	}
	if state, err := systemctl(d.ctx, "show", "--property=LoadState", "--value", "besfort.service"); err != nil || state != "loaded" {
		return errors.New("there is no service besfort on this computer, and changes need it. The guide: " + docs + "connect.md#linux")
	}
	var names, all []string
	for _, f := range cfg.FortiGate {
		names = append(names, f.Name)
	}
	all = append(all, names...)
	for _, o := range cfg.OPNsense {
		all = append(all, o.Name)
	}
	for _, name := range file.names() {
		if !slices.Contains(all, name) { // the relay wouldn't start with it
			return fmt.Errorf("changes.json names %q, which the config doesn't have. Take it out first, as root: besfort changes off %s%s", name, name, nothing)
		}
	}
	const byHand = "besfort changes on is only for a FortiGate. For an OPNsense, do it by hand: " + docs + "change-rules.md#1-make-a-second-key"
	if len(names) == 0 {
		return errors.New("the config has no FortiGate. " + byHand)
	}
	if device == "" {
		fmt.Fprintf(d.out, "The relay changes nothing by itself. It prepares a change, and a person approves it.\n\nFortiGates: %s\nChanges are on for: %s\n", strings.Join(names, ", "), orNone(file.names()))
		if device, err = d.ask("Which FortiGate? "); err != nil {
			return err
		}
	}
	i := slices.Index(names, device)
	if i < 0 && slices.Contains(all, device) {
		return errors.New(byHand + nothing)
	}
	if i < 0 {
		return errors.New("the config has no FortiGate with this name. There are: " + strings.Join(names, ", ") + nothing)
	}
	what, err := d.ask(fmt.Sprintf("\nWhat may be changed on %s? The rights of the second key decide it.\n  1  firewall rules\n  2  firewall rules, addresses, services and groups of them\nType 1 or 2: ", device))
	if err != nil {
		return err
	}
	rights := map[string]string{"1": "Firewall: Policy", "2": "Firewall: Policy, Address and Service"}[what]
	if rights == "" {
		return errors.New("this is neither 1 nor 2" + nothing)
	}
	fmt.Fprintf(d.out, "\nThe second key needs these rights and no others: %s, read and write.\nHow to make it: %schange-rules.md#1-make-a-second-key\n", rights, docs)

	mine, err := storesOn(storesOfRoot(), cfgPath, cfg)
	if err != nil {
		return err
	}
	f := cfg.FortiGate[i]
	first, err := mine.Resolve(d.ctx, f.Credential)
	if err != nil {
		return fmt.Errorf("the key for reading can't be read here, so the relay can't compare the two keys: %w%s", shownError(err), nothing)
	}
	key, err := secret("The second key")
	if err != nil {
		return err
	}
	if fortichange.SameKey(first, key) {
		return errors.New("this is the key for reading. Changes need another one, with rights of its own" + nothing)
	}
	can, err := fortichange.CheckKey(d.ctx, fortichange.Config{Name: f.Name, URL: f.URL, VDOM: f.VDOM, Read: first, Change: key, CAFile: f.CAFile, PinSHA256: f.PinSHA256, Objects: what == "2"})
	if err != nil {
		return fmt.Errorf("%s: %w%s", device, shownError(err), nothing)
	}
	if len(can.Missing) != 0 {
		return fmt.Errorf("the key works, but it has too few rights. It is missing: %s. Give them to it on the device, then start the command again%s", strings.Join(can.Missing, ", "), nothing)
	}
	fmt.Fprintln(d.out, "\nThe key works. It is another one than the key for reading, and it may read all that it has to change.\n"+
		"Whether it may also write there shows only at the first change, because the relay sends nothing before somebody approved it.")
	if len(can.More) != 0 {
		fmt.Fprintf(d.out, "\nTHIS KEY HAS TOO MANY RIGHTS. It may also read: %s.\nBetter stop here, and take these rights away on the device first.\n", strings.Join(can.More, ", "))
	}

	name := freeName(cfgPath, device)
	if slices.ContainsFunc(file.FortiGate, func(f fortiKey) bool { return f.Name == device && f.Any }) {
		fmt.Fprintf(d.out, "\nany_setting goes out of changes.json for %s, because this looked only at the rights for %s.\nHow to switch it on again: %schange-rules.md#change-any-other-setting\n", device, rights, docs)
	}
	file.without(device)
	file.FortiGate = append(file.FortiGate, fortiKey{Name: device, Credential: "systemd:" + name})
	after, err := file.text(settings)
	if err != nil {
		return err
	}
	had, err := store.Has(d.ctx, name)
	if err != nil {
		return err
	}
	fmt.Fprintf(d.out, "\nThis would stand in %s:\n%s", filepath.Join(filepath.Dir(cfgPath), "changes.json"), after)
	fmt.Fprintf(d.out, "The key would be stored encrypted under systemd:%s, only for the relay's service.\n", name)
	if had {
		fmt.Fprintln(d.out, "There is a key under this name already. The new one takes its place.")
	}
	if ok, err := d.yes("\nStore the key and write the file?"); err != nil || !ok {
		if err == nil {
			fmt.Fprintln(d.out, "\nNothing was done.")
		}
		return err
	}
	// From here on, nobody stops it halfway. The file comes last: until then, nothing is on that wasn't on before.
	whole := context.WithoutCancel(d.ctx)
	if err := store.Set(whole, name, key); err != nil {
		if !had {
			err = errors.Join(err, store.Delete(whole, name))
		}
		return fmt.Errorf("the key could not be stored, so changes.json stays as it is: %w", shownError(err))
	}
	err = handOver(name)
	if err == nil {
		_, err = systemctl(whole, "daemon-reload")
	}
	if err == nil {
		err = writeChanges(cfgPath, before, after)
	}
	if err != nil {
		return fmt.Errorf("the key is stored, but changes.json stays as it is, so nothing new is on: %w", err)
	}
	fmt.Fprintln(d.out, "\nThe key is stored, and changes.json is written. The relay has to restart once, because systemd hands it a new key only then.")
	again, err := restart(d, cfgPath, cfg)
	if err != nil || !again {
		return err
	}
	if _, live := takesOver(cfgPath, cfg); !live {
		return errors.New("the relay runs again, but changes are off. Its log says why: sudo journalctl -u besfort")
	}
	fmt.Fprintf(d.out, "The relay runs again. Changes are on for: %s. Each one waits until a person approves it.\n", strings.Join(file.names(), ", "))
	if len(file.Passkeys) == 0 {
		fmt.Fprintln(d.out, "To approve in the browser, make a passkey on the page Changes of your Besfort server, then start as root: besfort approver add")
	}
	return nil
}

// storesOfRoot are the places for keys on this computer. systemd gives a key only to the service, but root can decrypt the stored one.
func storesOfRoot() *secrets.Resolver {
	r := openStores()
	if s, ok := r.Store("systemd"); ok {
		if o, ok := s.(opener); ok {
			r.With("systemd", ofRoot{o})
		}
	}
	return r
}

type opener interface {
	Open(ctx context.Context, key string) (string, error)
}

type ofRoot struct{ opener }

func (o ofRoot) Get(ctx context.Context, key string) (string, error) { return o.Open(ctx, key) }

// freeName is a name for the second key that no device in the config uses for its first one.
func freeName(cfgPath, device string) string {
	b, _ := os.ReadFile(cfgPath)
	name := device + "-change"
	for bytes.Contains(b, []byte(`"systemd:`+name+`"`)) {
		name += "-2"
	}
	return name
}

// handOver makes systemd give this key to the service from its next start on. The key has to be stored already: the service doesn't
// start without it.
func handOver(name string) error {
	b, err := os.ReadFile(unitLines)
	if errors.Is(err, fs.ErrNotExist) {
		b, err = []byte("# Written by besfort changes on. These are the second keys, for changes.\n[Service]\n"), os.MkdirAll(filepath.Dir(unitLines), 0o755) //nolint:gosec // as systemd's own
	}
	if err != nil {
		return err
	}
	line := "LoadCredentialEncrypted=" + name
	if slices.Contains(strings.Split(string(b), "\n"), line) {
		return nil
	}
	if len(b) != 0 && b[len(b)-1] != '\n' {
		b = append(b, '\n')
	}
	return os.WriteFile(unitLines, append(b, line+"\n"...), 0o644) //nolint:gosec // it names keys and holds none
}

// restart restarts the service after a question, and waits until the relay runs again.
func restart(d dialog, cfgPath string, cfg *config.Config) (again bool, err error) {
	ok, err := d.yes("Calls that run now end. Restart the relay?")
	if err != nil || !ok {
		fmt.Fprintln(d.out, "\nThe relay goes on as before until it restarts: "+restartIt)
		return false, nil
	}
	const look = "Its log says why: sudo journalctl -u besfort"
	began := time.Now()
	if _, err := systemctl(d.ctx, "restart", "besfort.service"); err != nil {
		return false, fmt.Errorf("the relay could not be restarted: %w. %s", err, look)
	}
	c, err := loadConnection(cfgPath)
	if err != nil {
		return false, err
	}
	for time.Since(began) < startsWithin {
		if s, err := readState(cfg, c); err == nil && !s.Since.Before(began) {
			return true, nil
		}
		select {
		case <-d.ctx.Done():
			return false, d.ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	return false, errors.New("the relay doesn't run yet. " + look + ". To turn changes off again, start as root: besfort changes off")
}

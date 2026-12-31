// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/config"
)

// here is the time zone of this computer. A test takes another one, and time.Local is for the whole program.
var here = time.Local

const auditUsage = "usage: besfort audit [--last N] [--day YYYY-MM-DD] [--device NAME] [--refused] [FILE]\n   or: besfort audit verify [--kept NUMBER/HASH] [FILE]"

func cmdAudit(cfgPath string, args []string, stdout io.Writer) error {
	if len(args) > 0 && args[0] == "verify" {
		return verifyAudit(cfgPath, args[1:], stdout)
	}

	var want calls
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	fs.SetOutput(io.Discard) // the error comes back
	fs.IntVar(&want.last, "last", 20, "")
	fs.StringVar(&want.day, "day", "", "")
	fs.StringVar(&want.device, "device", "", "")
	fs.BoolVar(&want.refused, "refused", false, "")
	if err := fs.Parse(args); err != nil {
		return fmt.Errorf("%w\n%s", err, auditUsage)
	}
	if fs.NArg() > 1 {
		return errors.New("only one file, and options stand before it\n" + auditUsage)
	}
	if want.last < 1 {
		return errors.New("--last needs a number from 1 up")
	}
	if _, err := time.Parse(time.DateOnly, want.day); want.day != "" && err != nil {
		return errors.New("--day needs a day like 2026-12-24")
	}
	path, err := auditFile(cfgPath, fs.Args())
	if err != nil {
		return err
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	r, err := audit.Whole(f)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	broken := audit.Read(r, want.see)
	want.print(stdout, path)
	if broken != nil {
		return fmt.Errorf("%s: %w. The list ends before that line, and nothing from there on can be trusted", path, broken)
	}
	return nil
}

// verifyAudit checks the whole file, and that an event which somebody noted before is still in it.
func verifyAudit(cfgPath string, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	fs.SetOutput(io.Discard) // the error comes back
	text := fs.String("kept", "", "")
	if err := fs.Parse(args); err != nil {
		return fmt.Errorf("%w\n%s", err, auditUsage)
	}
	var kept end
	var err error
	fs.Visit(func(*flag.Flag) { kept, err = parseEnd(*text) }) // also when the text is empty
	if err != nil {
		return err
	}
	if fs.NArg() > 1 {
		return errors.New(auditUsage)
	}
	path, err := auditFile(cfgPath, fs.Args())
	if err != nil {
		return err
	}
	var last, same end
	err = readAudit(path, func(e audit.Event) {
		last = end{e.Seq, e.Hash}
		if e.Seq == kept.number {
			same = last
		}
	})
	switch {
	case errors.Is(err, audit.ErrChanged) && fs.NArg() == 0:
		return fmt.Errorf("%s: %w. The relay doesn't start with this file. %s", path, err, audit.PutAside)
	case errors.Is(err, os.ErrPermission):
		return fmt.Errorf("%w. Run this as the user of the relay, or as root or an administrator", err)
	case err != nil:
		return fmt.Errorf("%s: %w", path, err)
	}
	fmt.Fprintf(stdout, "%s: %d events, chain intact. Last hash %s\n", path, last.number, last.hash)
	const another = "Did you put a file aside since you noted it? Then name that file"
	switch {
	case kept.number > last.number:
		return fmt.Errorf("event %d, which you kept, is not in this file. %s", kept.number, another)
	case kept != same:
		return fmt.Errorf("event %d has another hash than the one you kept. %s", kept.number, another)
	case kept.number > 0:
		fmt.Fprintf(stdout, "Event %d is still the one you kept, and so are all events before it.\n", kept.number)
	}
	if kept.number == 0 {
		fmt.Fprintln(stdout, "Alone, this can't show that events at the end are gone, or that somebody wrote the file anew.")
	}
	if last.number > 0 {
		fmt.Fprintf(stdout, "Keep this on another computer: %d/%s\nLater, besfort audit verify --kept with this text checks that all events up to this one are still there and unchanged.\n", last.number, last.hash)
	}
	return nil
}

// readAudit hands every event of a file to see, oldest first.
func readAudit(path string, see func(audit.Event)) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	r, err := audit.Whole(f)
	if err != nil {
		return err
	}
	return audit.Read(r, see)
}

// end is the last event of a record at some time: its number and its hash.
type end struct {
	number int64
	hash   string
}

func parseEnd(text string) (end, error) {
	number, hash, _ := strings.Cut(strings.TrimSpace(text), "/")
	n, err := strconv.ParseInt(number, 10, 64)
	if raw, wrong := hex.DecodeString(hash); err != nil || wrong != nil || n < 1 || len(raw) != sha256.Size {
		return end{}, errors.New("--kept needs the text that besfort audit verify showed, NUMBER/HASH")
	}
	return end{n, strings.ToLower(hash)}, nil
}

func auditFile(cfgPath string, args []string) (string, error) {
	if len(args) == 1 {
		return args[0], nil
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return "", err
	}
	return cfg.AuditFile, nil
}

// calls picks the last calls that somebody asked for, and counts all of them.
type calls struct {
	last        int
	day, device string
	refused     bool

	found                          []audit.Event // at most last
	all, fit, noDevice, notWritten int
}

func (c *calls) see(e audit.Event) {
	onDay := c.day == "" || e.Time.In(here).Format(time.DateOnly) == c.day
	if e.Tool == "" && e.LeftOut > 0 { // no call, only the number of those without a line
		if onDay {
			c.notWritten += e.LeftOut
		}
		return
	}
	c.all++
	if !onDay || c.refused && outcome(e) != refused {
		return
	}
	if c.device != "" && e.Device != c.device {
		if e.Device == "" {
			c.noDevice++
		}
		return
	}
	c.fit++
	c.found = append(c.found, e)
	if len(c.found) > c.last {
		c.found = c.found[1:]
	}
}

func (c *calls) print(out io.Writer, path string) {
	day := ""
	for _, e := range c.found {
		at := e.Time.In(here)
		if d := at.Format("Monday, 2006-01-02"); d != day {
			day = d
			fmt.Fprintln(out, day)
		}
		fmt.Fprintf(out, "  %s  %-8s  %s\n", at.Format(time.TimeOnly), outcome(e), strings.TrimSpace(cmp.Or(short(e.Tool), "(no name)")+" "+short(string(e.Args))))
		fmt.Fprintf(out, "  %20s%s\n", "", about(e))
		if why := strings.TrimSpace(e.Reason + " " + e.Error); why != "" {
			fmt.Fprintf(out, "  %20swhy: %s\n", "", short(why))
		}
	}
	fmt.Fprintf(out, "%s: %d of %d calls shown, %d in the file. Times are those of this computer.\n", path, len(c.found), c.fit, c.all)
	if c.noDevice > 0 {
		fmt.Fprintf(out, "%d more name no device, for example list_devices or a refused call. Leave out --device to see them.\n", c.noDevice)
	}
	if c.notWritten > 0 {
		fmt.Fprintf(out, "%d more were refused and only counted, because too many came at once.\n", c.notWritten)
	}
}

const refused = "refused"

func outcome(e audit.Event) string {
	switch {
	case e.Decision == audit.Denied && e.Outcome != audit.Canceled: // nobody refused one that ended before it began
		return refused
	case e.Outcome == audit.Failed:
		return "failed"
	}
	return short(e.Outcome)
}

// about says who asked, which device, and how much came back.
func about(e audit.Event) string {
	var parts []string
	if e.Device != "" {
		parts = append(parts, "device "+short(e.Device))
	}
	if e.Person != nil {
		parts = append(parts, "for "+short(e.Person.Name))
	}
	if e.Connection != nil {
		parts = append(parts, "with "+short(e.Connection.Name))
	}
	if e.Client != "" {
		parts = append(parts, "with "+short(e.Client))
	}
	if e.ResultBytes > 0 {
		parts = append(parts, fmt.Sprintf("%d bytes back", e.ResultBytes))
	}
	if e.Removed > 0 {
		parts = append(parts, fmt.Sprintf("%d removed by the relay", e.Removed))
	}
	if e.Truncated {
		parts = append(parts, "cut, because it was too long")
	}
	return strings.Join(append(parts, fmt.Sprintf("%d ms", e.DurationMS)), ", ")
}

// short is shown for a text that may be long. The file has the whole of it.
func short(s string) string {
	const most = 300
	r := []rune(shown(s))
	if len(r) > most {
		return string(r[:most]) + " ..."
	}
	return string(r)
}

// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"cmp"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/besfort-ai/relay/internal/audit"
	"github.com/besfort-ai/relay/internal/config"
)

const auditUsage = "usage: besfort audit [--last N] [--day YYYY-MM-DD] [--device NAME] [--refused] [FILE]\n   or: besfort audit verify [FILE]"

func cmdAudit(cfgPath string, args []string, stdout io.Writer) error {
	if len(args) > 0 && args[0] == "verify" {
		if len(args) > 2 {
			return errors.New(auditUsage)
		}
		path, err := auditFile(cfgPath, args[1:])
		if err != nil {
			return err
		}
		n, last, err := audit.VerifyFile(path)
		switch {
		case errors.Is(err, audit.ErrChanged) && len(args) == 1:
			return fmt.Errorf("%s: %w. The relay doesn't start with this file. %s", path, err, audit.PutAside)
		case errors.Is(err, os.ErrPermission):
			return fmt.Errorf("%w. Run this as the user of the relay, or as root or an administrator", err)
		case err != nil:
			return fmt.Errorf("%s: %w", path, err)
		}
		fmt.Fprintf(stdout, "%s: %d events, chain intact. Last hash %s\n", path, n, last)
		fmt.Fprintln(stdout, "This can't show that events at the end are gone, or that somebody wrote the file anew. Keep the number and the hash on another computer: that event must still have that hash later.")
		return nil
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
	onDay := c.day == "" || e.Time.Local().Format(time.DateOnly) == c.day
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
		at := e.Time.Local()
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

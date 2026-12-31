// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/besfort-ai/besfort/connectors/switches"
	"github.com/besfort-ai/besfort/internal/config"
	"github.com/besfort-ai/besfort/internal/search"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

const searchWarning = `This asks %d addresses in %s: ports %s, about %d addresses a second.
It tries no password and changes nothing. But it can set off security alarms. Tell whoever watches them.
Leave out networks with machines or medical devices: some of them stop when somebody asks them something.

Type "yes" to start: `

// These two are what a test replaces: it has no private network.
var (
	searcher    = search.Usual
	searchRange = search.Range
)

// cmdSearch shows whom the configured switches know, and what answers in a range. The list goes only to the screen.
func cmdSearch(ctx context.Context, cfgPath string, args []string, stdin io.Reader, stdout io.Writer) error {
	if len(args) > 1 {
		return errors.New("usage: besfort search [RANGE], for example besfort search 192.168.1.0/24")
	}
	var in netip.Prefix
	if len(args) == 1 {
		var err error
		if in, err = searchRange(args[0]); err != nil {
			return err
		}
	}
	known := map[netip.Addr]string{}
	_, err := os.Stat(cfgPath)
	switch {
	case errors.Is(err, os.ErrNotExist): // whoever looks for the first device has no config yet
		fmt.Fprintf(stdout, "There is no config yet, so no switch can say what is connected to it.\n\n")
	case err != nil:
		return err
	default:
		cfg, conn, err := loadDevices(ctx, cfgPath)
		if err != nil {
			return err
		}
		showNeighbors(ctx, cfg, conn, stdout)
		known = configured(conn)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(args) == 0 {
		fmt.Fprintln(stdout, "To look through a range of addresses as well: besfort search 192.168.1.0/24")
		return nil
	}
	ports := strings.Join(append(append([]string{}, searcher.HTTPS...), searcher.SSH...), ", ") + " and " + strings.Join(searcher.SNMP, ", ") + " (SNMP)"
	fmt.Fprintf(stdout, searchWarning, search.Count(in), in, ports, time.Second/searcher.Pause)
	line, err := unlessStopped(ctx, func() (string, error) { return bufio.NewReader(stdin).ReadString('\n') })
	if (err != nil && !errors.Is(err, io.EOF)) || strings.TrimSpace(line) != "yes" {
		return errors.New("nothing was searched, because nobody typed \"yes\"")
	}
	fmt.Fprintln(stdout)
	found, err := searcher.Run(ctx, in)
	if err != nil {
		return err
	}
	for _, f := range found {
		showFound(stdout, f, known[f.Address])
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "Nothing answered on these ports.")
		return nil
	}
	fmt.Fprintf(stdout, "\n%d answered. What a device says about itself is only a hint, and nobody checked it.\nThis list is stored nowhere.\n", len(found))
	return nil
}

func showFound(out io.Writer, f search.Found, name string) {
	what := f.What
	if what == "" {
		what = "unknown maker"
	}
	if f.Says != "" {
		what += ", certificate for " + shown(f.Says)
	}
	fmt.Fprintf(out, "%s: %s: %s\n", f.Address, f.State, what)
	switch {
	case name != "":
		fmt.Fprintf(out, "    Already in the config: %s\n", name)
	case f.State == search.NotRecognized:
		fmt.Fprintf(out, "    Look which device this is. If it can speak SNMP, switch that on: %ssnmp-device-setup.md\n", docs)
		fmt.Fprintf(out, "    No SNMP, but an API of its own over HTTPS with a key? %sapi-device-setup.md\n    With neither of the two, the relay can't read this device.\n", docs)
	case f.State == search.General:
		// Over SNMP they tell only the maker, and the relay has a reader for one kind of device of theirs.
		switch f.What {
		case "Fortinet":
			fmt.Fprintf(out, "    Is it a FortiGate? %sfortigate-setup.md\n", docs)
		case "Ubiquiti":
			fmt.Fprintf(out, "    Is it a UniFi console? %sunifi-setup.md\n", docs)
		}
		fmt.Fprintf(out, "    It answers over SNMP. Is it a switch? %sswitch-setup.md\n    Another device: %s%s\n", docs, docs, f.Guide)
	default:
		fmt.Fprintf(out, "    Next: %s%s\n", docs, f.Guide)
	}
}

// configured are the addresses in the config, with the names of the devices. One that stands there as a name isn't found again.
func configured(conn devices) map[netip.Addr]string {
	all := map[netip.Addr]string{}
	for _, c := range conn.all() {
		list, ok := c.(sdk.DeviceLister)
		if !ok {
			continue
		}
		for _, d := range list.Devices() {
			host := d.Address
			if h, _, err := net.SplitHostPort(host); err == nil {
				host = h
			}
			if a, err := netip.ParseAddr(host); err == nil {
				all[a.Unmap()] = d.Name
			}
		}
	}
	return all
}

// showNeighbors asks each device with SNMP in the config what is connected to it.
func showNeighbors(ctx context.Context, cfg *config.Config, conn devices, out io.Writer) {
	show := func(cl *switches.Client, name string, err error) {
		var p *switches.Page[*switches.Neighbor]
		if err == nil {
			p, err = cl.Neighbors(ctx, "", 0, 500)
		}
		if err != nil {
			fmt.Fprintf(out, "%s: can't say what is connected to it. besfort check says why.\n", name)
			return
		}
		fmt.Fprintf(out, "%s knows %d neighbors.\n", name, p.Total)
		for _, n := range p.Items {
			called := "without a name"
			if n.Name != nil && *n.Name != "" {
				called = shown(*n.Name)
			}
			fmt.Fprintf(out, "    port %s: %s %s\n", shown(n.Port), called, shown(strings.Join(n.Addresses, " ")))
		}
	}
	for _, d := range cfg.Switches {
		cl, err := conn.switches.Device(d.Name)
		show(cl, d.Name, err)
	}
	for _, d := range cfg.SNMPDevices {
		cl, err := conn.snmp.Device(d.Name)
		show(cl, d.Name, err)
	}
	if len(cfg.Switches)+len(cfg.SNMPDevices) > 0 {
		fmt.Fprintln(out)
	}
}

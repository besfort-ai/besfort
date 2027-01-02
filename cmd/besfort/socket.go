// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"runtime"
	"sync/atomic"
	"syscall"
	"time"
)

// Windows has numbers of its own for a socket: "connection refused", and "the rights don't allow it". The ones that Go
// knows by name are others there.
const (
	wsaRefused = syscall.Errno(10061)
	wsaClosed  = syscall.Errno(10013)
)

var errUsage = errors.New("wrong arguments")

// mcpWay is how the relay talks to AI clients. Without a path it is one client, over this program's input and output.
type mcpWay struct {
	socket  string // hand everything to the relay that listens there
	listen  string // be the relay that listens there
	log     bool   // that one writes its messages into a file
	catalog bool   // only list the tools, without a config
}

// mcpArgs reads what stands behind mcp.
func mcpArgs(args []string, stderr io.Writer) (way mcpWay, err error) {
	flags := flag.NewFlagSet("mcp", flag.ContinueOnError)
	flags.SetOutput(io.Discard) // one message for every mistake
	flags.StringVar(&way.socket, "socket", "", "")
	flags.StringVar(&way.listen, "listen", "", "")
	flags.BoolVar(&way.log, "log", false, "")
	flags.BoolVar(&way.catalog, "catalog", false, "")
	if err := flags.Parse(args); err != nil || flags.NArg() > 0 || !way.catalog && len(args) > 0 && (way.socket == "") == (way.listen == "") || way.catalog && (way.socket != "" || way.listen != "") || way.log && way.listen == "" {
		fmt.Fprintln(stderr, "error: besfort mcp takes nothing but --catalog, --socket PATH, or --listen PATH with or without --log, behind it, so nothing was done. --config belongs before the command: besfort --config FILE mcp")
		return mcpWay{}, errUsage
	}
	return way, nil
}

// nobodyListens says whether the socket is there, but no relay behind it.
func nobodyListens(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, wsaRefused)
}

// lookAt says where a person finds out why no answer comes: whether the relay is on, who may ask it, and why it stopped.
type lookAt struct{ on, who, why string }

func whereToLook(system string) lookAt {
	switch system {
	case "windows":
		return lookAt{"Does it run? Get-ScheduledTask \"Besfort relay for AI clients\"", "The rights of the folder of this socket say who may",
			`Why: C:\ProgramData\Besfort\relay\mcp.log`}
	case "darwin":
		return lookAt{"Is its socket on? sudo launchctl print system/ai.besfort.mcp", "SockPathOwner in /Library/LaunchDaemons/ai.besfort.mcp.plist says who may",
			"Why: sudo tail -n 5 /Library/Besfort/record/relay.log"}
	}
	return lookAt{"Is its socket on? systemctl status besfort-mcp.socket", "SocketUser= in the settings of besfort-mcp.socket says who may",
		"Why: sudo journalctl -u 'besfort-mcp@*' -n 20"}
}

// cmdSocket stands between an AI client and a relay that runs under another user. It only hands the
// messages on. It reads no config and no key, because whoever starts it could read them too.
func cmdSocket(ctx context.Context, path string, stdin io.Reader, stdout io.Writer) error {
	look := whereToLook(runtime.GOOS)
	c, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "unix", path)
	switch {
	case errors.Is(err, fs.ErrNotExist), nobodyListens(err),
		errors.Is(err, syscall.ENOTSOCK): // macOS says the last one for a file that is no socket
		return fmt.Errorf("no relay listens at %s. %s", path, look.on)
	case errors.Is(err, fs.ErrPermission), errors.Is(err, wsaClosed):
		return fmt.Errorf("this user may not ask the relay at %s. %s", path, look.who)
	case err != nil:
		return err
	}
	defer c.Close()
	defer context.AfterFunc(ctx, func() { _ = c.Close() })()

	var left atomic.Bool // the client went first
	go func() {
		_, err := io.Copy(c, stdin)
		if err == nil {
			left.Store(true)
		}
		_ = c.(*net.UnixConn).CloseWrite() // the relay still writes down what runs
	}()
	n, err := io.Copy(stdout, c)
	switch {
	case ctx.Err() != nil, left.Load():
		return nil
	case n == 0:
		return errors.New("the relay stopped before it said anything. " + look.why)
	case err != nil:
		return fmt.Errorf("the connection to the relay broke: %w", err)
	}
	return errors.New("the relay stopped. " + look.why)
}

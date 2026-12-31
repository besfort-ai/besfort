// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"runtime"
	"sync"
	"time"

	"github.com/besfort-ai/besfort/internal/guard"
	"github.com/besfort-ai/besfort/internal/mcpserver"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// maxClients is how many AI clients one relay answers at the same time, as MaxConnections= says on Linux.
const maxClients = 32

// serveSocket answers every AI client that connects to the socket at path. All of them share the limit of calls. The
// rights of the folder say who gets to the socket, so nobody else may be able to open that folder.
func serveSocket(ctx context.Context, path string, tools *mcpserver.Tools, logger *slog.Logger) error {
	l, err := listenAt(ctx, path)
	if err != nil {
		return err
	}
	defer context.AfterFunc(ctx, func() { _ = l.Close() })()
	defer l.Close()
	var clients sync.WaitGroup
	defer clients.Wait()
	places := make(chan struct{}, maxClients)
	var broken, full, gone seldom // whoever may ask must not be able to fill the disk with messages
	for {
		c, err := l.Accept()
		switch {
		case ctx.Err() != nil:
			if err == nil {
				_ = c.Close()
			}
			return nil
		case err != nil:
			// For example too many open files. The clients that are here go on.
			broken.say(func(left int) {
				logger.Warn("a client could not connect", "error", err, "more_since_the_last_message", left)
			})
			select {
			case <-ctx.Done():
			case <-time.After(time.Second):
			}
			continue
		}
		select {
		case places <- struct{}{}:
		default:
			full.say(func(left int) {
				logger.Warn("a client was sent away, because as many as possible are connected", "clients", maxClients, "more_since_the_last_message", left)
			})
			_ = c.Close()
			continue
		}
		clients.Go(func() {
			defer func() { <-places }()
			defer c.Close()
			defer context.AfterFunc(ctx, func() { _ = c.Close() })()
			if err := tools.Server().Run(ctx, &mcp.IOTransport{Reader: c, Writer: c}); err != nil && ctx.Err() == nil && !errors.Is(err, net.ErrClosed) {
				gone.say(func(left int) { // the error can quote the client, as much as it sent
					logger.Info("a client is gone", "error", guard.Cut(err.Error(), 300), "more_since_the_last_message", left)
				})
			}
		})
	}
}

// listenAt opens the socket. One that a relay left behind that didn't end well goes away first. In a folder that is open
// to others, nothing changes.
func listenAt(ctx context.Context, path string) (net.Listener, error) {
	if err := closedFolder(path); err != nil {
		return nil, err
	}
	switch info, err := os.Lstat(path); {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return nil, err
	case info.Mode()&os.ModeSocket == 0:
		return nil, fmt.Errorf("%s is there already and is no socket of a relay, so nothing was changed. Give another path", path)
	default:
		c, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "unix", path)
		if err == nil {
			_ = c.Close()
			return nil, fmt.Errorf("another relay listens at %s already: stop it first, or give another path", path)
		}
		if !nobodyListens(err) {
			return nil, err
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	}
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	// On Windows the file gets its rights from the folder. On other systems only this user can ask.
	if runtime.GOOS != "windows" {
		if err := os.Chmod(path, 0o600); err != nil {
			_ = l.Close()
			return nil, err
		}
	}
	return l, nil
}

// seldom lets one message out in a minute and counts the others.
type seldom struct {
	mu   sync.Mutex
	last time.Time
	left int
}

func (s *seldom) say(message func(left int)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.last.IsZero() && time.Since(s.last) < time.Minute {
		s.left++
		return
	}
	message(s.left)
	s.last, s.left = time.Now(), 0
}

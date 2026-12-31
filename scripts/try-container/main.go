// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Command try-container is a small server for scripts/try-container.sh. It takes one relay with the
// code "good-code", asks it for the status of its device, and prints what came back.
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/besfort-ai/besfort/pkg/link"
)

type directory struct {
	mu  sync.Mutex
	key ed25519.PublicKey
}

func (d *directory) Enroll(_ context.Context, code string, key ed25519.PublicKey, _ string) (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if code != "good-code" || d.key != nil {
		return "", link.ErrBadCode
	}
	d.key = key
	return "relay-1", nil
}

func (d *directory) Key(_ context.Context, relay string) (ed25519.PublicKey, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if relay != "relay-1" || d.key == nil {
		return nil, link.ErrUnknownRelay
	}
	return d.key, nil
}

func main() {
	const address = "localhost:8090"
	server := &link.Server{Address: "http://" + address, Directory: &directory{}, Connected: func(ctx context.Context, c *link.Conn) {
		res, err := c.Call(ctx, link.Call{Tool: "get_device_status", Args: json.RawMessage(`{}`),
			Person: link.Party{ID: "1", Name: "Test"}, Connection: link.Party{ID: "2", Name: "Test"}})
		fmt.Printf("ANSWER %v %v %.200q\n", err, res.Failed, res.Texts)
		<-ctx.Done()
	}}
	h, err := server.Handler()
	if err != nil {
		log.Fatal(err)
	}
	log.Fatal((&http.Server{Addr: address, Handler: h, ReadHeaderTimeout: 10 * time.Second}).ListenAndServe())
}

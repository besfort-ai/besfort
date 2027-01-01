// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Command compare-fortigate reads a FortiGate itself, asks the relay the same, and says for
// every field where the two differ. It shows whether the relay is right about your device and
// your version of FortiOS. It only reads. Development only: it is not part of
// release packages.
//
// It uses the config file of the relay:
//
//	go build ./cmd/besfort
//	go build ./cmd/compare-fortigate
//	./compare-fortigate -relay ./besfort -config config.json
//
// With -answers it doesn't ask the relay. It waits until you have put the answers that an AI
// client got into a folder, so the whole way to the client can be compared.
//
// It prints "set on the FortiGate, but not in the answer" for fields the relay does not pass on.
// They are no mistake, but worth a look.
//
// It ends with 0 when nothing differed or moved in the last look and the FortiGate refused nothing,
// with 1 when something differed in every look, and with 2 when it could not compare everything or
// nobody can tell. Only with -findings does it check whether the review found the right things.
//
// What it prints comes from your FortiGate. Look at it before you show it to anybody.
package main

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/besfort-ai/besfort/connectors/fortigate"
	"github.com/besfort-ai/besfort/internal/config"
	"github.com/besfort-ai/besfort/internal/devicetls"
	"github.com/besfort-ai/besfort/internal/infisical"
	"github.com/besfort-ai/besfort/internal/openbao"
	"github.com/besfort-ai/besfort/internal/secrets"
)

func main() {
	path := flag.String("config", config.DefaultPath(), "config file of the relay")
	name := flag.String("device", "", "name of the FortiGate in it; needed when there are several")
	relay := flag.String("relay", "besfort", "the relay's program")
	answers := flag.String("answers", "", "compare the answers in this folder, one file for each tool, such as list_firewall_rules.json")
	findings := flag.String("findings", "", `what the review has to find, no more and no less, such as "FGT-001 high policy 1, FGT-010 medium interface port2"; "none" for nothing`)
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	different, err := run(ctx, *path, *name, *relay, *answers, *findings)
	if err != nil {
		fmt.Fprintln(os.Stderr, "compare-fortigate:", err)
		os.Exit(2)
	}
	if different > 0 {
		os.Exit(1)
	}
}

func run(ctx context.Context, path, name, relay, folder, findings string) (different int, err error) {
	cfg, err := config.Load(path)
	if err != nil {
		return 0, err
	}
	i := slices.IndexFunc(cfg.FortiGate, func(f config.FortiGate) bool { return name == "" && len(cfg.FortiGate) == 1 || f.Name == name })
	if i < 0 {
		return 0, errors.New("choose one FortiGate of the config file with -device")
	}
	res, err := openbao.Add(secrets.NewResolver(), cfg)
	if err == nil {
		res, err = infisical.Add(res, cfg)
	}
	if err != nil {
		return 0, err
	}
	d, err := open(ctx, res, cfg.FortiGate[i])
	if err != nil {
		return 0, err
	}
	d.all = cfg.FortiGate
	var ask asker
	if folder == "" {
		c := mcp.NewClient(&mcp.Implementation{Name: "compare-fortigate", Version: "1"}, nil)
		program := exec.CommandContext(ctx, relay, "--config", path, "mcp") //nolint:gosec // the person who starts it names the program
		program.Stderr = os.Stderr
		s, err := c.Connect(ctx, &mcp.CommandTransport{Command: program}, nil)
		if err != nil {
			return 0, fmt.Errorf("the relay does not start: %w", err)
		}
		defer s.Close()
		ask = session(s, cfg.FortiGate[i].Name, time.Minute/time.Duration(cmp.Or(max(cfg.CallsPerMinute, 0), 60)))
	} else {
		ask = files(folder, os.Stdin)
	}
	d.late = folder != ""
	return again(os.Stdout, d.late, func(out io.Writer) (seen, error) { return compare(ctx, out, d, ask, findings) })
}

// device reads the FortiGate without the relay's own client.
type device struct {
	config.FortiGate
	all   []config.FortiGate // that the relay has, this one included
	late  bool               // the answers come from a folder, minutes after the reading
	token string
	http  *http.Client
	shown *devicetls.Shown // for the note about the certificate
	ends  *atomic.Value    // its last day as a string, from the connection itself
}

func open(ctx context.Context, res *secrets.Resolver, f config.FortiGate) (*device, error) {
	token, err := res.Resolve(ctx, f.Credential)
	if err != nil {
		return nil, err
	}
	// The relay's rules for the address and the certificate apply here too, so that the key
	// never goes out unencrypted.
	if _, err := fortigate.NewClient(fortigate.DeviceConfig{Name: f.Name, URL: f.URL, Token: token, PinSHA256: f.PinSHA256, CAFile: f.CAFile}); err != nil {
		return nil, err
	}
	t, err := devicetls.Config(f.PinSHA256, f.CAFile)
	if err != nil {
		return nil, err
	}
	return &device{FortiGate: f, all: []config.FortiGate{f}, token: token, shown: &devicetls.Shown{}, ends: new(atomic.Value), http: &http.Client{
		Timeout: f.Timeout(), Transport: &http.Transport{TLSClientConfig: t}, // no proxy
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

// reading is what the FortiGate says at one address.
type reading struct {
	status  int  // of HTTP
	limited bool // the key may not read everything, so the FortiGate sent wrong values
	whole   map[string]any
	entries []map[string]any
}

// read reports whether the values are there and right.
func (r *reading) read() bool { return r.status == http.StatusOK && !r.limited }

func (d *device) read(ctx context.Context, path string) (*reading, error) {
	u := strings.TrimSuffix(d.URL, "/") + "/api/v2/" + path
	if d.VDOM != "" {
		sep := "?"
		if strings.Contains(path, "?") {
			sep = "&"
		}
		u += sep + "vdom=" + url.QueryEscape(d.VDOM)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+d.token)
	resp, err := d.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("the FortiGate, %s: %w", path, devicetls.Error(err))
	}
	defer resp.Body.Close()
	d.shown.Saw(resp.TLS)
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		d.ends.Store(resp.TLS.PeerCertificates[0].NotAfter.UTC().Format(time.DateOnly))
	}
	r := &reading{status: resp.StatusCode}
	if r.status != http.StatusOK {
		return r, nil
	}
	dec := json.NewDecoder(resp.Body)
	dec.UseNumber()
	if err := dec.Decode(&r.whole); err != nil {
		return nil, fmt.Errorf("the FortiGate, %s: %w", path, err)
	}
	r.limited = strings.Contains(quote(r.whole), `"q_limited_permission":true`) // at any depth
	switch x := r.whole["results"].(type) {
	case map[string]any:
		r.entries = []map[string]any{x}
	case []any:
		for _, e := range x {
			o, ok := e.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("the FortiGate, %s: an entry is no object", path)
			}
			r.entries = append(r.entries, o)
		}
	default:
		return nil, fmt.Errorf("the FortiGate, %s: no results", path)
	}
	return r, nil
}

// asker returns the answers of a tool: one text for each page, or the text of an error.
type asker func(ctx context.Context, tool string) (pages []string, failed string, err error)

// session asks the relay for all pages. It waits before each call, because the relay allows only
// so many in a minute.
func session(s *mcp.ClientSession, name string, pause time.Duration) asker {
	return func(ctx context.Context, tool string) (pages []string, failed string, err error) {
		for offset := 0; ; {
			args := map[string]any{}
			if tool != listDevices {
				args["device"] = name
			}
			if offset > 0 {
				args["offset"] = offset
			}
			time.Sleep(pause)
			r, err := s.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: args})
			if err != nil {
				return nil, "", fmt.Errorf("the relay, %s: %w", tool, err)
			}
			if len(r.Content) == 0 {
				return nil, "", fmt.Errorf("the relay, %s: an empty answer", tool)
			}
			text, ok := r.Content[0].(*mcp.TextContent)
			if !ok {
				return nil, "", fmt.Errorf("the relay, %s: an answer that is no text", tool)
			}
			if r.IsError {
				return nil, text.Text, nil
			}
			pages = append(pages, text.Text)
			var page struct {
				More            bool
				Items, Findings []any
			}
			if json.Unmarshal([]byte(text.Text), &page) != nil || !page.More || len(page.Items)+len(page.Findings) == 0 {
				return pages, "", nil
			}
			offset += len(page.Items) + len(page.Findings)
		}
	}
}

// files reads answers from a folder. Further pages have names such as list_service_objects-2.json.
func files(folder string, in io.Reader) asker {
	ready := false
	return func(_ context.Context, tool string) (pages []string, failed string, err error) {
		if !ready {
			fmt.Println("The FortiGate is read. Put the answers into the folder, then press Enter.")
			if _, err := bufio.NewReader(in).ReadString('\n'); err != nil {
				return nil, "", err
			}
			ready = true
		}
		names, err := filepath.Glob(filepath.Join(folder, tool+"*.json"))
		if err != nil {
			return nil, "", err
		}
		for _, n := range names {
			b, err := os.ReadFile(n)
			if err != nil {
				return nil, "", err
			}
			if !json.Valid(b) {
				return nil, string(b), nil
			}
			pages = append(pages, string(b))
		}
		if len(pages) == 0 {
			return nil, "", fmt.Errorf("no answer of %s in the folder", tool)
		}
		return pages, "", nil
	}
}

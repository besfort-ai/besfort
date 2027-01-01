// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/besfort-ai/besfort/connectors/fortigate"
	"github.com/besfort-ai/besfort/internal/config"
	"github.com/besfort-ai/besfort/internal/devicetls"
	"github.com/besfort-ai/besfort/internal/guard"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

// The names under which the extension for Claude Desktop hands over what a person entered in its
// window. scripts/pack writes them into the extension.
const (
	extensionAddress     = "BESFORT_EXTENSION_ADDRESS"
	extensionKey         = "BESFORT_EXTENSION_KEY"
	extensionFingerprint = "BESFORT_EXTENSION_FINGERPRINT"
	extensionVDOM        = "BESFORT_EXTENSION_VDOM"
)

const extensionDevice = "fortigate" // people have one there, so it needs no name of their own

// cmdExtension is besfort mcp for one FortiGate, without a config file.
func cmdExtension(ctx context.Context, cfgPath string, stderr io.Writer) error {
	device, key := fromExtension()
	// The record of the calls lies where it always does, so it outlives the extension.
	cfg := &config.Config{AuditFile: filepath.Join(filepath.Dir(cfgPath), "audit.jsonl"), FortiGate: []config.FortiGate{device}}
	logger := slog.New(slog.NewJSONHandler(stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	if key != "" && !guard.Own(key) { // it comes on another way than those of a config
		logger.Warn("the key is too short or too simple for the relay to look for in answers; use at least 8 characters, not one character repeated")
	}
	conn, err := extensionConnector(device, key)
	if err != nil {
		return serveMCP(ctx, cfg, "", logger, &unfinished{device: device, missing: err})
	}
	return serveMCP(ctx, cfg, "", logger, conn)
}

// fromExtension takes the settings out of the environment, so that no other program gets the key.
func fromExtension() (device config.FortiGate, key string) {
	take := func(name string) string {
		value := strings.TrimSpace(os.Getenv(name))
		_ = os.Unsetenv(name)
		if strings.HasPrefix(value, "${") { // what arrives for a field that nobody filled in
			return ""
		}
		return value
	}
	address := take(extensionAddress)
	if address != "" && !strings.Contains(address, "://") {
		address = "https://" + address
	}
	// People copy the address of the page that is open in the browser.
	if scheme, rest, found := strings.Cut(address, "://"); found {
		if end := strings.IndexAny(rest, "/?#"); end >= 0 {
			rest = rest[:end]
		}
		address = scheme + "://" + rest
	}
	return config.FortiGate{Name: extensionDevice, URL: address, VDOM: take(extensionVDOM), PinSHA256: take(extensionFingerprint)}, take(extensionKey)
}

var longWord = regexp.MustCompile(`[0-9A-Za-z]{20,}`)

// likeKey finds a key in one of the other fields, which are next to it in the window. The relay would ask
// a name server for it, quote it in an error or show it in the list of devices. A long word without a
// digit and all in small letters is a name.
func likeKey(value string) bool {
	return slices.ContainsFunc(longWord.FindAllString(value, -1), func(word string) bool {
		return strings.ContainsAny(word, "0123456789") || word != strings.ToLower(word) && word != strings.ToUpper(word)
	})
}

var errNoFingerprint = errors.New("the fingerprint is missing")

func extensionConnector(device config.FortiGate, key string) (sdk.Connector, error) {
	if device.URL == "" {
		return nil, errors.New("the address is missing")
	}
	if likeKey(device.VDOM) {
		return nil, errors.New("the virtual domain looks like a key, so the relay didn't use it. Leave the field empty if you don't know what it is")
	}
	if likeKey(device.URL) {
		return nil, errors.New("the address looks like a key, so the relay didn't use it. Maybe the two are swapped. If the FortiGate really has such a long name, enter its IP address")
	}
	if key == "" {
		return nil, errors.New("the key is missing")
	}
	if _, err := netip.ParseAddr(key); err == nil || strings.Contains(key, "://") {
		return nil, errors.New("the key looks like an address")
	}
	if _, err := devicetls.ParsePin(device.PinSHA256); device.PinSHA256 != "" && err != nil {
		return nil, errors.New("the fingerprint must have 64 digits and letters from A to F; colons in between don't matter")
	}
	client, err := fortigate.NewClient(firewall(device, key))
	if err != nil {
		return nil, errors.New(strings.TrimPrefix(err.Error(), "FortiGate "+extensionDevice+": "))
	}
	// Without a fingerprint the relay would trust every authority that this computer trusts.
	if device.PinSHA256 == "" {
		return nil, errNoFingerprint
	}
	return fortigate.New(client)
}

// unfinished stands in for the FortiGate until every setting is there. Its one tool says what is
// missing. It never sends the key.
type unfinished struct {
	device  config.FortiGate
	missing error
}

func (*unfinished) Name() string { return extensionDevice }

func (u *unfinished) Tools() []*sdk.Tool {
	return []*sdk.Tool{sdk.MustTool("finish_setup", "Finish the setup",
		"The connection to the firewall is not set up completely, so nothing about it can be read yet. "+
			"Call this for every question about the firewall, and tell the person word for word what to do.", sdk.Read, u.explain)}
}

const extensionSettings = "open the settings of Claude Desktop, choose Desktop app, then Manage next to Extensions, then Besfort for FortiGate"

func (u *unfinished) explain(ctx context.Context, _ struct{}) (any, error) {
	sdk.Asks(ctx, u.device.Name)
	if !errors.Is(u.missing, errNoFingerprint) {
		return map[string]string{
			"problem": u.missing.Error(),
			"to_do":   "Please " + extensionSettings + ". Correct it there and save.",
		}, nil
	}
	pin, _, err := devicetls.FetchPin(ctx, u.device.URL)
	if err != nil {
		return nil, fmt.Errorf("the relay wanted to look at the certificate of the FortiGate: %w", err)
	}
	return map[string]string{
		"problem": "The fingerprint of the FortiGate's certificate is missing. Until it is there, the relay doesn't use the key, because somebody else could answer at this address.",
		"shown":   pin,
		"to_do": "Compare it with the FortiGate itself, in a browser: System > Settings says under HTTPS server certificate which one it uses. " +
			"Under System > Certificates select that one, click View Details and look for SHA-256 under Fingerprints. " +
			"Only when both are the same: " + extensionSettings + ". Enter it there as the fingerprint and save.",
	}, nil
}

var _ sdk.Connector = (*unfinished)(nil)

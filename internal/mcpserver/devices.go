// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: Apache-2.0

package mcpserver

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/besfort-ai/besfort/internal/crash"
	"github.com/besfort-ai/besfort/internal/guard"
	"github.com/besfort-ai/besfort/pkg/link"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

// Each device has its own time, which starts when it is asked. So devices that hang never
// take the time of another one.
const (
	checkTime    = 10 * time.Second
	checksAtOnce = 50
	maxVersion   = 1000 // bytes
	// maxDeviceName is how much of a name the server gets, so also how it names a device.
	maxDeviceName = 120
)

// devices remembers what the last check found.
type devices struct {
	listers []sdk.DeviceLister // stays as it is after the start
	mu      sync.Mutex
	last    map[string]link.Device // by connector and name
}

// address checks the address of a device as one, so that "vault-secrets:8443" isn't read as a secret.
func address(s string) string {
	return strings.TrimPrefix(guard.Cut("//"+s, 122), "//")
}

// listDevices is the tool that names the devices of all connectors. It asks none of them.
func (ts *Tools) listDevices() *sdk.Tool {
	type device struct {
		Name string `json:"name"`
		Type string `json:"type"`
		Kind string `json:"kind,omitempty"`
		URL  string `json:"url,omitempty"`
		VDOM string `json:"vdom,omitempty"`
		Note string `json:"note,omitempty"`
	}
	return sdk.MustTool("list_devices", "List devices",
		"Lists all devices this relay can read, each with its kind (what it is) and type (the product). If note is there, tell the user. Use the name as the device argument of the other tools.",
		sdk.Read, func(ctx context.Context, _ struct{}) (any, error) {
			only, _ := ctx.Value(onlyKey{}).(only)
			all := []device{}
			for _, c := range ts.devices.listers {
				for _, d := range c.Devices() {
					if !only.has(d.Name) {
						continue
					}
					all = append(all, device{Name: d.Name, Type: d.Type, Kind: d.Kind, URL: ts.hide(d).Text(d.URL), VDOM: ts.hide(d).Text(d.VDOM), Note: d.AccessNote})
				}
			}
			return all, nil
		})
}

// hide says what has to stay in the relay of the devices, or nothing.
func (ts *Tools) hide(devices ...sdk.Device) *guard.Hide {
	var h *guard.Hide
	for _, d := range devices {
		if d.Hide == nil {
			continue
		}
		if h == nil {
			h = &guard.Hide{StandIns: ts.standIns}
		}
		h.Users, h.Comments = append(h.Users, d.Hide.Users...), append(h.Comments, d.Hide.Comments...)
	}
	return h
}

// hideFor is hide for the devices that a call is about.
func (ts *Tools) hideFor(a *asked) *guard.Hide {
	a.mu.Lock()
	names := slices.Clone(a.devices)
	a.mu.Unlock()
	var all []sdk.Device
	for _, c := range ts.devices.listers {
		for _, d := range c.Devices() {
			if slices.Contains(names, d.Name) {
				all = append(all, d)
			}
		}
	}
	return ts.hide(all...)
}

// Devices checks the devices of all connectors. It fits [link.Relay.Devices].
func (ts *Tools) Devices(ctx context.Context) []link.Device {
	ds := &ts.devices
	ds.mu.Lock()
	defer ds.mu.Unlock()
	var keys []string
	var all []link.Device
	var known []sdk.Device
	for _, c := range ds.listers {
		for _, d := range c.Devices() {
			keys = append(keys, c.Name()+"/"+d.Name)
			all = append(all, link.Device{Name: guard.Cut(d.Name, maxDeviceName), Type: guard.Cut(d.Type, 120), Address: address(ts.hide(d).Text(d.Address))})
			known = append(known, d)
		}
	}
	places := make(chan struct{}, checksAtOnce)
	var wg sync.WaitGroup
	for i := range all {
		places <- struct{}{}
		wg.Go(func() {
			defer func() { <-places }()
			version, err := ts.checkDevice(ctx, keys[i], known[i].Check)
			all[i].Reachable, all[i].Version = err == nil, guard.Cut(version, 120)
			if err != nil {
				msg, _ := ts.hide(known[i]).Error(err) // the same text an AI client gets
				all[i].Problem = guard.Cut(msg, link.MaxDeviceText-3)
			}
		})
	}
	wg.Wait()
	if ctx.Err() != nil {
		return nil // the connection ended, so what did not answer says nothing about a device
	}
	now := time.Now().UTC().Truncate(time.Second)
	last := map[string]link.Device{}
	for i, key := range keys {
		all[i].Since = now
		about := all[i].Version // an answer without a version has a note too
		before, ok := ds.last[key]
		switch reachable := all[i].Reachable; {
		case !reachable && (!ok || before.Reachable):
			ts.opts.Logger.Warn("a device can't be reached", "device", key, "why", all[i].Problem)
		case reachable && ok && !before.Reachable:
			ts.opts.Logger.Info("a device answers again", "device", key)
		}
		if ok {
			if before.Reachable == all[i].Reachable {
				all[i].Since = before.Since
			}
			if all[i].Version == "" {
				all[i].Version = before.Version
			}
		}
		if !all[i].Reachable {
			about = all[i].Version // the last known one
		}
		note := known[i].AccessNote
		if known[i].Note != nil && (all[i].Reachable || about != "") {
			note = strings.TrimSpace(note + " " + ts.deviceNote(key, known[i].Note, about))
		}
		all[i].Note = guard.Cut(note, link.MaxDeviceText-3)
		last[key] = all[i]
	}
	ds.last = last
	return all
}

// deviceNote is what a connector says about a version, or nothing when it crashes on it.
func (ts *Tools) deviceNote(device string, note func(string) string, version string) (text string) {
	defer func() {
		if v := recover(); v != nil {
			ts.opts.Logger.Error("the note about a device crashed", "device", device, "panic", crash.Where(v))
			text = ""
		}
	}()
	return note(version)
}

// checkDevice asks one device. A check that crashes has read nothing, so it counts like a
// device that does not answer.
func (ts *Tools) checkDevice(ctx context.Context, device string, check func(context.Context) (string, error)) (version string, err error) {
	defer func() {
		if v := recover(); v != nil {
			ts.opts.Logger.Error("the check of a device crashed", "device", device, "panic", crash.Where(v))
			version, err = "", fmt.Errorf("the check crashed")
		}
	}()
	if check == nil {
		return "", errors.New("the relay has no check for this device")
	}
	ctx, cancel := context.WithTimeout(ctx, checkTime)
	defer cancel()
	version, err = check(ctx)
	if caught := (*crash.Error)(nil); errors.As(err, &caught) {
		ts.opts.Logger.Error("the check of a device crashed", "device", device, "panic", caught.Place)
	}
	if len(version) > maxVersion {
		// To look for secrets in a text of many megabytes can take a minute, and the time limit doesn't end that.
		return "", errors.New("the device answers with a version that is far too long")
	}
	return version, err
}

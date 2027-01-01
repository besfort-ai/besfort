// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"github.com/besfort-ai/besfort/internal/change"
	"github.com/besfort-ai/besfort/internal/change/passkey"
	"github.com/besfort-ai/besfort/internal/config"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

// liveChanges reads changes.json anew for each question. So a device that is turned off there is off at once, and a passkey
// counts, or doesn't any more, without a restart. A file that this relay can't use turns everything off.
type liveChanges struct {
	cfgPath  string
	file     changesConfig // as the relay read it at its start. Its keys count until it ends
	settings json.RawMessage
}

var errUnusable = errors.New("changes are off now, because the relay can't use its file changes.json. At the relay's computer, besfort approve says why. Nothing was done")

func (l liveChanges) look() (changesConfig, change.Approvers, error) {
	none := change.Approvers{App: l.file.App} // with no app at all, the relay would take a passkey from any page
	b, err := os.ReadFile(filepath.Join(filepath.Dir(l.cfgPath), "changes.json"))
	if errors.Is(err, os.ErrNotExist) {
		return changesConfig{}, none, errors.New("changes are off now. Nothing was done")
	}
	if err != nil || checkRights(l.cfgPath) != nil {
		return changesConfig{}, none, errUnusable
	}
	file, settings, err := readChanges(b)
	if err != nil {
		return changesConfig{}, none, errUnusable
	}
	if !bytes.Equal(settings, l.settings) || settings != nil && file.Here != l.file.Here {
		return changesConfig{}, none, errors.New("the settings for approving in changes.json changed since the relay started. Restart the relay. Nothing was done")
	}
	who, err := file.approvers()
	if err != nil {
		return changesConfig{}, none, errUnusable
	}
	return file, who, nil
}

// on says why no change of this device may begin now, or nothing when one may.
func (l liveChanges) on(device string) error {
	file, _, err := l.look()
	if err != nil {
		return err
	}
	switch now := file.key(device); {
	case now == secondKey{}:
		return errors.New("changes are off on this device now. Nothing was done")
	case now != l.file.key(device):
		return errors.New("changes.json names another key for this device since the relay started. Restart the relay. Nothing was done")
	}
	return nil
}

// anySetting says why no setting besides rules, addresses and services may be changed on this device now. It has to be on in the file
// now, and when the relay started.
func (l liveChanges) anySetting(device string) error {
	file, _, err := l.look()
	if err != nil {
		return err
	}
	on := func(c changesConfig) bool {
		return slices.ContainsFunc(c.FortiGate, func(f fortiKey) bool { return f.Name == device && f.Any })
	}
	switch {
	case !on(file):
		return errors.New("only rules, addresses and services can be changed on this device. An administrator of the relay's computer can allow its other settings with any_setting in changes.json. How: " + docs + "change-rules.md#change-any-other-setting")
	case !on(l.file):
		return errors.New("any_setting is new in changes.json since the relay started. Restart the relay. Nothing was done")
	}
	return nil
}

func (l liveChanges) approvers() change.Approvers {
	_, who, _ := l.look()
	return who
}

// here says that a passkey is not enough. When nobody knows, it is not.
func (l liveChanges) here(change.Preview) bool {
	file, _, err := l.look()
	return err != nil || file.Here
}

// secondKey is a device in changes.json. A FortiGate has no user.
type secondKey struct {
	Name string `json:"name"`
	// User and Credential are the key and the secret of a second API key, the one that may change firewall rules.
	User       string `json:"user"`
	Credential string `json:"credential"`
}

// key is the second key of a device, or nothing when changes are off there.
func (c changesConfig) key(device string) secondKey {
	for _, f := range c.FortiGate {
		if f.Name == device {
			return secondKey{f.Name, "", f.Credential}
		}
	}
	if i := slices.IndexFunc(c.OPNsense, func(o secondKey) bool { return o.Name == device }); i >= 0 {
		return c.OPNsense[i]
	}
	return secondKey{}
}

// names are the devices with changes.
func (c changesConfig) names() (all []string) {
	for _, f := range c.FortiGate {
		all = append(all, f.Name)
	}
	for _, o := range c.OPNsense {
		all = append(all, o.Name)
	}
	return all
}

// without takes a device out.
func (c *changesConfig) without(device string) {
	c.FortiGate = slices.DeleteFunc(slices.Clone(c.FortiGate), func(f fortiKey) bool { return f.Name == device })
	c.OPNsense = slices.DeleteFunc(slices.Clone(c.OPNsense), func(o secondKey) bool { return o.Name == device })
}

// approvers are the app and the passkeys in the file.
func (c changesConfig) approvers() (who change.Approvers, err error) {
	if c.App != "" || len(c.Passkeys) != 0 {
		if err := passkey.CheckOrigin(c.App); err != nil {
			return who, fmt.Errorf("changes.json: %w", err)
		}
		who.App, who.Passkeys = c.App, map[string][]passkey.Key{}
	}
	if who.AppEnds, err = c.appEnds(); err != nil {
		return who, unreadError(fmt.Sprintf("changes.json: %v", err))
	}
	var keys []passkey.Key
	for i, p := range c.Passkeys {
		key, err := passkey.Parse(p.ID, p.PublicKey)
		if err != nil || p.Person == "" {
			return who, fmt.Errorf("changes.json: passkey %d: %w", i+1, cmp.Or(err, errors.New("it names no person")))
		}
		if p.Page != nil {
			if key.Page, err = passkey.Page(*p.Page); err != nil {
				return who, unreadError(fmt.Sprintf("changes.json: passkey %d: %v", i+1, err))
			}
		}
		// Nobody can say whose key it is then, so the relay takes neither of the two.
		if other := slices.IndexFunc(keys, key.Same); other >= 0 && c.Passkeys[other].Person != p.Person {
			return change.Approvers{}, unreadError(fmt.Sprintf("changes.json: passkey %d and passkey %d are the same key under two people. One passkey counts for one person only. Take out the one that is wrong", other+1, i+1))
		}
		keys = append(keys, key)
		if !slices.ContainsFunc(who.Passkeys[p.Person], func(k passkey.Key) bool { return k.Same(key) && k.ID == key.ID && k.Page == key.Page }) {
			who.Passkeys[p.Person] = append(who.Passkeys[p.Person], key)
		}
	}
	return who, nil
}

// ofAnother is the number of the passkey in the file that is the same key under another person, or 0.
func (c changesConfig) ofAnother(o change.Offer) int {
	key, err := passkey.Parse(o.ID, o.Public)
	if err != nil {
		return 0 // no offer that waits is such a one
	}
	return 1 + slices.IndexFunc(c.Passkeys, func(p passkeyConfig) bool {
		known, err := passkey.Parse(p.ID, p.PublicKey)
		return err == nil && p.Person != o.For.ID && key.Same(known)
	})
}

// text is the file as it is written. settings are those of the check that this build adds.
func (c changesConfig) text(settings json.RawMessage) ([]byte, error) {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil || settings == nil {
		return append(b, '\n'), err
	}
	own, err := json.Marshal(change.Extra.Setting)
	if err != nil {
		return nil, err
	}
	comma := ","
	if string(b) == "{}" {
		comma = ""
	}
	var all bytes.Buffer
	if err := json.Indent(&all, slices.Concat(b[:len(b)-1], []byte(comma), own, []byte(":"), settings, []byte("}")), "", "  "); err != nil {
		return nil, err
	}
	return append(all.Bytes(), '\n'), nil
}

// withChanges says whether changes are on in a relay that runs. It then looks at changes.json by itself.
func withChanges(connectors []sdk.Connector) bool {
	return slices.ContainsFunc(connectors, func(c sdk.Connector) bool {
		_, forti := c.(fortiChanger)
		_, opn := c.(opnChanger)
		return forti || opn
	})
}

// takesOver says whether a relay runs, and whether it looks at changes.json by itself. One without changes, and an older one,
// read the file only at their start.
func takesOver(cfgPath string, cfg *config.Config) (runs, live bool) {
	c, err := loadConnection(cfgPath)
	if err != nil {
		return false, false
	}
	s, err := readState(cfg, c)
	return err == nil, err == nil && s.Changes
}

// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package switches_test

import (
	"errors"
	"testing"

	"github.com/besfort-ai/besfort/connectors/snmpdevices"
	"github.com/besfort-ai/besfort/connectors/switches"
	"github.com/besfort-ai/besfort/internal/snmp"
	mock "github.com/besfort-ai/besfort/mock/snmp"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

// The list of devices says which of them are read without encryption, for both kinds of devices.
func TestNoteInTheListOfDevices(t *testing.T) {
	const want = "SNMP v2c isn't encrypted: its community and all answers are readable on the network. Version 3 is, if the device has it."
	for version, c := range map[string]struct {
		cfg  snmp.Config
		note string
	}{
		"v2c": {snmp.Config{Community: "made-up"}, want},
		"v3":  {snmp.Config{User: "besfort", Auth: "sha256", AuthPassword: "a-long-password", Priv: "aes128", PrivPassword: "a-long-password"}, ""},
	} {
		sw, err := switches.New(open(t, &mock.Agent{}, mock.Switch().Handler(), c.cfg))
		if err != nil {
			t.Fatal(err)
		}
		other, err := snmpdevices.New(open(t, &mock.Agent{}, mock.Switch().Handler(), c.cfg))
		if err != nil {
			t.Fatal(err)
		}
		for kind, l := range map[string]sdk.DeviceLister{"switch": sw, "SNMP device": other} {
			if list := l.Devices(); len(list) != 1 || list[0].AccessNote != c.note {
				t.Errorf("%s with %s: %+v", kind, version, list)
			}
		}
	}
}

// A device that can't be asked stays in the list, with the note when the config sets SNMPv2c.
func TestNoteWithoutCommunity(t *testing.T) {
	c, err := switches.New(switches.Unusable("core", "192.0.2.10", errors.New("no community")).Unencrypted())
	if err != nil {
		t.Fatal(err)
	}
	if list := c.Devices(); len(list) != 1 || list[0].AccessNote == "" {
		t.Errorf("%+v", list)
	}
}

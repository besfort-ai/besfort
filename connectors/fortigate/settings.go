// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package fortigate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/besfort-ai/besfort/internal/anysetting"
)

// describeKey marks a question for the description of a table, in place of its entries.
type describeKey struct{}

// partialKey marks a read_settings list request that may return a partial list with anysetting.Partial.
type partialKey struct{}

// kindRE is the name of a table, and nothing that could lead to another place.
var kindRE = regexp.MustCompile(`^[a-z][a-z0-9+-]*(\.[a-z0-9][a-z0-9+-]*)*/[A-Za-z0-9][A-Za-z0-9+-]*$`)

const settingsNote = "The relay's own list of tables. This FortiGate can have others, and may not have all of these. read_settings takes any table by the name in its command, such as system/ntp for \"config system ntp\"."

// aboutPeople are the areas and tables with accounts.
var aboutPeople = regexp.MustCompile(`(?i)^(user(\..*)?/.*|system/(admin|api-user|saml|openid-connect|fsso-.*|sso-.*|password-policy.*)|system\.snmp/user|switch-controller(/snmp-user|\.security-policy/admin)|vpn\.ssl.*/.*|authentication/.*)$`)

// peopleIn are fields with people or notes about them in the other tables. What a field points to says more than its name.
var (
	peopleIn       = regexp.MustCompile(`(?i)^(comments|contact-info|(.*-)?user(-?name|-?id|-?groups?)?|authusr|usrgrp|(.*-)?login|mailto\d*|e?mail(-to|-from|-address)?|reply-to)$`)
	pointsToPeople = regexp.MustCompile(`^(user|system\.admin)\.`)
)

// secrets are fields that hold a secret or can hold one, although neither the FortiGate nor their name says so. The names are in small letters.
var secrets = map[string]bool{
	"system.snmp/community name":            true,
	"switch-controller/snmp-community name": true,
	"system.automation/action uri":          true,
	"system.automation/action name":         false,
	"vpn.certificate/local csr":             false,
	"system/automation-action uri":          true,
	"system/sdn-connector user-id":          true,
	"system/external-resource uri":          true,
	"system/external-resource resource":     true,
	"user/fortitoken activation-code":       true,
	"system.replacemsg/admin buffer":        false,
}

// notSecret only sound like a secret.
var notSecret = map[string]bool{
	"ddns-keyname": true, "passwd-policy": true, "passwd-time": true, "password-attr": true, "password-expire": true, "mpsk-profile": true,
	"account-key-filter": true, "ssh-public-key1": true, "ssh-public-key2": true, "ssh-public-key3": true, "fortitoken": true,
}

type settingsOf struct{ *Client }

// VersionNote implements [anysetting.Source].
func (s settingsOf) VersionNote(context.Context) (string, error) { return VersionNote(s.version), nil }

// Kinds implements [anysetting.Source].
func (s settingsOf) Kinds() []string { return tables }

// table is what a FortiGate says about one of its tables.
type table struct {
	Path     string `json:"path"`
	Name     string `json:"name"`
	Category string `json:"category"`
	Key      string `json:"mkey"`
	Access   string `json:"access_group"`
	Children fields `json:"children"`
}

type fields map[string]*field

type field struct {
	Type     string `json:"type"`
	Category string `json:"category"`
	Help     string `json:"help"`
	Default  any    `json:"default"`
	Options  []struct {
		Name string `json:"name"`
	} `json:"options"`
	Required any    `json:"required"`
	ReadOnly any    `json:"readonly"`
	Source   []any  `json:"datasource"`
	Children fields `json:"children"`
}

// Describe implements [anysetting.Source].
func (s settingsOf) Describe(ctx context.Context, kind string) (*anysetting.Kind, error) {
	if !kindRE.MatchString(kind) || len(kind) > 100 {
		return nil, errors.New("kind must be an area and a table, such as firewall/address or system.dhcp/server")
	}
	if s.hide != nil && aboutPeople.MatchString(kind) {
		return nil, anysetting.ErrPeople
	}
	if s.backup != nil {
		return nil, errors.New("this works only with a FortiGate, not with a backup file")
	}
	var t table
	if _, err := s.get(context.WithValue(ctx, describeKey{}, true), cmdb+kind, &t); err != nil {
		return nil, err
	}
	if len(t.Children) == 0 {
		return nil, fmt.Errorf("FortiGate %s doesn't describe %s, so the relay can't tell which values are secret and doesn't read it", s.name, kind)
	}
	own := ""
	if t.Path != "" && t.Name != "" {
		own = t.Path + "/" + t.Name
	}
	return &anysetting.Kind{Name: kind, Own: own, Single: t.Category != "table", Key: t.Key, Fields: t.Children.of(kind, "", s.hide != nil), Right: rightName(t.Access)}, nil
}

// rightNames are the rights of an admin profile as its page shows them, by the word that a table has for its own.
var rightNames = map[string]string{
	"sysgrp": "System", "netgrp": "Network", "loggrp": "Log & Report", "vpngrp": "VPN", "authgrp": "User & Device", "utmgrp": "Security Profile", "wifi": "WiFi & Switch",
	"secfabgrp": "Security Fabric", "wanoptgrp": "WAN Opt & Cache", "fwgrp": "Firewall", "fwgrp.policy": "Firewall: Policy", "fwgrp.address": "Firewall: Address", "fwgrp.service": "Firewall: Service",
	"fwgrp.schedule": "Firewall: Schedule", "fwgrp.others": "Firewall: Others",
}

// rightName is the name of a right. Of one that the list doesn't have, such as sysgrp.cfg, it is the name of the area.
func rightName(access string) string {
	if name := rightNames[access]; name != "" {
		return name
	}
	area, _, _ := strings.Cut(access, ".")
	return rightNames[area]
}

// Settings reads any table of this FortiGate. Nothing of an entry may go anywhere before [anysetting.Kind.Show].
func (c *Client) Settings() anysetting.Source { return settingsOf{c} }

// Version is the FortiOS version in the last answer. Before the first one, it is empty.
func (c *Client) Version() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.version
}

// TableName says whether this is the name of a table, and nothing that could lead to another place.
func TableName(name string) bool { return len(name) <= 100 && kindRE.MatchString(name) }

// AboutPeople says whether a table is about accounts or how people sign in.
func AboutPeople(name string) bool { return aboutPeople.MatchString(name) }

const cmdb = "/api/v2/cmdb/"

func (all fields) of(kind, at string, hide bool) []anysetting.Field {
	var out []anysetting.Field
	for _, name := range slices.Sorted(maps.Keys(all)) {
		f := all[name]
		if f == nil {
			continue
		}
		known, decided := secrets[strings.ToLower(kind+" "+at+name)]
		one := anysetting.Field{
			Name: name, Type: f.Type, Help: f.Help, Default: f.Default,
			Required: f.Required == true, ReadOnly: f.ReadOnly == true,
			Secret:   known || strings.HasPrefix(f.Type, "passw"),
			Harmless: decided || notSecret[name],
			Fields:   f.Children.of(kind, at+name+".", hide),
		}
		for _, o := range f.Options {
			one.Values = append(one.Values, o.Name)
		}
		for _, from := range f.Source {
			if text, ok := from.(string); ok {
				one.PointsTo = append(one.PointsTo, text)
			}
		}
		if hide {
			one.People = slices.ContainsFunc(one.PointsTo, pointsToPeople.MatchString) || len(one.PointsTo) == 0 && f.Type != "option" && f.Type != "integer" && peopleIn.MatchString(name)
		}
		out = append(out, one)
	}
	return out
}

// Read implements [anysetting.Source].
func (s settingsOf) Read(ctx context.Context, kind *anysetting.Kind) ([]map[string]any, error) {
	if kind.Single {
		var one numbers
		if _, err := s.get(ctx, cmdb+kind.Name, &one); err != nil {
			return nil, err
		}
		return []map[string]any{one}, nil
	}
	var all []numbers
	env, err := s.get(context.WithValue(ctx, partialKey{}, true), cmdb+kind.Name, &all)
	if err != nil {
		return nil, err
	}
	out := make([]map[string]any, len(all))
	for i, one := range all {
		out[i] = one
	}
	if env.Size.n != nil && *env.Size.n > int64(len(out)) {
		return out, anysetting.Partial{Of: int(*env.Size.n)}
	}
	return out, nil
}

// numbers is an object whose numbers stay as the FortiGate wrote them.
type numbers map[string]any

func (n *numbers) UnmarshalJSON(b []byte) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var m map[string]any
	if err := d.Decode(&m); err != nil {
		return err
	}
	*n = m
	return nil
}

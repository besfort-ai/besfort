// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package opnsense

import (
	"context"
	"encoding/csv"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/besfort-ai/besfort/internal/change"
)

const (
	sourcePath = "/api/firewall/source_nat/search_rule"
	exportPath = "/api/firewall/source_nat/download_rules" // it only reads
)

// sourceAliasIn are the fields of a Source NAT rule that can name an alias. The relay looks at all of them itself. For
// destination NAT, one-to-one NAT and outbound rules in the old form, OPNsense looks at every field that can name an alias and then
// refuses to delete it. In NPT there is no such field.
// https://github.com/opnsense/core/blob/26.7.11/src/opnsense/mvc/app/models/OPNsense/Firewall/Alias.php (getAliasSource)
var sourceAliasIn = []string{"source_net", "source_port", "destination_net", "destination_port", "target", "target_port"}

// sourceElse are the fields of a Source NAT rule that name no alias. One that the relay doesn't know can name one.
const sourceElse = `uuid @uuid enabled nonat nosync sequence sort_order prio_group interface ipprotocol protocol source_not destination_not poolopts poolopts_sourcehashkey
	staticnatport log categories category_colors is_automatic tag tagged endpoint-independent description audit`

// translation is a Source NAT rule that somebody made.
type translation struct {
	by    string   // how the relay names it
	names []string // all that can be the name of an alias
}

// translations reads all Source NAT rules that somebody made. OPNsense lists them only while its mode for Source NAT uses them. When
// the list has none, the export says whether there are some all the same: they count again as soon as somebody changes the mode.
// https://github.com/opnsense/core/blob/26.7.11/src/opnsense/mvc/app/controllers/OPNsense/Firewall/Api/SourceNatController.php
func (c *Client) translations(ctx context.Context) ([]translation, error) {
	rows, err := c.list(ctx, sourcePath, "")
	rows = slices.DeleteFunc(rows, func(r row) bool { return r["is_automatic"] == true })
	hint := ""
	if err == nil && len(rows) == 0 {
		rows, err = c.export(ctx)
		hint = ", which OPNsense doesn't show or use in its present mode for Source NAT"
	}
	var all []translation
	for _, r := range rows {
		id, _ := r["uuid"].(string)
		if !isRule.MatchString(id) || slices.ContainsFunc(sourceAliasIn, func(field string) bool { _, ok := r[field].(string); return !ok }) {
			err = fmt.Errorf("OPNsense %s: a Source NAT rule came without a field that the relay needs", c.name)
			break
		}
		one := translation{by: "Source NAT rule " + id + hint}
		for field, v := range r {
			if !slices.Contains(strings.Fields(sourceElse), field) && !strings.HasPrefix(field, "%") && !strings.HasPrefix(field, "alias_meta_") {
				one.names = append(one.names, strings.Split(fmt.Sprint(v), ",")...)
			}
		}
		all = append(all, one)
	}
	if err != nil {
		return nil, fmt.Errorf("the relay can't tell whether a Source NAT rule uses this alias, so the alias stays. For this, the user of the key for reading needs the right %s, see docs/opnsense-setup.md. What happened: %w", readRights[sourcePath], err)
	}
	return all, nil
}

// export reads the Source NAT rules that somebody made, also those that OPNsense doesn't list now. Without any, it is empty.
func (c *Client) export(ctx context.Context) (rows []row, err error) {
	e, err := c.ask(ctx, http.MethodGet, exportPath, "")
	if err != nil {
		return nil, err
	}
	in := csv.NewReader(strings.NewReader(e.Answer))
	in.Comma = ';'
	lines, err := in.ReadAll() // each line has to have all columns
	if err != nil || e.Answer != "" && len(lines) < 2 {
		return nil, fmt.Errorf("OPNsense %s: the export of the Source NAT rules can't be read", c.name)
	}
	for i, line := range lines {
		if i == 0 {
			continue
		}
		r := row{}
		for n, field := range lines[0] {
			r[field] = line[n]
		}
		r["uuid"] = r["@uuid"]
		rows = append(rows, r)
	}
	return rows, nil
}

// translatedBy names the Source NAT rules that use an alias, also through others.
func (n lists) translatedBy(all []translation, alias string) (by []string) {
	up := n.up(alias)
	for _, one := range all {
		if slices.ContainsFunc(up, func(name string) bool { return slices.Contains(one.names, name) }) {
			by = append(by, one.by)
		}
	}
	return by
}

// notTranslated refuses to delete an alias when a Source NAT rule uses it, or when nobody can tell.
func (c *Client) notTranslated(ctx context.Context, n lists, alias string) error {
	all, err := c.translations(ctx)
	if err != nil {
		return err
	}
	if by := n.translatedBy(all, alias); len(by) != 0 {
		return &change.InUseError{Object: aliasObject, ID: alias, By: by}
	}
	return nil
}

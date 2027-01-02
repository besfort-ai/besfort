// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"errors"
	"io"
	"log/slog"

	"github.com/besfort-ai/besfort/connectors/activedirectory"
	"github.com/besfort-ai/besfort/connectors/apidevices"
	"github.com/besfort-ai/besfort/connectors/azure"
	"github.com/besfort-ai/besfort/connectors/entra"
	"github.com/besfort-ai/besfort/connectors/fortigate"
	"github.com/besfort-ai/besfort/connectors/opnsense"
	"github.com/besfort-ai/besfort/connectors/snmpdevices"
	"github.com/besfort-ai/besfort/connectors/switches"
	"github.com/besfort-ai/besfort/connectors/unifi"
	"github.com/besfort-ai/besfort/connectors/veeam"
	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/mcpserver"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

// noAudit keeps nothing. Only the catalog uses it: it has no device, so no call reads anything.
type noAudit struct{}

func (noAudit) Append(e audit.Event) (audit.Event, error) { return e, nil }

// catalogConnectors are the connectors of a relay, each without a device.
func catalogConnectors() []sdk.Connector {
	var all devices
	var errs [10]error
	all.fortigate, errs[0] = fortigate.New()
	all.switches, errs[1] = switches.New()
	all.snmp, errs[2] = snmpdevices.New()
	all.directory, errs[3] = activedirectory.New()
	all.opnsense, errs[4] = opnsense.New()
	all.veeam, errs[5] = veeam.New()
	all.unifi, errs[6] = unifi.New()
	all.api, errs[7] = apidevices.New()
	all.entra, errs[8] = entra.New()
	all.azure, errs[9] = azure.New()
	if err := errors.Join(errs[:]...); err != nil {
		panic(err) // without devices there is nothing that could be wrong
	}
	return all.all()
}

// cmdCatalog is "besfort mcp --catalog": an MCP server that only shows which tools the relay has. It reads no config
// and no key, and writes no file.
func cmdCatalog(ctx context.Context, stderr io.Writer) error {
	logger := slog.New(slog.NewJSONHandler(stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	tools, err := mcpserver.NewTools(mcpserver.Options{Version: version, Audit: noAudit{}, Logger: logger, Catalog: true}, catalogConnectors()...)
	if err != nil {
		return err
	}
	logger.Info("besfort showing its tools on stdio, without devices", "version", version)
	return serveStdio(ctx, tools)
}

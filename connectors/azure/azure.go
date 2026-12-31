// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package azure reads subscriptions of Microsoft Azure through Azure Resource Manager.
package azure

import (
	"crypto"
	"crypto/x509"
	"net/http"
	"regexp"
	"time"

	"github.com/besfort-ai/besfort/internal/microsoft"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

const (
	// readHost is the one of Microsoft's global cloud. It stands only here, and no setting changes it.
	readHost = "management.azure.com"
	base     = "/"

	subscriptionsPath    = "subscriptions"
	rolesPath            = "/providers/Microsoft.Authorization/roleAssignments" // behind the subscription
	subscriptionsVersion = "2022-12-01"
	rolesVersion         = "2022-04-01"
	networkPath          = "/providers/Microsoft.Network/" // behind the subscription, and one of the next six behind it
	securityGroups       = "networkSecurityGroups"
	appGroups            = "applicationSecurityGroups"
	publicAddresses      = "publicIPAddresses"
	networkCards         = "networkInterfaces"
	virtualNetworks      = "virtualNetworks"
	routeTables          = "routeTables"
	networkVersion       = "2026-03-01"

	guid = microsoft.GUID
	// nextPage is where the next page of a list begins. It is a text from Microsoft, see pageRE. Microsoft's pages write its name in both ways.
	nextPage = `(?:%24skip[tT]oken=(?:[0-9A-Za-z._~-]|%2[1BCF]|%3[ABD])+&)?`
)

// readable are the only addresses the relay reads: the subscriptions, the roles that one app has in one of them, and there
// the two kinds of security groups, the public addresses, the network cards, the virtual networks and the route tables. The
// first filter is for the roles of the app itself, the second one is also for those of its groups.
var readable = []microsoft.Address{
	{Path: regexp.MustCompile(`^subscriptions$`), Query: regexp.MustCompile(`^` + nextPage + `api-version=2022-12-01$`)},
	{Path: regexp.MustCompile(`^subscriptions/` + guid + `/providers/Microsoft\.Authorization/roleAssignments$`), Query: regexp.MustCompile(`^%24filter=(?:principalId\+eq\+%27` + guid + `%27|assignedTo%28%27` + guid + `%27%29)&` + nextPage + `api-version=2022-04-01$`)},
	{Path: regexp.MustCompile(`^subscriptions/` + guid + `/providers/Microsoft\.Network/(?:networkSecurityGroups|applicationSecurityGroups|publicIPAddresses|networkInterfaces|virtualNetworks|routeTables)$`), Query: regexp.MustCompile(`^` + nextPage + `api-version=2026-03-01$`)},
}

// manager is Azure Resource Manager, as far as the relay reads it. Its name in a sign-in ends with a slash, and Microsoft's
// guide says that the scope then has two of them.
var manager = microsoft.Service[*rights]{Kind: "azure", Host: readHost, Resource: "https://" + readHost + "/", Base: base, Readable: readable, Rights: readRights, Forbidden: forbidden}

// forbidden is what stands behind "HTTP 403" when Microsoft refuses an address.
func forbidden(string) string {
	return ": the app of the relay may not read this. It needs the role Reader in the subscription. If somebody has just given it, wait a few minutes and ask again"
}

// DeviceConfig describes the subscriptions that one app can see.
type DeviceConfig struct {
	Name string
	// DirectoryID and ApplicationID are the two IDs that Microsoft's portal shows for the app of the relay.
	DirectoryID, ApplicationID string
	// Key signs the sign-in. Certificate is the one that belongs to it, and the app has to know it.
	Key         crypto.Signer
	Certificate *x509.Certificate
	Timeout     time.Duration
	// Hide keeps e-mail addresses and public IP addresses in the relay.
	Hide bool
	// Lead is only for tests: it leads the connection to a simulation. What the relay may send stays the same.
	Lead func(*http.Transport)
	// Now is only for tests, too: it is the clock.
	Now func() time.Time
}

func (cfg DeviceConfig) signIn() microsoft.Config {
	return microsoft.Config{Name: cfg.Name, DirectoryID: cfg.DirectoryID, ApplicationID: cfg.ApplicationID, Key: cfg.Key, Certificate: cfg.Certificate, Timeout: cfg.Timeout, Lead: cfg.Lead, Now: cfg.Now}
}

// CheckIDs says when an ID doesn't have the form of one.
func (cfg DeviceConfig) CheckIDs() error { return manager.CheckIDs(cfg.signIn()) }

func (cfg DeviceConfig) hide() *sdk.Hide {
	if cfg.Hide {
		return &sdk.Hide{} // no answer has a field for users or comments, so it is about what stands in the texts
	}
	return nil
}

// Client talks to Microsoft about the subscriptions of one app.
type Client struct {
	*microsoft.Client[*rights]
	name string
	hide *sdk.Hide // nil when everything may leave the relay
}

// Unusable is an app that can't be used, for example because its key is missing. It stays in the list of devices, and
// every question to it ends with this error.
func Unusable(cfg DeviceConfig, why error) *Client {
	return &Client{microsoft.Unusable(manager, cfg.signIn(), why), cfg.Name, cfg.hide()}
}

// NewClient checks the config and builds a client. It does not contact Microsoft.
func NewClient(cfg DeviceConfig) (*Client, error) {
	c, err := microsoft.NewClient(manager, cfg.signIn())
	if err != nil {
		return nil, err
	}
	return &Client{c, cfg.Name, cfg.hide()}, nil
}

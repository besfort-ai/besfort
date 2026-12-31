// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

// Package entra reads a directory of Microsoft Entra ID through Microsoft Graph.
package entra

import (
	"crypto"
	"crypto/x509"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/besfort-ai/besfort/internal/microsoft"
	"github.com/besfort-ai/besfort/pkg/sdk"
)

const (
	// readHost is the one of Microsoft's global cloud. It stands only here, and no setting changes it.
	readHost = "graph.microsoft.com"
	base     = "/v1.0/"
)

// readable are the only addresses the relay reads: the users, the groups, who is in one group itself, the admin roles,
// who has one, and who may switch one on.
var readable = []microsoft.Address{
	{Path: regexp.MustCompile(`^users$`), Query: regexp.MustCompile(`^%24select=id%2CdisplayName%2CuserPrincipalName%2CaccountEnabled%2CuserType%2CcreatedDateTime%2ClastPasswordChangeDateTime%2ConPremisesSyncEnabled%2CexternalUserState` + nextPage + `&%24top=999$`)},
	{Path: regexp.MustCompile(`^groups$`), Query: regexp.MustCompile(`^%24select=id%2CdisplayName%2Cdescription%2CgroupTypes%2CsecurityEnabled%2CmailEnabled%2CisAssignableToRole%2Cvisibility%2ConPremisesSyncEnabled` + nextPage + `&%24top=999$`)},
	{Path: regexp.MustCompile(`^groups/` + guid + `/members$`), Query: regexp.MustCompile(`^%24count=true&%24select=id%2CdisplayName%2CuserPrincipalName%2CaccountEnabled%2CuserType` + nextPage + `&%24top=999$`), Header: eventualHeader, Value: eventual},
	{Path: regexp.MustCompile(`^roleManagement/directory/roleDefinitions$`), Query: regexp.MustCompile(`^(?:` + place + `)?$`)},
	{Path: regexp.MustCompile(`^roleManagement/directory/roleDefinitions/` + guid + `$`), Query: regexp.MustCompile(`^$`)},
	{Path: regexp.MustCompile(`^roleManagement/directory/(?:roleAssignments|roleEligibilityScheduleInstances)$`), Query: regexp.MustCompile(`^%24expand=principal` + nextPage + `$`)},
}

const (
	guid = microsoft.GUID
	// place is where the next page of a list begins. It is a text from Microsoft, see pageRE.
	place    = `%24skiptoken=(?:[0-9A-Za-z._~-]|%2[1789ABCF]|%3[ABD])+`
	nextPage = `(?:&` + place + `)?`

	// Microsoft's guide says that the list of members takes a query only with this header and $count, also for each next
	// page. The answer can then be some moments behind a change.
	eventualHeader, eventual = "Consistencylevel", "eventual"
)

var guidRE = regexp.MustCompile(`^` + guid + `$`)

// graph is Microsoft Graph, as far as the relay reads it.
var graph = microsoft.Service[*rights]{Kind: "entra", Host: readHost, Base: base, Readable: readable, Rights: readRights, Forbidden: forbidden, Lacks: lacks, Fewer: fewer}

// DeviceConfig describes one directory.
type DeviceConfig struct {
	Name string
	// DirectoryID and ApplicationID are the two IDs that Microsoft's portal shows for the app of the relay.
	DirectoryID, ApplicationID string
	// Key signs the sign-in. Certificate is the one that belongs to it, and the app has to know it.
	Key         crypto.Signer
	Certificate *x509.Certificate
	Timeout     time.Duration
	// Hide keeps users, e-mail addresses and public IP addresses in the relay.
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
func (cfg DeviceConfig) CheckIDs() error { return graph.CheckIDs(cfg.signIn()) }

func (cfg DeviceConfig) hide() *sdk.Hide {
	if cfg.Hide {
		// A description of a group can name anybody.
		return &sdk.Hide{Users: []string{"display_name", "sign_in_name"}, Comments: []string{"description"}}
	}
	return nil
}

// Client talks to Microsoft about one directory.
type Client struct {
	*microsoft.Client[*rights]
	name string
	hide *sdk.Hide // nil when everything may leave the relay
}

// Unusable is a directory that can't be asked, for example because its key is missing. It stays in the list of
// devices, and every question to it ends with this error.
func Unusable(cfg DeviceConfig, why error) *Client {
	return &Client{microsoft.Unusable(graph, cfg.signIn(), why), cfg.Name, cfg.hide()}
}

// NewClient checks the config and builds a client. It does not contact Microsoft.
func NewClient(cfg DeviceConfig) (*Client, error) { return newClient(graph, cfg) }

func newClient(service microsoft.Service[*rights], cfg DeviceConfig) (*Client, error) {
	c, err := microsoft.NewClient(service, cfg.signIn())
	if err != nil {
		return nil, err
	}
	return &Client{c, cfg.Name, cfg.hide()}, nil
}

// refused is the code with which Microsoft refuses a list, and 0 for every other error. Another try can help against
// those, so they are never such an answer.
func refused(err error) int {
	var no microsoft.SaysNo
	if errors.As(err, &no) && no.Status >= 400 && no.Status < 500 && no.Status != http.StatusUnauthorized && no.Status != http.StatusRequestTimeout && no.Status != http.StatusTooManyRequests {
		return no.Status
	}
	return 0
}

// forbidden is what stands behind "HTTP 403" when Microsoft refuses an address.
func forbidden(path string) string {
	return ": the app of the relay lacks a permission for this, or the directory doesn't offer it. An administrator has to give consent to a new permission. If that has just happened, wait a few minutes and ask again" + needs(path)
}

// needs says which permission is behind the answer to an address.
func needs(path string) string {
	switch {
	case path == usersPath:
		return ". The users need the permission User.Read.All"
	case path == groupsPath:
		return ". The groups need the permission GroupMember.Read.All"
	case strings.HasPrefix(path, groupsPath+"/"):
		return ". The members of a group need the permission GroupMember.Read.All. Maybe Microsoft also says no when a group hides its members"
	case strings.HasPrefix(path, rolesPath):
		return ". The admin roles need the permission RoleManagement.Read.Directory"
	}
	return ""
}

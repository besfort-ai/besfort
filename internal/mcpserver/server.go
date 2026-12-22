// SPDX-License-Identifier: Apache-2.0

// Package mcpserver is the MCP server that connected AI clients talk to.
package mcpserver

import (
	"net/http"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// New returns the handler for the MCP address. It has no tools yet: a client can connect and
// learns the name and version of this server.
func New(version string) http.Handler {
	s := mcp.NewServer(&mcp.Implementation{Name: "besfort", Title: "Besfort", Version: version}, nil)
	// Without sessions every request stands alone, so its access token is checked each time.
	// The library's own protection refuses every address but localhost when a proxy on the same
	// computer passes requests on. It is made for servers without a sign-in; here each request
	// needs an access token, which a foreign website doesn't have.
	return mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s }, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true, DisableLocalhostProtection: true})
}

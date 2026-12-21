// Package web holds the portal's static files and styles. Pages are in web/views.
package web

import "embed"

// Static holds the files served under /static/.
//
//go:embed static
var Static embed.FS

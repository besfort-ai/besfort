// Package migrations holds the SQL migrations, run by goose at start.
package migrations

import "embed"

// FS holds every migration file.
//
//go:embed *.sql
var FS embed.FS

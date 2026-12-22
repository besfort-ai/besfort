package oauth

import "time"

// NewServer takes the HTTP client that reads the descriptions of AI clients.
var NewServer = newServer

// Readable is the check of a host that the page shows.
var Readable = readable

// SetLimit sets how long the check of an access token may take.
func (s *Server) SetLimit(d time.Duration) { s.limit = d }

// SetNow sets the clock.
func (s *Server) SetNow(now func() time.Time) { s.now = now }

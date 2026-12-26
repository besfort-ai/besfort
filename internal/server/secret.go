package server

import (
	"time"

	"github.com/besfort-ai/besfort/web/views"
)

// WithSecretEnds lets the start page tell admins when the secret for the sign-in with Microsoft ends soon. Call it before
// Handler. Without a day it says nothing.
func (s *Server) WithSecretEnds(last time.Time) *Server {
	s.secretEnds = last
	return s
}

// secretLook is what an admin sees in the last 30 days of the secret and after them, or nil.
func (s *Server) secretLook(now time.Time) *views.Look {
	if s.secretEnds.IsZero() || s.secretEnds.Sub(now) > atMostFor {
		return nil
	}
	// Only the day is known, so it counts as good until that day is over everywhere.
	return views.SecretEnds(s.secretEnds, now.Sub(s.secretEnds) >= 36*time.Hour)
}

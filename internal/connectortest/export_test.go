// Copyright 2026 The Besfort Relay Authors
// SPDX-License-Identifier: MIT

package connectortest

import (
	"github.com/besfort-ai/besfort/internal/audit"
	"github.com/besfort-ai/besfort/internal/mcpserver"
)

// Credential is what the connector signs in with.
const Credential = credential

type changedAudit struct {
	next   mcpserver.Auditor
	change func(audit.Event, func(audit.Event) error) error
}

func (c changedAudit) Append(e audit.Event) (audit.Event, error) {
	return e, c.change(e, func(e audit.Event) error {
		_, err := c.next.Append(e)
		return err
	})
}

// SetupProblems is what Run finds before the checks, in a folder with this name.
func SetupProblems(h Harness, dir, folder string) []Problem {
	_, problems := setup(h, dir, folder)
	return problems
}

// ProblemsWithAudit is Problems with a faulty audit log behind the relay server.
func ProblemsWithAudit(h Harness, dir string, change func(e audit.Event, write func(audit.Event) error) error) []Problem {
	s, problems := setup(h, dir, "")
	s.wrapAudit = func(a mcpserver.Auditor) mcpserver.Auditor { return changedAudit{a, change} }
	return append(problems, s.all()...)
}
